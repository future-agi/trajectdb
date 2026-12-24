//! Standalone E2E verification:
//! Calendar-exact `DATE_TRUNC` across all 10 units (`year`, `quarter`, `month`,
//! `week` (ISO Monday), `day`, `hour`, `minute`, `second`, `millisecond`,
//! `microsecond`), fail-closed unknown units across scalar, fast-agg derived
//! projection, fast-agg HAVING, and CBO hybrid search paths, raw-ns handling on
//! `Int64` and `DateTime64(9)` (including `±5e15`), and `toStartOfWeek`/`toMonday`
//! parity across flushed and unflushed spans over multiple weeks.
//!
//! Uses only public APIs that predate the fix and an independent calendar
//! oracle (precomputed Gregorian year/month lookup tables — NOT the engine's
//! Hinnant `days_from_civil` formula) so it compiles and fails at Repro 1 on
//! the pre-fix baseline.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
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
    let dir = std::env::temp_dir().join(format!("trajectdb_tra10_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// Flush every custom-table memtable to `.ctseg` and check that each named table now has at
/// least `min_segments` segment files. In local mode `TrajectDb::flush` flushes spans, the
/// eval LSM and indexes but never custom-table memtables, so a "flushed" custom-table phase
/// must call `custom_tables().flush_all()` to read `.ctseg` at all.
fn flush_custom_tables_to_ctseg(
    db: &TrajectDb,
    data_dir: &Path,
    tables: &[&str],
    min_segments: usize,
) {
    db.custom_tables().flush_all().unwrap();
    for table in tables {
        let segs = std::fs::read_dir(data_dir.join("custom_tables").join(table))
            .map(|rd| {
                rd.filter_map(|e| e.ok())
                    .filter(|e| {
                        e.file_name()
                            .to_str()
                            .is_some_and(|n| n.starts_with("seg_") && n.ends_with(".ctseg"))
                    })
                    .count()
            })
            .unwrap_or(0);
        assert!(
            segs >= min_segments,
            "custom table {table} must have >= {min_segments} .ctseg segment(s) after flush_all, found {segs}"
        );
    }
}

const DAY_NS: i64 = 86_400_000_000_000;
const UNITS: [&str; 10] = [
    "year",
    "quarter",
    "month",
    "week",
    "day",
    "hour",
    "minute",
    "second",
    "millisecond",
    "microsecond",
];

/// Independent Gregorian calendar oracle built directly by summing month lengths
/// from 1900-01-01 (no Hinnant civil formula reuse).
struct IndependentCalendarOracle {
    /// Day index relative to 1970-01-01 for every `(year, month, day)` from 1900..=2100.
    year_start_day: Vec<i64>, // index = year - 1900
    days_by_ym: Vec<[i64; 12]>,
}

impl IndependentCalendarOracle {
    fn new() -> Self {
        let is_leap = |y: i64| (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
        // Count days from 1900-01-01 to 1970-01-01 explicitly by summing years.
        let mut days_1900_to_1970 = 0i64;
        for y in 1900..1970 {
            days_1900_to_1970 += if is_leap(y) { 366 } else { 365 };
        }
        assert_eq!(days_1900_to_1970, 25567);

        let mut cur_day = -days_1900_to_1970;
        let mut year_start_day = Vec::with_capacity(202);
        let mut days_by_ym = Vec::with_capacity(202);
        for y in 1900..=2101 {
            year_start_day.push(cur_day);
            let feb = if is_leap(y) { 29 } else { 28 };
            let mlens = [31, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
            let mut ym = [0i64; 12];
            for m in 0..12 {
                ym[m] = cur_day;
                cur_day += mlens[m];
            }
            days_by_ym.push(ym);
        }
        Self {
            year_start_day,
            days_by_ym,
        }
    }

    fn ymd_from_epoch_days(&self, days: i64) -> (i64, usize, i64) {
        let yi = match self.year_start_day.binary_search(&days) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        let year = 1900 + yi as i64;
        let ym = &self.days_by_ym[yi];
        let mi = match ym.binary_search(&days) {
            Ok(i) => i,
            Err(i) => i - 1,
        };
        let day_of_month = (days - ym[mi]) + 1;
        (year, mi + 1, day_of_month)
    }

    fn epoch_days_from_ymd(&self, year: i64, month: usize, day: i64) -> i64 {
        let yi = (year - 1900) as usize;
        self.days_by_ym[yi][month - 1] + (day - 1)
    }

    /// Independent Monday computation using known Monday anchor `1900-01-01` (epoch day -25567).
    fn monday_epoch_days(&self, days: i64) -> i64 {
        let monday_anchor = -25567i64; // 1900-01-01 was Monday
        let offset = (days - monday_anchor).rem_euclid(7);
        days - offset
    }

    fn trunc_ns(&self, ts_ns: i64, unit: &str) -> i64 {
        match unit {
            "microsecond" => ts_ns.div_euclid(1_000) * 1_000,
            "millisecond" => ts_ns.div_euclid(1_000_000) * 1_000_000,
            "second" => ts_ns.div_euclid(1_000_000_000) * 1_000_000_000,
            "minute" => ts_ns.div_euclid(60_000_000_000) * 60_000_000_000,
            "hour" => ts_ns.div_euclid(3_600_000_000_000) * 3_600_000_000_000,
            "day" => ts_ns.div_euclid(DAY_NS) * DAY_NS,
            "week" => {
                let d = ts_ns.div_euclid(DAY_NS);
                self.monday_epoch_days(d) * DAY_NS
            }
            "month" => {
                let d = ts_ns.div_euclid(DAY_NS);
                let (y, m, _) = self.ymd_from_epoch_days(d);
                self.epoch_days_from_ymd(y, m, 1) * DAY_NS
            }
            "quarter" => {
                let d = ts_ns.div_euclid(DAY_NS);
                let (y, m, _) = self.ymd_from_epoch_days(d);
                let qm = ((m - 1) / 3) * 3 + 1;
                self.epoch_days_from_ymd(y, qm, 1) * DAY_NS
            }
            "year" => {
                let d = ts_ns.div_euclid(DAY_NS);
                let (y, _, _) = self.ymd_from_epoch_days(d);
                self.epoch_days_from_ymd(y, 1, 1) * DAY_NS
            }
            other => panic!("unexpected unit {other}"),
        }
    }
}

fn gen_10000_timestamps(oracle: &IndependentCalendarOracle) -> Vec<i64> {
    let mut out = Vec::with_capacity(10_002);
    // Explicit edge dates: leap days, month ends, pre-1970, epoch, ±5e15 near-epoch ns
    let explicit = [
        5_000_000_000_000_000i64,
        -5_000_000_000_000_000i64,
        oracle.epoch_days_from_ymd(1900, 1, 1) * DAY_NS,
        oracle.epoch_days_from_ymd(1900, 2, 28) * DAY_NS + 86_399_999_999_999,
        oracle.epoch_days_from_ymd(1969, 12, 31) * DAY_NS + 43_200_123_456_789,
        oracle.epoch_days_from_ymd(1970, 1, 1) * DAY_NS,
        oracle.epoch_days_from_ymd(1970, 1, 1) * DAY_NS + 86_400_000_000_000,
        oracle.epoch_days_from_ymd(2000, 2, 29) * DAY_NS + 12_345_678_901_234,
        oracle.epoch_days_from_ymd(2024, 2, 29) * DAY_NS + 86_399_999_999_999,
        oracle.epoch_days_from_ymd(2024, 3, 15) * DAY_NS + 43_200_000_000_000,
        oracle.epoch_days_from_ymd(2099, 12, 31) * DAY_NS + 86_399_999_999_999,
    ];
    out.extend_from_slice(&explicit);

    let min_day = oracle.epoch_days_from_ymd(1900, 1, 1);
    let max_day = oracle.epoch_days_from_ymd(2100, 12, 31);
    let day_span = (max_day - min_day + 1) as u64;
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut next_u64 = || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    while out.len() < 10_002 {
        let d = min_day + (next_u64() % day_span) as i64;
        let sub = (next_u64() % (DAY_NS as u64)) as i64;
        let ts = d * DAY_NS + sub;
        // Skip the untyped-Int64 Unix seconds/milliseconds compat band (-1e13..1e13 except 0)
        // for the shared Int64 test set; DateTime64(9) tests |v| < 1e13 explicitly below.
        if ts != 0 && ts.unsigned_abs() < 10_000_000_000_000 {
            continue;
        }
        out.push(ts);
    }
    out
}

#[test]
fn repros_1_to_5_and_near_epoch_5e15() {
    let g = DirGuard(temp_dir("repros"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Repro 1: must fail on the pre-fix baseline (returned 1708128000000000000)
    assert_eq!(
        db.query("SELECT DATE_TRUNC('month', '2024-03-15 12:00:00')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1_709_251_200_000_000_000)
    );
    // Repro 2: Monday 2024-03-11
    assert_eq!(
        db.query("SELECT DATE_TRUNC('week', '2024-03-15 12:00:00')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1_710_115_200_000_000_000)
    );
    // Repro 3: Q1 2024-01-01
    assert_eq!(
        db.query("SELECT DATE_TRUNC('quarter', '2024-03-15 12:34:56')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1_704_067_200_000_000_000)
    );
    // Near-epoch ±5e15 ns (1970-02-27 -> 1970-02-01, 1969-11-04 -> 1969-11-01)
    assert_eq!(
        db.query("SELECT DATE_TRUNC('month', 5000000000000000)")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2_678_400_000_000_000)
    );
    assert_eq!(
        db.query("SELECT DATE_TRUNC('month', -5000000000000000)")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(-5_270_400_000_000_000)
    );
    // DATE_TRUNC and EXTRACT MUST agree across ms (1710506096000) and ±5e15 ns bands!
    let ms_row = db
        .query("SELECT DATE_TRUNC('day', 1710506096000), EXTRACT(YEAR FROM 1710506096000)")
        .unwrap();
    assert_eq!(ms_row.rows[0][0].as_i64(), Some(1_710_460_800_000_000_000));
    assert_eq!(ms_row.rows[0][1].as_i64(), Some(2024));
    let ns_pos_row = db
        .query("SELECT DATE_TRUNC('year', 5000000000000000), EXTRACT(YEAR FROM 5000000000000000)")
        .unwrap();
    assert_eq!(ns_pos_row.rows[0][0].as_i64(), Some(0));
    assert_eq!(ns_pos_row.rows[0][1].as_i64(), Some(1970));
    let ns_neg_row = db
        .query("SELECT EXTRACT(YEAR FROM -5000000000000000), EXTRACT(MONTH FROM -5000000000000000)")
        .unwrap();
    assert_eq!(ns_neg_row.rows[0][0].as_i64(), Some(1969));
    assert_eq!(ns_neg_row.rows[0][1].as_i64(), Some(11));

    // Repro 4 & 5 + Forms (b)/(c) against independent oracle over 10,000+ sub-second spans
    // spanning 1970..=2100 (Span.start_ns is u64 >= 1970-01-01; pre-1970 is covered in scalar
    // and custom-table tests below), split across 2+ flushed .tseg segments + memtable.
    let oracle = IndependentCalendarOracle::new();
    let mut span_ts_list: Vec<i64> = Vec::with_capacity(10_050);
    // First 35 days in March-April 2024 (5 full weeks) for Repro 5 Monday coverage
    let base_day_2024 = oracle.epoch_days_from_ymd(2024, 3, 1);
    let mut expected_mondays_2024: BTreeSet<i64> = BTreeSet::new();
    for i in 0u64..140 {
        let day = base_day_2024 + (i % 35) as i64;
        expected_mondays_2024.insert(oracle.monday_epoch_days(day) * DAY_NS);
        // Sub-second ns offset so second/ms/us truncation are all exercised
        let sub = ((i as i64 * 37_123_456_789) % DAY_NS).abs();
        span_ts_list.push(day * DAY_NS + sub);
    }
    // Explicit post-1970 edge timestamps (near-epoch 1ns, 1.23s, 5e15, leap days, month ends, 2100)
    // Note: Span::from_json treats start_ns=0 as unset and substitutes now_unix_nanos().
    let explicit_spans = [
        1i64,
        1_234_567_890i64,
        5_000_000_000_000_000i64,
        oracle.epoch_days_from_ymd(1970, 1, 1) * DAY_NS + 123_456_789,
        oracle.epoch_days_from_ymd(2000, 2, 29) * DAY_NS + 12_345_678_901_234,
        oracle.epoch_days_from_ymd(2024, 2, 29) * DAY_NS + 86_399_999_999_999,
        oracle.epoch_days_from_ymd(2099, 12, 31) * DAY_NS + 86_399_999_999_999,
        oracle.epoch_days_from_ymd(2100, 12, 31) * DAY_NS + 43_200_987_654_321,
    ];
    span_ts_list.extend_from_slice(&explicit_spans);

    // Fill to 10,050 random sub-second timestamps across 1970..=2100
    let min_span_day = oracle.epoch_days_from_ymd(1970, 1, 1);
    let max_span_day = oracle.epoch_days_from_ymd(2100, 12, 31);
    let span_day_range = (max_span_day - min_span_day + 1) as u64;
    let mut rng: u64 = 0x517c_c1b7_2722_0a95;
    let mut next_r = || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    };
    while span_ts_list.len() < 10_050 {
        let d = min_span_day + (next_r() % span_day_range) as i64;
        let sub = (next_r() % (DAY_NS as u64)) as i64;
        span_ts_list.push(d * DAY_NS + sub);
    }

    let mut batch: Vec<Span> = Vec::with_capacity(1000);
    for (i, &ts) in span_ts_list.iter().enumerate() {
        let start_ns = ts as u64;
        let tag = if i < 140 { "w2024" } else { "wide" };
        let raw = format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"{tag}","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{}}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
            start_ns.saturating_add(1_000_000),
        );
        batch.push(Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap());
        if batch.len() == 1000 {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
        }
        if i == 3500 || i == 7500 {
            if !batch.is_empty() {
                db.ingest_spans(std::mem::take(&mut batch)).unwrap();
            }
            db.flush().unwrap(); // 2 flushed .tseg segments + remaining unflushed memtable!
        }
    }
    if !batch.is_empty() {
        db.ingest_spans(batch).unwrap();
    }

    // Repro 4: GROUP BY DATE_TRUNC('year', start_ns) over 2024 subset -> 1 row for 2024
    let r4 = db
        .query("SELECT DATE_TRUNC('year', start_ns) AS y, count(*) FROM spans WHERE name = 'w2024' GROUP BY y")
        .unwrap();
    assert_eq!(r4.rows.len(), 1);
    assert_eq!(r4.rows[0][1].as_i64(), Some(140));

    // Forms (b) GROUP BY DATE_TRUNC(u, start_ns) and (c) SELECT DISTINCT DATE_TRUNC(u, start_ns)
    // verified directly against IndependentCalendarOracle across all 10 units on 10,050 sub-second spans!
    for u in UNITS {
        let mut exp_counts: BTreeMap<i64, i64> = BTreeMap::new();
        for &ts in &span_ts_list {
            *exp_counts.entry(oracle.trunc_ns(ts, u)).or_default() += 1;
        }
        let form_b = db
            .query(&format!(
                "SELECT DATE_TRUNC('{u}', start_ns) AS b, count(*) FROM spans GROUP BY b"
            ))
            .unwrap();
        let mut got_b: BTreeMap<i64, i64> = BTreeMap::new();
        for row in &form_b.rows {
            got_b.insert(row[0].as_i64().unwrap(), row[1].as_i64().unwrap());
        }
        assert_eq!(got_b, exp_counts, "spans Form (b) GROUP BY mismatch for unit={u}");

        let form_c = db
            .query(&format!("SELECT DISTINCT DATE_TRUNC('{u}', start_ns) FROM spans"))
            .unwrap();
        let got_c: BTreeSet<i64> = form_c.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
        let exp_keys: BTreeSet<i64> = exp_counts.keys().copied().collect();
        assert_eq!(got_c, exp_keys, "spans Form (c) projection mismatch for unit={u}");
    }

    // Repro 5: toStartOfWeek(..., 1) and toMonday over 5 weeks (flushed + unflushed) match in GROUP BY & projection
    for expr in ["toStartOfWeek(start_ns, 1)", "toMonday(start_ns)"] {
        let grp = db
            .query(&format!(
                "SELECT {expr} AS w, count(*) FROM spans WHERE name = 'w2024' GROUP BY w"
            ))
            .unwrap();
        let grp_set: BTreeSet<i64> = grp.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
        let dist = db
            .query(&format!("SELECT DISTINCT {expr} FROM spans WHERE name = 'w2024'"))
            .unwrap();
        let dist_set: BTreeSet<i64> = dist.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
        assert_eq!(
            grp_set, expected_mondays_2024,
            "{expr} GROUP BY Mondays mismatch"
        );
        assert_eq!(
            dist_set, expected_mondays_2024,
            "{expr} DISTINCT projection Mondays mismatch"
        );
    }
}

#[test]
fn custom_tables_int64_and_datetime64_9_all_10_units_and_bogus_errors() {
    let g = DirGuard(temp_dir("custom_10k"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let oracle = IndependentCalendarOracle::new();
    let ts_list = gen_10000_timestamps(&oracle);

    db.query("CREATE TABLE ct_i64 (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE ct_dt64 (id Int64, ts DateTime64(9)) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    // Insert 10,002 rows into both tables across 2 explicit flushed .ctseg segments (empty memtable)
    let split = ts_list.len() / 2;
    for (phase, slice) in [(0usize, &ts_list[..split]), (1usize, &ts_list[split..])] {
        let base_offset = if phase == 0 { 0 } else { split };
        for chunk in slice.chunks(500).enumerate() {
            let base_id = (base_offset + chunk.0 * 500) as i64;
            let vals: String = chunk
                .1
                .iter()
                .enumerate()
                .map(|(j, ts)| format!("({}, {ts})", base_id + j as i64))
                .collect::<Vec<_>>()
                .join(", ");
            db.query(&format!("INSERT INTO ct_i64 VALUES {vals}")).unwrap();
            db.query(&format!("INSERT INTO ct_dt64 VALUES {vals}")).unwrap();
        }
        db.flush().unwrap();
        // phase 0 -> 1 flushed segment; phase 1 -> 2 flushed segments, empty memtable
        flush_custom_tables_to_ctseg(&db, &g.0, &["ct_i64", "ct_dt64"], phase + 1);
    }

    let proj_cols: String = UNITS
        .iter()
        .enumerate()
        .map(|(i, u)| format!("DATE_TRUNC('{u}', ts) AS u{i}"))
        .collect::<Vec<_>>()
        .join(", ");

    for tbl in ["ct_i64", "ct_dt64"] {
        // Projection across all 10,002 timestamps x all 10 units
        let res = db
            .query(&format!("SELECT id, {proj_cols} FROM {tbl} ORDER BY id"))
            .unwrap();
        assert_eq!(res.rows.len(), ts_list.len());
        for (idx, row) in res.rows.iter().enumerate() {
            let ts = ts_list[idx];
            for (ui, u) in UNITS.iter().enumerate() {
                let got = row[ui + 1].as_i64().unwrap();
                let exp = oracle.trunc_ns(ts, u);
                assert_eq!(got, exp, "{tbl} projection mismatch for unit={u} ts={ts}");
            }
        }

        // GROUP BY across all 10 units on the 10,002-row custom table
        for u in UNITS {
            let mut exp_counts: BTreeMap<i64, i64> = BTreeMap::new();
            for &ts in &ts_list {
                *exp_counts.entry(oracle.trunc_ns(ts, u)).or_default() += 1;
            }
            let grp = db
                .query(&format!(
                    "SELECT DATE_TRUNC('{u}', ts) AS b, count(*) FROM {tbl} GROUP BY b"
                ))
                .unwrap();
            let mut got_counts: BTreeMap<i64, i64> = BTreeMap::new();
            for row in &grp.rows {
                got_counts.insert(row[0].as_i64().unwrap(), row[1].as_i64().unwrap());
            }
            assert_eq!(
                got_counts, exp_counts,
                "{tbl} GROUP BY mismatch for unit={u}"
            );
        }
    }

    // Scalar SELECT over 10,002 timestamps x 10 units (batched 50 per query for speed)
    for (u_idx, u) in UNITS.iter().enumerate() {
        for chunk in ts_list.chunks(200) {
            let exprs: String = chunk
                .iter()
                .map(|ts| format!("DATE_TRUNC('{u}', {ts})"))
                .collect::<Vec<_>>()
                .join(", ");
            let r = db.query(&format!("SELECT {exprs}")).unwrap();
            for (j, &ts) in chunk.iter().enumerate() {
                let got = r.rows[0][j].as_i64().unwrap();
                let exp = oracle.trunc_ns(ts, u);
                assert_eq!(got, exp, "scalar SELECT mismatch u_idx={u_idx} u={u} ts={ts}");
            }
        }
    }

    // Bogus unit error paths: derived projection in fast-agg, HAVING in fast-agg,
    // 0-row table, set-op ORDER BY (literal + runtime column), and 128-d hybrid search!
    let err_derived = db
        .query("SELECT ts, DATE_TRUNC('bogus', ts), count(*) FROM ct_i64 GROUP BY ts")
        .expect_err("bogus DATE_TRUNC in fast-agg derived projection must fail closed");
    assert!(
        err_derived.to_string().contains("unsupported DATE_TRUNC unit"),
        "unexpected derived-proj error: {err_derived}"
    );

    let err_having = db
        .query("SELECT ts, count(*) FROM ct_i64 GROUP BY ts HAVING DATE_TRUNC('bogus', ts) > 0")
        .expect_err("bogus DATE_TRUNC in fast-agg HAVING must fail closed");
    assert!(
        err_having.to_string().contains("unsupported DATE_TRUNC unit"),
        "unexpected HAVING error: {err_having}"
    );

    // 0-row table with bogus literal DATE_TRUNC unit MUST still fail closed!
    db.query("CREATE TABLE empty_ts (ts Int64) ENGINE = MergeTree ORDER BY ts")
        .unwrap();
    let err_zero = db
        .query("SELECT DATE_TRUNC('bogus', ts) FROM empty_ts")
        .expect_err("bogus literal DATE_TRUNC unit on 0-row table must fail closed");
    assert!(
        err_zero.to_string().contains("unsupported DATE_TRUNC unit"),
        "unexpected 0-row error: {err_zero}"
    );

    // Hybrid search path with genuine 128-dim embedding (matching default vector index dim = 128!)
    let mut vec128 = vec![0.0f32; 128];
    vec128[0] = 1.0;
    let vec_json: String = vec128
        .iter()
        .map(|v| format!("{v:.1}"))
        .collect::<Vec<_>>()
        .join(",");
    let raw = format!(
        r#"{{"trace_id":"{}","span_id":"{}","name":"h1","kind":"LLM","status":"OK","start_ns":1710506096000000000,"end_ns":1710506097000000000,"embedding":[{vec_json}]}}"#,
        TraceId::new_random().to_hex(),
        SpanId::new_random().to_hex(),
    );
    let sp = Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap();
    db.ingest_span(sp).unwrap();
    db.flush().unwrap();

    // Verify with EXPLAIN that the 128-d query actually selects a CBO HybridSearchPlan
    // (not merely HybridOrder, which is printed unconditionally for ORDER BY COSINE_DISTANCE).
    let expl_q = format!(
        "EXPLAIN SELECT span_id, DATE_TRUNC('day', start_ns) FROM spans ORDER BY COSINE_DISTANCE(embedding, [{vec_json}]) LIMIT 5"
    );
    let expl_res = db.query(&expl_q).unwrap();
    let expl_txt = format!("{:?}", expl_res.rows);
    assert!(
        expl_txt.contains("HybridSearchPlan("),
        "expected EXPLAIN to show CBO HybridSearchPlan for 128-d query, got: {expl_txt}"
    );

    // Both literal AND runtime column bogus unit in hybrid search projection must fail closed!
    let err_hybrid = db
        .query(&format!(
            "SELECT span_id, DATE_TRUNC('bogus', start_ns) FROM spans ORDER BY COSINE_DISTANCE(embedding, [{vec_json}]) LIMIT 5"
        ))
        .expect_err("bogus literal DATE_TRUNC in hybrid search projection must fail closed");
    assert!(
        err_hybrid.to_string().contains("unsupported DATE_TRUNC unit"),
        "unexpected hybrid-search error: {err_hybrid}"
    );
    let err_hybrid_rt = db
        .query(&format!(
            "SELECT span_id, DATE_TRUNC(name, start_ns) FROM spans ORDER BY COSINE_DISTANCE(embedding, [{vec_json}]) LIMIT 5"
        ))
        .expect_err("bogus runtime column DATE_TRUNC in hybrid search projection must fail closed");
    assert!(
        err_hybrid_rt.to_string().contains("unsupported DATE_TRUNC unit"),
        "unexpected hybrid-search runtime error: {err_hybrid_rt}"
    );

    // Set-op ORDER BY (UNION ALL) with bogus literal AND runtime column unit must fail closed!
    let err_setop = db
        .query("SELECT start_ns AS t FROM spans UNION ALL SELECT start_ns FROM spans ORDER BY DATE_TRUNC('bogus', t)")
        .expect_err("bogus literal DATE_TRUNC in set-op ORDER BY must fail closed");
    assert!(
        err_setop.to_string().contains("unsupported DATE_TRUNC unit"),
        "unexpected set-op ORDER BY error: {err_setop}"
    );
    let err_setop_rt = db
        .query("SELECT start_ns AS t, name AS u FROM spans UNION ALL SELECT start_ns, name FROM spans ORDER BY DATE_TRUNC(u, t)")
        .expect_err("bogus runtime DATE_TRUNC in set-op ORDER BY must fail closed");
    assert!(
        err_setop_rt.to_string().contains("unsupported DATE_TRUNC unit"),
        "unexpected set-op runtime ORDER BY error: {err_setop_rt}"
    );
}

#[test]
fn near_epoch_dt64_lowcard_microsecond_band_and_runtime_units() {
    use std::collections::{BTreeMap, HashMap};
    use std::time::Instant;
    use trajectdb::cluster::shuffle::{ShuffleJoinConfig, execute_multiway_shuffle_select};
    use trajectdb::codec::json::JsonValue;
    use trajectdb::query::ast::Statement;
    use trajectdb::query::parser::parse_query;

    let g = DirGuard(temp_dir("near_epoch_rt"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // 1. Microsecond-band ruling: untyped Int64 >= 1e13 is raw Unix nanoseconds (never rescaled
    //    as microseconds). Use fromUnixTimestamp64Micro(...) for explicit microsecond inputs.
    let sc = db
        .query("SELECT EXTRACT(YEAR FROM 1710506096000000), toHour(1710506096000000), toHour(fromUnixTimestamp64Micro(1710506096000000))")
        .unwrap();
    assert_eq!(sc.rows[0][0].as_i64(), Some(1970));
    assert_eq!(sc.rows[0][1].as_i64(), Some(19));
    assert_eq!(sc.rows[0][2].as_i64(), Some(12));

    db.query("CREATE TABLE ct_us (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO ct_us VALUES (1, 1710506096000000), (2, 1710506096000000)")
        .unwrap();
    for flushed in [false, true] {
        if flushed {
            db.flush().unwrap();
            flush_custom_tables_to_ctseg(&db, &g.0, &["ct_us"], 1);
        }
        let grp = db
            .query("SELECT toHour(ts) AS h, count(*) FROM ct_us GROUP BY h")
            .unwrap();
        let dist = db
            .query("SELECT DISTINCT toHour(ts) FROM ct_us")
            .unwrap();
        assert_eq!(grp.rows.len(), 1);
        assert_eq!(
            grp.rows[0][0].as_i64(),
            Some(19),
            "Int64 GROUP BY toHour(1710506096000000) must match row path (19), flushed={flushed}"
        );
        assert_eq!(grp.rows[0][1].as_i64(), Some(2));
        assert_eq!(dist.rows.len(), 1);
        assert_eq!(dist.rows[0][0].as_i64(), Some(19));

        let grp_us = db
            .query("SELECT toHour(fromUnixTimestamp64Micro(ts)) AS h, count(*) FROM ct_us GROUP BY h")
            .unwrap();
        assert_eq!(grp_us.rows[0][0].as_i64(), Some(12));
    }

    // 2. Near-epoch DateTime64(9) AND LowCardinality(DateTime64(9)) GROUP BY across 1 and 2+
    //    flushed segments (empty memtable): 5_000_000_000 ns (00:00:05) and 1_710_506_096_000 ns (00:28:30.506096)
    db.query("CREATE TABLE ct_ne_dt (id Int64, ts DateTime64(9)) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE ct_ne_lc (id Int64, ts LowCardinality(DateTime64(9))) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    // Segment 1
    for tbl in ["ct_ne_dt", "ct_ne_lc"] {
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (1, 5000000000), (2, 1710506096000)"
        ))
        .unwrap();
    }
    db.flush().unwrap();
    // 1 flushed segment, empty memtable
    flush_custom_tables_to_ctseg(&db, &g.0, &["ct_ne_dt", "ct_ne_lc"], 1);

    let check_near_epoch = |db: &TrajectDb, expected_per_val: i64, phase: &str| {
        for tbl in ["ct_ne_dt", "ct_ne_lc"] {
            // toStartOfMinute & DATE_TRUNC('minute', ts): 5e9 -> 0, 1710506096000 -> 28 * 60_000_000_000 = 1_680_000_000_000
            let exp_min_buckets: BTreeMap<i64, i64> = [
                (0i64, expected_per_val),
                (1_680_000_000_000i64, expected_per_val),
            ]
            .into_iter()
            .collect();
            for expr in ["toStartOfMinute(ts)", "DATE_TRUNC('minute', ts)"] {
                let r = db
                    .query(&format!("SELECT {expr} AS b, count(*) FROM {tbl} GROUP BY b"))
                    .unwrap();
                let got: BTreeMap<i64, i64> = r
                    .rows
                    .iter()
                    .map(|row| (row[0].as_i64().unwrap(), row[1].as_i64().unwrap()))
                    .collect();
                assert_eq!(got, exp_min_buckets, "{tbl} {phase} GROUP BY {expr}");
            }

            // toMinute & EXTRACT(MINUTE FROM ts): 5e9 -> 0, 1710506096000 -> 28
            let exp_mins: BTreeMap<i64, i64> =
                [(0i64, expected_per_val), (28i64, expected_per_val)]
                    .into_iter()
                    .collect();
            for expr in ["toMinute(ts)", "EXTRACT(MINUTE FROM ts)"] {
                let r = db
                    .query(&format!("SELECT {expr} AS m, count(*) FROM {tbl} GROUP BY m"))
                    .unwrap();
                let got: BTreeMap<i64, i64> = r
                    .rows
                    .iter()
                    .map(|row| (row[0].as_i64().unwrap(), row[1].as_i64().unwrap()))
                    .collect();
                assert_eq!(got, exp_mins, "{tbl} {phase} GROUP BY {expr}");
                let dist = db
                    .query(&format!("SELECT DISTINCT {expr} FROM {tbl}"))
                    .unwrap();
                let got_d: BTreeSet<i64> =
                    dist.rows.iter().map(|row| row[0].as_i64().unwrap()).collect();
                assert_eq!(got_d, [0i64, 28i64].into_iter().collect(), "{tbl} {phase} DISTINCT {expr}");
            }

            // toHour & EXTRACT(HOUR FROM ts): both 5e9 and 1710506096000 are hour 0
            for expr in ["toHour(ts)", "EXTRACT(HOUR FROM ts)"] {
                let r = db
                    .query(&format!("SELECT {expr} AS h, count(*) FROM {tbl} GROUP BY h"))
                    .unwrap();
                assert_eq!(r.rows.len(), 1, "{tbl} {phase} GROUP BY {expr}");
                assert_eq!(r.rows[0][0].as_i64(), Some(0), "{tbl} {phase} GROUP BY {expr}");
                assert_eq!(r.rows[0][1].as_i64(), Some(expected_per_val * 2));
            }
        }
    };

    check_near_epoch(&db, 1, "1-seg");

    // Segment 2 (2 flushed segments, empty memtable)
    for tbl in ["ct_ne_dt", "ct_ne_lc"] {
        db.query(&format!(
            "INSERT INTO {tbl} VALUES (3, 5000000000), (4, 1710506096000)"
        ))
        .unwrap();
    }
    db.flush().unwrap();
    flush_custom_tables_to_ctseg(&db, &g.0, &["ct_ne_dt", "ct_ne_lc"], 2);
    check_near_epoch(&db, 2, "2-seg");

    // 3. Runtime-unit bogus DATE_TRUNC errors (column-driven unit, bypassing plan-time literal check):
    //    (a) fast-agg derived projection, (b) fast-agg HAVING, (c) cluster shuffle join residuals
    db.query("CREATE TABLE ct_rt (ts Int64, u String) ENGINE = MergeTree ORDER BY ts")
        .unwrap();
    db.query("INSERT INTO ct_rt VALUES (1710506096000000000, 'bogus')")
        .unwrap();
    db.flush().unwrap();

    let err_derived_rt = db
        .query("SELECT ts, u, DATE_TRUNC(u, ts), count(*) FROM ct_rt GROUP BY ts, u")
        .expect_err("runtime bogus DATE_TRUNC in fast-agg derived projection must fail closed");
    assert!(
        err_derived_rt.to_string().contains("unsupported DATE_TRUNC unit"),
        "unexpected runtime derived-proj error: {err_derived_rt}"
    );

    let err_having_rt = db
        .query("SELECT ts, u, count(*) FROM ct_rt GROUP BY ts, u HAVING DATE_TRUNC(u, ts) > 0")
        .expect_err("runtime bogus DATE_TRUNC in fast-agg HAVING must fail closed");
    assert!(
        err_having_rt.to_string().contains("unsupported DATE_TRUNC unit"),
        "unexpected runtime HAVING error: {err_having_rt}"
    );

    // Shuffle join residual (equi-join + residual AND non-equi nested-loop join)
    let mut left_row = BTreeMap::new();
    left_row.insert("id".to_string(), JsonValue::Int(1));
    left_row.insert("ts".to_string(), JsonValue::Int(1_710_506_096_000_000_000));
    left_row.insert("u".to_string(), JsonValue::String("bogus".to_string()));
    let mut right_row = BTreeMap::new();
    right_row.insert("id".to_string(), JsonValue::Int(1));

    let mut tables = HashMap::new();
    tables.insert(
        "l".to_string(),
        (
            vec!["id".to_string(), "ts".to_string(), "u".to_string()],
            vec![left_row],
        ),
    );
    tables.insert("r".to_string(), (vec!["id".to_string()], vec![right_row]));

    for sql in [
        "SELECT l.id FROM l INNER JOIN r ON l.id = r.id AND DATE_TRUNC(l.u, l.ts) > 0",
        "SELECT l.id FROM l INNER JOIN r ON DATE_TRUNC(l.u, l.ts) > 0",
    ] {
        let Statement::Select(sel) = parse_query(sql).unwrap() else {
            panic!("expected Select");
        };
        let err = execute_multiway_shuffle_select(
            &sel,
            &tables,
            &ShuffleJoinConfig::default(),
            Instant::now(),
            None,
        )
        .expect_err("runtime bogus DATE_TRUNC in shuffle join ON must fail closed");
        assert!(
            err.1.contains("unsupported DATE_TRUNC unit"),
            "unexpected shuffle runtime error for `{sql}`: {err:?}"
        );
    }
}

///  (QA comment 12 Dec 09:11Z reported `{m: null}`): `DATE_TRUNC` on a `Date` column.
/// `Date` values are kept as `YYYY-MM-DD` text, so this covers the ISO-date input of
/// `DATE_TRUNC`, which the integer-timestamp tests above never reach. 12 months of `d Date`
/// (1st, 15th and last day of every month) must give exactly 12 first-of-month keys, never
/// NULL, in the memtable and again after a flush to `.ctseg`; a year-boundary table
/// (2025-11-30 .. 2026-02-28, plus leap day 2024-02-29) must give its calendar months too.
#[test]
fn date_column_group_by_date_trunc_month_unflushed_and_flushed() {
    let g = DirGuard(temp_dir("date_col"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let oracle = IndependentCalendarOracle::new();

    db.query("CREATE TABLE ev_date (id Int64, d Date) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE ev_date_yb (id Int64, d Date) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    // 2026 is not a leap year.
    let month_len_2026: [i64; 12] = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut ymd_rows: Vec<(i64, usize, i64)> = Vec::new();
    for _copy in 0..4 {
        for (mi, &last_day) in month_len_2026.iter().enumerate() {
            for day in [1i64, 15, last_day] {
                ymd_rows.push((2026, mi + 1, day));
            }
        }
    }
    let yb_rows: Vec<(i64, usize, i64)> = vec![
        (2025, 11, 30),
        (2025, 12, 1),
        (2025, 12, 31),
        (2026, 1, 1),
        (2026, 1, 31),
        (2026, 2, 1),
        (2026, 2, 28),
        (2024, 2, 29),
    ];

    let insert = |tbl: &str, rows: &[(i64, usize, i64)]| {
        let vals: String = rows
            .iter()
            .enumerate()
            .map(|(i, (y, m, d))| format!("({i}, '{y:04}-{m:02}-{d:02}')"))
            .collect::<Vec<_>>()
            .join(", ");
        db.query(&format!("INSERT INTO {tbl} VALUES {vals}")).unwrap();
    };
    insert("ev_date", &ymd_rows);
    insert("ev_date_yb", &yb_rows);

    let midnight_ns = |&(y, m, d): &(i64, usize, i64)| oracle.epoch_days_from_ymd(y, m, d) * DAY_NS;
    let expected_counts = |rows: &[(i64, usize, i64)], unit: &str| -> BTreeMap<i64, i64> {
        let mut out: BTreeMap<i64, i64> = BTreeMap::new();
        for r in rows {
            *out.entry(oracle.trunc_ns(midnight_ns(r), unit)).or_default() += 1;
        }
        out
    };
    let grouped = |sql: &str, phase: &str| -> BTreeMap<i64, i64> {
        let res = db.query(sql).unwrap();
        let mut out: BTreeMap<i64, i64> = BTreeMap::new();
        for row in &res.rows {
            let key = row[0].as_i64().unwrap_or_else(|| {
                panic!("{phase}: NULL/non-int group key {:?} for `{sql}`", row[0])
            });
            let n = row[1].as_i64().unwrap();
            assert!(
                out.insert(key, n).is_none(),
                "{phase}: duplicate group key {key} for `{sql}`"
            );
        }
        out
    };

    for (phase, flush_first) in [("unflushed", false), ("flushed", true)] {
        if flush_first {
            db.flush().unwrap();
            flush_custom_tables_to_ctseg(&db, &g.0, &["ev_date", "ev_date_yb"], 1);
        }

        // 1. The ticket's check: 12 first-of-month keys, 12 rows each (3 days x 4 copies).
        let exp_month = expected_counts(&ymd_rows, "month");
        assert_eq!(exp_month.len(), 12);
        assert!(exp_month.values().all(|&n| n == 12));
        for (y, m) in (1..=12usize).map(|m| (2026i64, m)) {
            assert!(exp_month.contains_key(&(oracle.epoch_days_from_ymd(y, m, 1) * DAY_NS)));
        }
        for expr in ["DATE_TRUNC('month', d)", "DATE_TRUNC('month', toDateTime(d))"] {
            let got = grouped(
                &format!("SELECT {expr} AS m, count(*) FROM ev_date GROUP BY m"),
                phase,
            );
            assert_eq!(got, exp_month, "{phase}: GROUP BY {expr} over a Date column");
        }
        let dist = db
            .query("SELECT DISTINCT DATE_TRUNC('month', d) FROM ev_date")
            .unwrap();
        let got_dist: BTreeSet<i64> = dist
            .rows
            .iter()
            .map(|row| {
                row[0]
                    .as_i64()
                    .unwrap_or_else(|| panic!("{phase}: NULL DISTINCT DATE_TRUNC('month', d)"))
            })
            .collect();
        assert_eq!(
            got_dist,
            exp_month.keys().copied().collect::<BTreeSet<i64>>(),
            "{phase}: SELECT DISTINCT DATE_TRUNC('month', d)"
        );

        // 2. Other calendar units in GROUP BY over the same Date column.
        for u in ["year", "quarter", "week", "day"] {
            let got = grouped(
                &format!("SELECT DATE_TRUNC('{u}', d) AS b, count(*) FROM ev_date GROUP BY b"),
                phase,
            );
            assert_eq!(
                got,
                expected_counts(&ymd_rows, u),
                "{phase}: GROUP BY DATE_TRUNC('{u}', d) over a Date column"
            );
        }

        // 3. Projection of all 10 units per row (sub-day units keep the midnight value).
        let proj_cols: String = UNITS
            .iter()
            .enumerate()
            .map(|(i, u)| format!("DATE_TRUNC('{u}', d) AS u{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let res = db
            .query(&format!("SELECT id, {proj_cols} FROM ev_date ORDER BY id"))
            .unwrap();
        assert_eq!(res.rows.len(), ymd_rows.len(), "{phase}: projection row count");
        for (idx, row) in res.rows.iter().enumerate() {
            let ts = midnight_ns(&ymd_rows[idx]);
            for (ui, u) in UNITS.iter().enumerate() {
                let got = row[ui + 1].as_i64().unwrap_or_else(|| {
                    panic!("{phase}: DATE_TRUNC('{u}', d) is NULL for {:?}", ymd_rows[idx])
                });
                assert_eq!(
                    got,
                    oracle.trunc_ns(ts, u),
                    "{phase}: DATE_TRUNC('{u}', d) for {:?}",
                    ymd_rows[idx]
                );
            }
        }

        // 4. Year boundary + leap day: calendar months, not 30-day epoch steps.
        let exp_yb = expected_counts(&yb_rows, "month");
        let exp_yb_keys: Vec<i64> = [(2024, 2), (2025, 11), (2025, 12), (2026, 1), (2026, 2)]
            .iter()
            .map(|&(y, m)| oracle.epoch_days_from_ymd(y, m, 1) * DAY_NS)
            .collect();
        assert_eq!(exp_yb.keys().copied().collect::<Vec<i64>>(), exp_yb_keys);
        let got_yb = grouped(
            "SELECT DATE_TRUNC('month', d) AS m, count(*) FROM ev_date_yb GROUP BY m",
            phase,
        );
        assert_eq!(got_yb, exp_yb, "{phase}: year-boundary GROUP BY DATE_TRUNC('month', d)");
    }
}

/// Week starts over five weeks of spans. The one-argument `toStartOfWeek(t)` is ClickHouse
/// week mode 0 and returns the Sunday on or before `t`. `toStartOfWeek(t, 1)`, `toMonday(t)`
/// and `DATE_TRUNC('week', t)` return the Monday. GROUP BY and SELECT DISTINCT must agree with
/// an independent Sunday/Monday oracle in the memtable, after a flush to `.tseg`, and with one
/// flushed segment plus a new unflushed batch.
#[test]
fn week_start_forms_sunday_and_monday_group_by_and_distinct_agree_across_flush() {
    let g = DirGuard(temp_dir("week_forms"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let oracle = IndependentCalendarOracle::new();

    // 1899-12-31 was a Sunday: one day before the oracle's Monday anchor 1900-01-01.
    let sunday_epoch_days = |d: i64| d - (d + 25_568i64).rem_euclid(7);

    // 2024-03-01 (Friday) .. 2024-04-04 (Thursday): 35 days that touch six Sunday weeks and
    // six Monday weeks. The keys are listed by hand from a calendar.
    let first_day = oracle.epoch_days_from_ymd(2024, 3, 1);
    let days: Vec<i64> = (0..35).map(|i| first_day + i).collect();
    let hand_sundays: BTreeSet<i64> = [
        (2024, 2, 25),
        (2024, 3, 3),
        (2024, 3, 10),
        (2024, 3, 17),
        (2024, 3, 24),
        (2024, 3, 31),
    ]
    .iter()
    .map(|&(y, m, d)| oracle.epoch_days_from_ymd(y, m, d) * DAY_NS)
    .collect();
    let hand_mondays: BTreeSet<i64> = [
        (2024, 2, 26),
        (2024, 3, 4),
        (2024, 3, 11),
        (2024, 3, 18),
        (2024, 3, 25),
        (2024, 4, 1),
    ]
    .iter()
    .map(|&(y, m, d)| oracle.epoch_days_from_ymd(y, m, d) * DAY_NS)
    .collect();
    let oracle_sundays: BTreeSet<i64> = days.iter().map(|&d| sunday_epoch_days(d) * DAY_NS).collect();
    let oracle_mondays: BTreeSet<i64> = days
        .iter()
        .map(|&d| oracle.monday_epoch_days(d) * DAY_NS)
        .collect();
    assert_eq!(oracle_sundays, hand_sundays, "Sunday oracle disagrees with the calendar");
    assert_eq!(oracle_mondays, hand_mondays, "Monday oracle disagrees with the calendar");

    // Two spans per day at sub-day offsets (early morning and late evening), so a key that is
    // off by one day moves rows between weeks.
    let batch_ts = |batch: i64| -> Vec<i64> {
        days.iter()
            .flat_map(|&d| {
                [
                    d * DAY_NS + 3_600_000_000_000 + batch * 1_000_123,
                    d * DAY_NS + 82_800_000_000_000 + batch * 7_654_321,
                ]
            })
            .collect()
    };
    let ingest = |ts_list: &[i64]| {
        let spans: Vec<Span> = ts_list
            .iter()
            .map(|&ts| {
                let start_ns = ts as u64;
                let raw = format!(
                    r#"{{"trace_id":"{}","span_id":"{}","name":"wk5","kind":"LLM","status":"OK","start_ns":{start_ns},"end_ns":{}}}"#,
                    TraceId::new_random().to_hex(),
                    SpanId::new_random().to_hex(),
                    start_ns.saturating_add(1_000_000),
                );
                Span::from_json(&trajectdb::codec::json::parse(&raw).unwrap()).unwrap()
            })
            .collect();
        db.ingest_spans(spans).unwrap();
    };

    let forms: [(&str, bool); 5] = [
        ("toStartOfWeek(start_ns)", true),
        ("toStartOfWeek(start_ns, 0)", true),
        ("toStartOfWeek(start_ns, 1)", false),
        ("toMonday(start_ns)", false),
        ("DATE_TRUNC('week', start_ns)", false),
    ];
    let check = |all_ts: &[i64], phase: &str| {
        for (expr, sunday) in forms {
            let mut expected: BTreeMap<i64, i64> = BTreeMap::new();
            for &ts in all_ts {
                let d = ts.div_euclid(DAY_NS);
                let key_day = if sunday {
                    sunday_epoch_days(d)
                } else {
                    oracle.monday_epoch_days(d)
                };
                *expected.entry(key_day * DAY_NS).or_default() += 1;
            }
            let keys: BTreeSet<i64> = expected.keys().copied().collect();
            assert_eq!(
                keys,
                if sunday { hand_sundays.clone() } else { hand_mondays.clone() },
                "{phase}: expected keys for {expr}"
            );

            let grp = db
                .query(&format!(
                    "SELECT {expr} AS w, count(*) FROM spans WHERE name = 'wk5' GROUP BY w"
                ))
                .unwrap();
            let mut got: BTreeMap<i64, i64> = BTreeMap::new();
            for row in &grp.rows {
                let key = row[0]
                    .as_i64()
                    .unwrap_or_else(|| panic!("{phase}: non-integer key {:?} for {expr}", row[0]));
                assert!(
                    got.insert(key, row[1].as_i64().unwrap()).is_none(),
                    "{phase}: duplicate GROUP BY key {key} for {expr}"
                );
            }
            assert_eq!(got, expected, "{phase}: GROUP BY {expr}");

            let dist = db
                .query(&format!("SELECT DISTINCT {expr} FROM spans WHERE name = 'wk5'"))
                .unwrap();
            let got_dist: BTreeSet<i64> = dist
                .rows
                .iter()
                .map(|row| {
                    row[0]
                        .as_i64()
                        .unwrap_or_else(|| panic!("{phase}: non-integer DISTINCT {expr}"))
                })
                .collect();
            assert_eq!(dist.rows.len(), got_dist.len(), "{phase}: DISTINCT {expr} repeats a key");
            assert_eq!(got_dist, keys, "{phase}: SELECT DISTINCT {expr}");
        }
    };

    let mut all_ts = batch_ts(0);
    ingest(&all_ts);
    check(&all_ts, "unflushed");

    db.flush().unwrap();
    check(&all_ts, "flushed");

    let second = batch_ts(1);
    ingest(&second);
    all_ts.extend_from_slice(&second);
    check(&all_ts, "flushed segment plus memtable");
}

/// The documented microsecond rules: `toDateTime` has a microsecond band and `DATE_TRUNC` on an
/// untyped integer does not, so a microsecond value needs `toDateTime` or
/// `fromUnixTimestamp64Micro` before it is truncated.
///
/// The third assertion pins the documented rule: `DATE_TRUNC` and `EXTRACT` read an untyped
/// integer with `abs(v) >= 1e13` as Unix nanoseconds and have no microsecond band, unlike
/// `toDateTime`. A microsecond value needs `toDateTime`, `fromUnixTimestamp64Micro` or a
/// `DateTime64` column before it is truncated (docs/sql/functions-scalar.md).
#[test]
fn microsecond_integers_need_an_explicit_conversion_before_date_trunc() {
    let g = DirGuard(temp_dir("micro_rule"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let r = db
        .query(
            "SELECT DATE_TRUNC('day', toDateTime(1710506096000000)), \
                    DATE_TRUNC('day', fromUnixTimestamp64Micro(1710506096000000)), \
                    DATE_TRUNC('day', 1710506096000000), \
                    toDateTime(1710506096000000)",
        )
        .unwrap();
    // 2024-03-15 00:00:00 UTC.
    assert_eq!(r.rows[0][0].as_i64(), Some(1_710_460_800_000_000_000));
    assert_eq!(r.rows[0][1].as_i64(), Some(1_710_460_800_000_000_000));
    // The same digits read as nanoseconds: 1970-01-20 00:00:00 UTC.
    assert_eq!(r.rows[0][2].as_i64(), Some(19 * DAY_NS));
    assert_eq!(r.rows[0][3].as_i64(), Some(1_710_506_096_000_000_000));
}
