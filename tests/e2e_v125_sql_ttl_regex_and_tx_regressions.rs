//! End-to-End Verification Suite for Correlated Subqueries, Custom-Table TTL,
//! Calendar `DATE_TRUNC`, SQL Regex, Named Encryption Keys, and Wire Transactions.
//!
//! Verifies end-to-end behavior against the shipped engine, PGwire TCP server,
//! and Arrow Flight SQL gRPC server.

use std::collections::HashMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::error::DbError;
use trajectdb::model::eval::EvalScore;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::server::grpc::{
    spawn_grpc_server, GrpcServerConfig, FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ,
    FLIGHT_SQL_ACTION_END_TRANSACTION_REQ, FLIGHT_SQL_CMD_STATEMENT_UPDATE,
};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgWireConfig};

fn temp_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v125_{prefix}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    fs::create_dir_all(&dir).unwrap();
    dir
}

struct DirGuard(PathBuf);
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// ============================================================================
// Correlated subquery errors must NOT become empty sets
// ============================================================================

#[test]
fn correlated_subquery_errors_propagate_for_rbac_and_eval_failures() {
    let g = DirGuard(temp_dir("tra8_corr_subq"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE TABLE t (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE secret (id Int64) ENGINE = MergeTree() ORDER BY id")
        .unwrap();

    let payload = b"{\"id\":1}\n{\"id\":2}\n{\"id\":3}\n";
    db.custom_tables()
        .insert_json_each_row_columnar("t", payload)
        .unwrap();
    db.custom_tables().flush_table("t").unwrap();
    db.custom_tables()
        .insert_json_each_row_columnar("secret", payload)
        .unwrap();
    db.custom_tables().flush_table("secret").unwrap();

    db.query("CREATE ROLE analyst").unwrap();
    db.query("GRANT SELECT ON t TO analyst").unwrap();

    let q_a = "SELECT id FROM t WHERE NOT EXISTS (SELECT 1 FROM secret s WHERE s.id = t.id) ORDER BY id";
    let q_b = "SELECT id FROM t WHERE id NOT IN (SELECT s.id FROM secret s WHERE s.id = t.id) ORDER BY id";
    let q_c = "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM secret s WHERE s.id = t.id) ORDER BY id";
    let q_in = "SELECT id FROM t WHERE id IN (SELECT s.id FROM secret s WHERE s.id = t.id) ORDER BY id";
    let q_scalar = "SELECT id, (SELECT MAX(s.id) FROM secret s WHERE s.id = t.id) FROM t ORDER BY id";
    let q_ctrl = "SELECT id FROM t WHERE NOT EXISTS (SELECT 1 FROM secret)";

    // 1. Before GRANT on `secret`: A, B, C, IN, scalar, and Control MUST ALL fail with "permission denied"
    for (label, sql) in [
        ("A (NOT EXISTS)", q_a),
        ("B (NOT IN)", q_b),
        ("C (EXISTS)", q_c),
        ("IN", q_in),
        ("Scalar", q_scalar),
        ("Control", q_ctrl),
    ] {
        let res = db.query_as_role(sql, Some("analyst"));
        assert!(
            res.is_err(),
            "TRA-8 {label} must return Err for denied table `secret`, got {res:?}"
        );
        let msg = res.unwrap_err().to_string().to_ascii_lowercase();
        assert!(
            msg.contains("permission denied"),
            "TRA-8 {label} error must contain 'permission denied', got: {msg}"
        );
    }

    // 2. Non-RBAC inner error (invalid regex escape in correlated subquery) MUST also fail outer query!
    let q_inner_err =
        "SELECT id FROM t WHERE NOT EXISTS (SELECT 1 FROM t s WHERE s.id = t.id AND match('a1', E'(a)\\\\1'))";
    assert!(
        db.query_as_role(q_inner_err, Some("analyst")).is_err(),
        "TRA-8 non-RBAC inner error in correlated NOT EXISTS must fail outer query"
    );

    // 3. After GRANT SELECT ON secret TO analyst: exact relational semantics!
    db.query("GRANT SELECT ON secret TO analyst").unwrap();

    let ra = db.query_as_role(q_a, Some("analyst")).unwrap();
    assert_eq!(ra.rows.len(), 0, "A after GRANT must return 0 rows");
    let rb = db.query_as_role(q_b, Some("analyst")).unwrap();
    assert_eq!(rb.rows.len(), 0, "B after GRANT must return 0 rows");
    let rc = db.query_as_role(q_c, Some("analyst")).unwrap();
    let ids: Vec<i64> = rc.rows.iter().filter_map(|r| r[0].as_i64()).collect();
    assert_eq!(ids, vec![1, 2, 3], "C after GRANT must return [1,2,3]");
}

// ============================================================================
// Custom-table TTL enforces DELETE [WHERE...] and rejects unsupported clauses
// ============================================================================

#[test]
fn custom_table_ttl_strict_validation_delete_where_and_compaction() {
    let g = DirGuard(temp_dir("tra9_ttl"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    let now_s = (now_unix_nanos() / 1_000_000_000) as i64;
    let old_5d = now_s - 5 * 86_400;
    let old_40d = now_s - 40 * 86_400;

    // Cases 1, 3, and reversed order contain unsupported TO VOLUME clauses -> MUST be rejected at
    // BOTH CREATE TABLE and ALTER TABLE ... MODIFY TTL (never accepted and then silently deleting rows!).
    let unsupported_ttls = [
        ("case1_move_only", "ts + INTERVAL 1 DAY TO VOLUME 'cold'"),
        (
            "case3_move_then_delete",
            "ts + INTERVAL 1 DAY TO VOLUME 'cold', ts + INTERVAL 30 DAY DELETE",
        ),
        (
            "reversed_delete_then_move",
            "ts + INTERVAL 30 DAY DELETE, ts + INTERVAL 1 DAY TO VOLUME 'cold'",
        ),
        ("recompress_only", "ts + INTERVAL 1 DAY RECOMPRESS CODEC(ZSTD)"),
        ("to_disk_only", "ts + INTERVAL 1 DAY TO DISK 's3'"),
        ("group_by_ttl", "ts + INTERVAL 1 DAY GROUP BY id SET msg = max(msg)"),
        ("unknown_col", "nonexistent_ts + INTERVAL 1 DAY DELETE"),
    ];

    for (idx, (label, ttl_clause)) in unsupported_ttls.iter().enumerate() {
        // CREATE TABLE path must fail closed
        let create_sql = format!(
            "CREATE TABLE t_bad_c_{idx} (id Int64, ts Int64, msg String) \
             ENGINE = MergeTree ORDER BY id TTL {ttl_clause}"
        );
        assert!(
            db.query(&create_sql).is_err(),
            "TRA-9 CREATE TABLE ({label}) must fail closed for unsupported TTL: {ttl_clause}"
        );

        // ALTER ... MODIFY TTL path must fail closed and leave existing rows untouched on OPTIMIZE & VACUUM
        let tbl = format!("t_bad_a_{idx}");
        db.query(&format!(
            "CREATE TABLE {tbl} (id Int64, ts Int64, msg String) ENGINE = MergeTree ORDER BY id"
        ))
        .unwrap();
        db.query(&format!(
            "INSERT INTO {tbl} (id, ts, msg) VALUES (1, {old_5d}, 'keep5'), (2, {old_40d}, 'keep40')"
        ))
        .unwrap();
        db.custom_tables().flush_table(&tbl).unwrap();

        let alter_sql = format!("ALTER TABLE {tbl} MODIFY TTL {ttl_clause}");
        assert!(
            db.query(&alter_sql).is_err(),
            "TRA-9 ALTER MODIFY TTL ({label}) must fail closed for unsupported TTL: {ttl_clause}"
        );
        db.query(&format!("OPTIMIZE TABLE {tbl} FINAL")).unwrap();
        db.query(&format!("VACUUM TABLE {tbl}")).unwrap();
        let cnt = db
            .query(&format!("SELECT COUNT(*) FROM {tbl}"))
            .unwrap()
            .rows[0][0]
            .as_i64()
            .unwrap();
        assert_eq!(cnt, 2, "TRA-9 ({label}) rejected MODIFY TTL must preserve all rows");
    }

    // Case 2 (`DELETE WHERE cond`): tested via BOTH CREATE and ALTER MODIFY TTL, triggered by BOTH
    // OPTIMIZE TABLE FINAL and VACUUM TABLE!
    for (mode_idx, (via_alter, compact_cmd)) in [
        (false, "OPTIMIZE TABLE"),
        (false, "VACUUM TABLE"),
        (true, "OPTIMIZE TABLE"),
        (true, "VACUUM TABLE"),
    ]
    .iter()
    .enumerate()
    {
        let tbl = format!("t_del_where_{mode_idx}");
        if *via_alter {
            db.query(&format!(
                "CREATE TABLE {tbl} (id Int64, ts Int64, msg String) ENGINE = MergeTree ORDER BY id"
            ))
            .unwrap();
            db.query(&format!(
                "ALTER TABLE {tbl} MODIFY TTL ts + INTERVAL 1 DAY DELETE WHERE msg = 'drop'"
            ))
            .unwrap();
        } else {
            db.query(&format!(
                "CREATE TABLE {tbl} (id Int64, ts Int64, msg String) ENGINE = MergeTree ORDER BY id \
                 TTL ts + INTERVAL 1 DAY DELETE WHERE msg = 'drop'"
            ))
            .unwrap();
        }
        db.query(&format!(
            "INSERT INTO {tbl} (id, ts, msg) VALUES (1, {old_5d}, 'keep'), (2, {old_5d}, 'drop'), (3, {now_s}, 'drop')"
        ))
        .unwrap();
        db.custom_tables().flush_table(&tbl).unwrap();

        let cmd = if *compact_cmd == "OPTIMIZE TABLE" {
            format!("OPTIMIZE TABLE {tbl} FINAL")
        } else {
            format!("VACUUM TABLE {tbl}")
        };
        db.query(&cmd).unwrap();

        let res = db
            .query(&format!("SELECT id FROM {tbl} ORDER BY id"))
            .unwrap();
        let ids: Vec<i64> = res.rows.iter().filter_map(|r| r[0].as_i64()).collect();
        assert_eq!(
            ids,
            vec![1, 3],
            "TRA-9 Case 2 ({compact_cmd}, via_alter={via_alter}) must evict ONLY expired msg='drop' row (id=2), keeping id=1 and live id=3"
        );
    }

    // Multi-rule DELETE TTL: rule 1 drops msg='fast' after 1 day; rule 2 drops everything after 30 days.
    db.query(
        "CREATE TABLE t_multi_del (id Int64, ts Int64, msg String) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 1 DAY DELETE WHERE msg = 'fast', toDateTime(ts) + INTERVAL 30 DAY DELETE",
    )
    .unwrap();
    db.query(&format!(
        "INSERT INTO t_multi_del VALUES \
         (1, {old_5d}, 'fast'), (2, {old_5d}, 'slow'), (3, {old_40d}, 'slow'), (4, {now_s}, 'fast')"
    ))
    .unwrap();
    db.custom_tables().flush_table("t_multi_del").unwrap();
    db.query("OPTIMIZE TABLE t_multi_del FINAL").unwrap();
    let multi_ids: Vec<i64> = db
        .query("SELECT id FROM t_multi_del ORDER BY id")
        .unwrap()
        .rows
        .iter()
        .filter_map(|r| r[0].as_i64())
        .collect();
    assert_eq!(
        multi_ids,
        vec![2, 4],
        "TRA-9 multi-rule DELETE TTL must enforce each rule independently"
    );
}

// ============================================================================
// Calendar-exact DATE_TRUNC across 10,000 timestamps (1900..2100) + all 4 forms
// ============================================================================

/// Independent civil-calendar reference implementation (Howard Hinnant algorithm).
fn ref_civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u32, d as u32)
}

fn ref_days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = (y - era * 400) as u64;
    let m64 = m as u64;
    let doy = (153 * (if m64 > 2 { m64 - 3 } else { m64 + 9 }) + 2) / 5 + (d as u64) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + (doe as i64) - 719_468
}

fn ref_date_trunc_ns(ts_ns: i64, unit: &str) -> i64 {
    const DAY_NS: i64 = 86_400_000_000_000;
    match unit {
        "microsecond" => ts_ns.div_euclid(1_000) * 1_000,
        "millisecond" => ts_ns.div_euclid(1_000_000) * 1_000_000,
        "second" => ts_ns.div_euclid(1_000_000_000) * 1_000_000_000,
        "minute" => ts_ns.div_euclid(60_000_000_000) * 60_000_000_000,
        "hour" => ts_ns.div_euclid(3_600_000_000_000) * 3_600_000_000_000,
        "day" => ts_ns.div_euclid(DAY_NS) * DAY_NS,
        "week" => {
            let days = ts_ns.div_euclid(DAY_NS);
            let dow_mon = (days + 3).rem_euclid(7);
            (days - dow_mon) * DAY_NS
        }
        "month" => {
            let days = ts_ns.div_euclid(DAY_NS);
            let (y, m, _) = ref_civil_from_days(days);
            ref_days_from_civil(y, m, 1) * DAY_NS
        }
        "quarter" => {
            let days = ts_ns.div_euclid(DAY_NS);
            let (y, m, _) = ref_civil_from_days(days);
            let qm = ((m - 1) / 3) * 3 + 1;
            ref_days_from_civil(y, qm, 1) * DAY_NS
        }
        "year" => {
            let days = ts_ns.div_euclid(DAY_NS);
            let (y, _, _) = ref_civil_from_days(days);
            ref_days_from_civil(y, 1, 1) * DAY_NS
        }
        _ => panic!("unknown ref unit {unit}"),
    }
}

fn ns_to_iso_utc(ts_ns: i64) -> String {
    let total_secs = ts_ns.div_euclid(1_000_000_000);
    let frac_ns = ts_ns.rem_euclid(1_000_000_000);
    let days = total_secs.div_euclid(86_400);
    let secs_in_day = total_secs.rem_euclid(86_400);
    let (y, m, d) = ref_civil_from_days(days);
    let h = secs_in_day / 3600;
    let mi = (secs_in_day % 3600) / 60;
    let s = secs_in_day % 60;
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02}:{s:02}.{frac_ns:09}")
}

#[test]
fn date_trunc_calendar_exact_10000_timestamps_all_four_forms() {
    let g = DirGuard(temp_dir("tra10_date_trunc"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Repro 1-3: exact expected values on 2024-03-15
    assert_eq!(
        db.query("SELECT DATE_TRUNC('month', '2024-03-15 12:00:00')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1_709_251_200_000_000_000),
        "TRA-10 repro 1 (month)"
    );
    assert_eq!(
        db.query("SELECT DATE_TRUNC('week', '2024-03-15 12:00:00')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1_710_115_200_000_000_000),
        "TRA-10 repro 2 (week = Mon 2024-03-11)"
    );
    assert_eq!(
        db.query("SELECT DATE_TRUNC('quarter', '2024-03-15 12:34:56')")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1_704_067_200_000_000_000),
        "TRA-10 repro 3 (quarter = 2024-01-01)"
    );
    // Unknown unit MUST return an error (NOT fall back to 1 second!)
    assert!(
        db.query("SELECT DATE_TRUNC('bogus', '2024-03-15 12:34:56')")
            .is_err(),
        "TRA-10 DATE_TRUNC('bogus', ...) must return an error"
    );

    // Repro 4-5: 1,000 spans over 3 days of 2024 -> vectorized GROUP BY year == 1 row,
    // and toStartOfWeek GROUP BY matches SELECT DISTINCT toStartOfWeek & toMonday!
    let base_2024_ns: u64 = 1_710_460_800_000_000_000; // 2024-03-15 00:00:00 UTC (Friday)
    let mut repro_spans = Vec::with_capacity(1_000);
    for i in 0..1_000u64 {
        let start_ns = base_2024_ns + i * 259_200_000_000; // spans 3 days (Fri..Mon boundary!)
        repro_spans.push(Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "dt_repro".into(),
            start_ns,
            end_ns: start_ns + 1_000_000,
            ..Default::default()
        });
    }
    db.ingest_spans(repro_spans).unwrap();
    db.flush().unwrap();

    let r4 = db
        .query("SELECT DATE_TRUNC('year', start_ns) AS y, count(*) FROM spans GROUP BY y")
        .unwrap();
    assert_eq!(r4.rows.len(), 1, "TRA-10 repro 4: expected 1 year bucket");
    assert_eq!(r4.rows[0][0].as_i64(), Some(1_704_067_200_000_000_000));
    assert_eq!(r4.rows[0][1].as_i64(), Some(1_000));

    let r5_gb = db
        .query("SELECT toStartOfWeek(start_ns, 1) AS w, count(*) FROM spans GROUP BY w ORDER BY w")
        .unwrap();
    let r5_dist = db
        .query("SELECT DISTINCT toStartOfWeek(start_ns, 1) AS w FROM spans ORDER BY w")
        .unwrap();
    let r5_mon = db
        .query("SELECT DISTINCT toMonday(start_ns) AS w FROM spans ORDER BY w")
        .unwrap();
    let gb_weeks: Vec<i64> = r5_gb.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    let dist_weeks: Vec<i64> = r5_dist.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    let mon_weeks: Vec<i64> = r5_mon.rows.iter().map(|r| r[0].as_i64().unwrap()).collect();
    assert_eq!(gb_weeks, dist_weeks, "TRA-10 repro 5: GROUP BY toStartOfWeek(x, 1) must match DISTINCT");
    assert_eq!(gb_weeks, mon_weeks, "TRA-10 repro 5: toStartOfWeek(x, 1) must equal toMonday");
    assert_eq!(
        gb_weeks[0], 1_710_115_200_000_000_000,
        "2024-03-15 Friday must truncate to Monday 2024-03-11"
    );

    // Property test: 10,000 deterministic timestamps from 1900-01-01 to 2100-12-31
    // (explicitly including month ends, leap days, century boundaries, and negative epochs!)
    let mut timestamps_all: Vec<i64> = Vec::with_capacity(10_000);
    let edge_dates: &[(i64, u32, u32, i64, i64, i64, i64)] = &[
        (1900, 1, 1, 0, 0, 0, 0),
        (1900, 2, 28, 23, 59, 59, 999_999_999),
        (1900, 3, 1, 0, 0, 0, 1),
        (1904, 2, 29, 12, 34, 56, 789_123_456),
        (1969, 12, 31, 23, 59, 59, 500_000_000),
        (1969, 12, 31, 23, 59, 59, 999_999_999),
        (1970, 1, 1, 0, 0, 0, 0),
        (1970, 1, 1, 0, 0, 0, 500_000_000),
        (1970, 1, 4, 23, 59, 59, 999_999_999),
        (1970, 1, 5, 0, 0, 0, 0),
        (1971, 6, 15, 8, 15, 30, 123_456_789),
        (1999, 12, 31, 23, 59, 59, 999_999_999),
        (2000, 2, 29, 0, 0, 0, 0),
        (2000, 2, 29, 23, 59, 59, 999_999_999),
        (2024, 2, 29, 15, 45, 12, 345_678_901),
        (2024, 3, 31, 23, 59, 59, 123_456_000),
        (2099, 12, 31, 23, 59, 59, 999_999_999),
        (2100, 2, 28, 23, 59, 59, 999_999_999),
        (2100, 12, 31, 23, 59, 59, 999_999_999),
    ];
    for &(y, m, d, h, mi, s, frac) in edge_dates {
        let secs = ref_days_from_civil(y, m, d) * 86_400 + h * 3600 + mi * 60 + s;
        timestamps_all.push(secs * 1_000_000_000 + frac);
    }
    let min_ns = ref_days_from_civil(1900, 1, 1) * 86_400 * 1_000_000_000;
    let max_ns = (ref_days_from_civil(2100, 12, 31) * 86_400 + 86_399) * 1_000_000_000 + 999_999_999;
    let span_range = (max_ns as i128 - min_ns as i128) as u128;
    let mut seed: u64 = 0x9e37_79b9_7f4a_7c15;
    while timestamps_all.len() < 10_000 {
        // SplitMix64 deterministic PRNG
        seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let off = ((z as u128) * span_range) >> 64;
        timestamps_all.push((min_ns as i128 + off as i128) as i64);
    }

    let units = [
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

    // Form (a): Scalar SELECT over edge cases (including negative epochs & leap days) + random samples
    for &ts in timestamps_all.iter().take(60) {
        let iso = ns_to_iso_utc(ts);
        let exprs: Vec<String> = units
            .iter()
            .map(|u| format!("DATE_TRUNC('{u}', '{iso}')"))
            .collect();
        let qr = db.query(&format!("SELECT {}", exprs.join(", "))).unwrap();
        for (ui, &u) in units.iter().enumerate() {
            let got = qr.rows[0][ui].as_i64().unwrap();
            let want = ref_date_trunc_ns(ts, u);
            assert_eq!(got, want, "TRA-10 form (a) scalar mismatch for unit={u} ts={iso}");
        }
    }

    // Form (d): Custom `.ctseg` table storing ALL 10,000 timestamps (1900..2100 incl. negative epochs!)
    db.query("CREATE TABLE dt_prop (id Int64, ts_iso String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let mut ndjson = String::with_capacity(10_000 * 64);
    for (idx, &ts) in timestamps_all.iter().enumerate() {
        let iso = ns_to_iso_utc(ts);
        ndjson.push_str(&format!("{{\"id\":{idx},\"ts_iso\":\"{iso}\"}}\n"));
    }
    db.custom_tables()
        .insert_json_each_row_columnar("dt_prop", ndjson.as_bytes())
        .unwrap();
    db.custom_tables().flush_table("dt_prop").unwrap();

    // Check all 10 units on ALL 10,000 custom-table rows in a single 10-column query!
    let proj: Vec<String> = units
        .iter()
        .enumerate()
        .map(|(i, u)| format!("DATE_TRUNC('{u}', ts_iso) AS u{i}"))
        .collect();
    let qr_ct = db
        .query(&format!(
            "SELECT id, {} FROM dt_prop ORDER BY id",
            proj.join(", ")
        ))
        .unwrap();
    assert_eq!(qr_ct.rows.len(), 10_000);
    for row in &qr_ct.rows {
        let idx = row[0].as_i64().unwrap() as usize;
        let ts = timestamps_all[idx];
        for (ui, &u) in units.iter().enumerate() {
            let got = row[ui + 1].as_i64().unwrap();
            let want = ref_date_trunc_ns(ts, u);
            assert_eq!(
                got, want,
                "TRA-10 form (d) custom table mismatch idx={idx} unit={u} ts={}",
                ns_to_iso_utc(ts)
            );
        }
    }
    // Also check GROUP BY DATE_TRUNC(u, ts_iso) over the 10,000 custom-table rows for year/quarter/month/week/minute!
    for &u in &["year", "quarter", "month", "week", "minute"] {
        let mut expected_counts: HashMap<i64, i64> = HashMap::new();
        for &ts in &timestamps_all {
            *expected_counts.entry(ref_date_trunc_ns(ts, u)).or_default() += 1;
        }
        let qr = db
            .query(&format!(
                "SELECT DATE_TRUNC('{u}', ts_iso) AS b, COUNT(*) FROM dt_prop GROUP BY b"
            ))
            .unwrap();
        assert_eq!(
            qr.rows.len(),
            expected_counts.len(),
            "TRA-10 custom table GROUP BY bucket count mismatch for unit={u}"
        );
        for row in &qr.rows {
            let b = row[0].as_i64().unwrap();
            let c = row[1].as_i64().unwrap();
            assert_eq!(
                expected_counts.get(&b).copied(),
                Some(c),
                "TRA-10 custom table GROUP BY count mismatch for unit={u} bucket={b}"
            );
        }
    }

    // Forms (b) & (c): Separate DB with 10,000 spans covering 1970-01-01..2100-12-31 (`start_ns > 0`,
    // since `start_ns == 0` is the Span ingest unset-timestamp sentinel; `ts == 0` is verified in forms (a) & (d)!)
    let g_sp = DirGuard(temp_dir("tra10_spans"));
    let db_sp = TrajectDb::open(DbConfig::new(&g_sp.0)).unwrap();
    let mut pos_timestamps: Vec<i64> = timestamps_all
        .iter()
        .copied()
        .filter(|&t| t > 0)
        .collect();
    // Add extra positive timestamps so we have a full 10,000 spans (incl. near-1970 values!)
    let mut s2: u64 = 0x1234_5678_9abc_def0;
    let pos_max = max_ns as u128;
    while pos_timestamps.len() < 10_000 {
        s2 = s2.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = s2;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        let ts = ((((z as u128) * pos_max) >> 64) as i64).max(1);
        pos_timestamps.push(ts);
    }
    let spans: Vec<Span> = pos_timestamps
        .iter()
        .map(|&ts| Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            name: "dt_prop_sp".into(),
            start_ns: ts as u64,
            end_ns: (ts as u64).saturating_add(100),
            ..Default::default()
        })
        .collect();
    db_sp.ingest_spans(spans).unwrap();
    db_sp.flush().unwrap();

    for &u in &units {
        let mut expected_counts: HashMap<i64, i64> = HashMap::new();
        for &ts in &pos_timestamps {
            *expected_counts.entry(ref_date_trunc_ns(ts, u)).or_default() += 1;
        }
        // Form (b): GROUP BY DATE_TRUNC(u, start_ns) over spans (vectorized path!)
        let qr_gb = db_sp
            .query(&format!(
                "SELECT DATE_TRUNC('{u}', start_ns) AS b, count(*) FROM spans GROUP BY b"
            ))
            .unwrap();
        assert_eq!(
            qr_gb.rows.len(),
            expected_counts.len(),
            "TRA-10 form (b) spans GROUP BY bucket count mismatch for unit={u}"
        );
        for row in &qr_gb.rows {
            let b = row[0].as_i64().unwrap();
            let c = row[1].as_i64().unwrap();
            assert_eq!(
                expected_counts.get(&b).copied(),
                Some(c),
                "TRA-10 form (b) spans GROUP BY count mismatch for unit={u} bucket={b}"
            );
        }

        // Form (c): SELECT DISTINCT DATE_TRUNC(u, start_ns) FROM spans (row path!)
        let qr_dist = db_sp
            .query(&format!("SELECT DISTINCT DATE_TRUNC('{u}', start_ns) FROM spans"))
            .unwrap();
        assert_eq!(
            qr_dist.rows.len(),
            expected_counts.len(),
            "TRA-10 form (c) spans DISTINCT bucket count mismatch for unit={u}"
        );
        for row in &qr_dist.rows {
            let b = row[0].as_i64().unwrap();
            assert!(
                expected_counts.contains_key(&b),
                "TRA-10 form (c) spans DISTINCT returned unexpected bucket {b} for unit={u}"
            );
        }
    }

    // Verify unknown DATE_TRUNC unit fails on spans GROUP BY too!
    assert!(
        db_sp
            .query("SELECT DATE_TRUNC('bogus', start_ns) AS b, count(*) FROM spans GROUP BY b")
            .is_err(),
        "TRA-10 unknown unit in spans GROUP BY must return error"
    );
}

// ============================================================================
// Regex engine rejects unsupported escapes & propagates errors on every caller
// ============================================================================

#[test]
fn regex_sql_repro_matrix_and_controls() {
    let g = DirGuard(temp_dir("tra12_regex"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // 1. Supported RE2 escapes (\A, \z, \xHH) must return exact RE2 values!
    assert_eq!(
        db.query("SELECT match('foo', E'\\\\Afoo')").unwrap().rows[0][0],
        JsonValue::Bool(true)
    );
    assert_eq!(
        db.query("SELECT match('Afoo', E'\\\\Afoo')").unwrap().rows[0][0],
        JsonValue::Bool(false)
    );
    assert_eq!(
        db.query("SELECT match('foo', E'foo\\\\z')").unwrap().rows[0][0],
        JsonValue::Bool(true)
    );
    assert_eq!(
        db.query("SELECT match('fooz', E'foo\\\\z')").unwrap().rows[0][0],
        JsonValue::Bool(false)
    );
    assert_eq!(
        db.query("SELECT match('A', E'\\\\x41')").unwrap().rows[0][0],
        JsonValue::Bool(true)
    );
    assert_eq!(
        db.query("SELECT match('x41', E'\\\\x41')").unwrap().rows[0][0],
        JsonValue::Bool(false)
    );
    assert_eq!(
        db.query("SELECT extract('id=A7', E'\\\\x41(\\\\d)')")
            .unwrap()
            .rows[0][0],
        JsonValue::String("7".into())
    );
    assert_eq!(
        db.query("SELECT replaceRegexpAll('A', E'\\\\x41', 'Z')")
            .unwrap()
            .rows[0][0],
        JsonValue::String("Z".into())
    );

    // 2. Unsupported escapes (\b, \B, \p{L}) and backreferences (\1) MUST raise query errors
    //    across ALL regex callers (match, REGEXP, ~, extract, extractAll, countMatches, replaceRegexpAll)!
    for sql in [
        "SELECT match('an ERROR here', E'\\\\bERROR\\\\b')",
        "SELECT 'an ERROR here' REGEXP E'\\\\bERROR\\\\b'",
        "SELECT match('ab', E'a\\\\Bb')",
        "SELECT match('A', E'\\\\p{L}')",
        "SELECT match('a1', E'(a)\\\\1')",
        "SELECT extract('a1', E'(a)\\\\1')",
        "SELECT extractAll('a1', E'(a)\\\\1')",
        "SELECT countMatches('a1', E'(a)\\\\1')",
        "SELECT replaceRegexpAll('a1', E'(a)\\\\1', 'Z')",
        "SELECT match('1', E'[\\\\1]')",
    ] {
        let res = db.query(sql);
        assert!(
            res.is_err(),
            "TRA-12 unsupported regex escape MUST error for `{sql}`, got {res:?}"
        );
    }

    // 3. Non-constant pattern (from a table column!) MUST ALSO raise a query error — never NULL/''/unchanged!
    db.query("CREATE TABLE re_pats (hay String, pat String) ENGINE = MergeTree ORDER BY hay")
        .unwrap();
    db.query("INSERT INTO re_pats VALUES ('a1', E'(a)\\\\1')")
        .unwrap();
    for sql in [
        "SELECT match(hay, pat) FROM re_pats",
        "SELECT hay ~ pat FROM re_pats",
        "SELECT extract(hay, pat) FROM re_pats",
        "SELECT extractAll(hay, pat) FROM re_pats",
        "SELECT countMatches(hay, pat) FROM re_pats",
        "SELECT replaceRegexpAll(hay, pat, 'Z') FROM re_pats",
    ] {
        let res = db.query(sql);
        assert!(
            res.is_err(),
            "TRA-12 non-constant invalid pattern MUST error for `{sql}`, got {res:?}"
        );
    }

    // 4. Controls: escaped punctuation stays literal
    assert_eq!(
        db.query("SELECT match('a.b', E'a\\\\.b')").unwrap().rows[0][0],
        JsonValue::Bool(true)
    );
    assert_eq!(
        db.query("SELECT match('axb', E'a\\\\.b')").unwrap().rows[0][0],
        JsonValue::Bool(false)
    );
}

// ============================================================================
// CREATE ENCRYPTION KEY without a master key must fail closed
// ============================================================================

#[test]
fn named_encryption_keys_rejected_without_master_keyring() {
    // Full WAL and flushed restart cases are covered in e2e_named_key_persistence;
    // this test verifies rejected DDL and clean reopen without a master key.
    let g = DirGuard(temp_dir("tra16_ddl"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    assert!(!db.has_key_ring(), "TRA-16 must open with no master key");

    // SQL CREATE ENCRYPTION KEY (no FROM SECRET) must fail closed!
    let sql_err = db.query("CREATE ENCRYPTION KEY 'pii'");
    assert!(
        matches!(sql_err, Err(DbError::PermissionDenied(_))),
        "TRA-16: CREATE ENCRYPTION KEY without master key must fail closed, got {sql_err:?}"
    );

    // SQL CREATE ENCRYPTION KEY ... FROM SECRET must also fail closed!
    let secret_err = db.query("CREATE ENCRYPTION KEY 'pii' FROM SECRET 'pass'");
    assert!(
        matches!(secret_err, Err(DbError::PermissionDenied(_))),
        "TRA-16: CREATE ENCRYPTION KEY FROM SECRET without master key must fail closed, got {secret_err:?}"
    );

    // Rust API create_named_encryption_key must also fail closed!
    let api_err = db.create_named_encryption_key("pii", [0x5Au8; 32]);
    assert!(
        matches!(api_err, Err(DbError::PermissionDenied(_))),
        "TRA-16: Rust API create_named_encryption_key without master key must fail closed, got {api_err:?}"
    );

    // CREATE TABLE ... ENCRYPTED WITH KEY must also fail closed!
    let tbl_err = db.query(
        "CREATE TABLE t (id UInt64, s String ENCRYPTED WITH KEY 'pii') ENGINE = MergeTree() ORDER BY id",
    );
    assert!(
        matches!(tbl_err, Err(DbError::PermissionDenied(_))),
        "TRA-16: CREATE TABLE ENCRYPTED WITH KEY without master key must fail closed, got {tbl_err:?}"
    );

    drop(db);
    // Reopening cleanly with the same config succeeds with zero unrecoverable state.
    let db2 = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    assert!(!db2.has_key_ring());
}

// ============================================================================
// PGwire TCP + Arrow Flight SQL refuse non-transactional writes with SQLSTATE 0A000
// ============================================================================

fn pg_connect(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    // StartupMessage (v3.0, user=postgres, database=default)
    let mut body = Vec::new();
    body.extend_from_slice(&196608u32.to_be_bytes());
    body.extend_from_slice(b"user\0postgres\0database\0default\0\0");
    let len = (body.len() + 4) as u32;
    s.write_all(&len.to_be_bytes()).unwrap();
    s.write_all(&body).unwrap();
    s.flush().unwrap();
    loop {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).unwrap();
        let tag = hdr[0];
        let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut payload = vec![0u8; mlen];
        if mlen > 0 {
            s.read_exact(&mut payload).unwrap();
        }
        if tag == b'Z' {
            break;
        }
        assert_ne!(tag, b'E', "PG startup error: {}", String::from_utf8_lossy(&payload));
    }
    s
}

fn pg_query(s: &mut TcpStream, sql: &str) -> (Option<String>, Vec<Vec<String>>) {
    let mut msg = Vec::with_capacity(sql.len() + 6);
    msg.push(b'Q');
    msg.extend_from_slice(&((sql.len() + 5) as u32).to_be_bytes());
    msg.extend_from_slice(sql.as_bytes());
    msg.push(0);
    s.write_all(&msg).unwrap();
    s.flush().unwrap();

    let mut err_code: Option<String> = None;
    let mut rows: Vec<Vec<String>> = Vec::new();
    loop {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).unwrap();
        let tag = hdr[0];
        let mlen = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize - 4;
        let mut body = vec![0u8; mlen];
        if mlen > 0 {
            s.read_exact(&mut body).unwrap();
        }
        match tag {
            b'D' => {
                let n = u16::from_be_bytes([body[0], body[1]]) as usize;
                let mut pos = 2usize;
                let mut row = Vec::with_capacity(n);
                for _ in 0..n {
                    let flen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if flen < 0 {
                        row.push("NULL".into());
                    } else {
                        let u = flen as usize;
                        row.push(String::from_utf8_lossy(&body[pos..pos + u]).to_string());
                        pos += u;
                    }
                }
                rows.push(row);
            }
            b'E' => {
                let mut pos = 0usize;
                while pos < body.len() && body[pos] != 0 {
                    let f = body[pos];
                    pos += 1;
                    let z = body[pos..].iter().position(|&b| b == 0).unwrap_or(body.len() - pos);
                    let v = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
                    pos += z + 1;
                    if f == b'C' {
                        err_code = Some(v);
                    }
                }
            }
            b'Z' => break,
            _ => {}
        }
    }
    (err_code, rows)
}

// Minimal HTTP/2 + gRPC helper for Flight SQL tests
const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

fn h2_write(s: &mut TcpStream, ftype: u8, flags: u8, sid: u32, payload: &[u8]) {
    let l = payload.len();
    let hdr = [
        ((l >> 16) & 0xff) as u8,
        ((l >> 8) & 0xff) as u8,
        (l & 0xff) as u8,
        ftype,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    s.write_all(&hdr).unwrap();
    if !payload.is_empty() {
        s.write_all(payload).unwrap();
    }
}

fn h2_read(s: &mut TcpStream) -> Option<(u8, u8, u32, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    s.read_exact(&mut hdr).ok()?;
    let l = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let mut buf = vec![0u8; l];
    if l > 0 {
        s.read_exact(&mut buf).ok()?;
    }
    Some((
        hdr[3],
        hdr[4],
        u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]),
        buf,
    ))
}

fn hpack_int(out: &mut Vec<u8>, bits: u8, mask: u8, mut v: usize) {
    let maxp = (1usize << bits) - 1;
    if v < maxp {
        out.push(mask | (v as u8));
    } else {
        out.push(mask | (maxp as u8));
        v -= maxp;
        while v >= 128 {
            out.push(((v & 0x7f) as u8) | 0x80);
            v >>= 7;
        }
        out.push(v as u8);
    }
}

fn hpack_lit(out: &mut Vec<u8>, k: &str, v: &str) {
    out.push(0x00);
    hpack_int(out, 7, 0, k.len());
    out.extend_from_slice(k.as_bytes());
    hpack_int(out, 7, 0, v.len());
    out.extend_from_slice(v.as_bytes());
}

fn hpack_dec_int(d: &[u8], p: &mut usize, bits: u8) -> Option<usize> {
    let mask = ((1u16 << bits) - 1) as u8;
    let mut v = (d.get(*p)? & mask) as usize;
    *p += 1;
    if v < mask as usize {
        return Some(v);
    }
    let mut sh = 0u32;
    loop {
        let b = *d.get(*p)?;
        *p += 1;
        v += ((b & 0x7f) as usize) << sh;
        if (b & 0x80) == 0 {
            return Some(v);
        }
        sh += 7;
    }
}

fn hpack_dec_str(d: &[u8], p: &mut usize) -> Option<String> {
    let l = hpack_dec_int(d, p, 7)?;
    let s = String::from_utf8(d.get(*p..*p + l)?.to_vec()).ok()?;
    *p += l;
    Some(s)
}

fn flight_grpc_call(addr: &str, path: &str, proto: &[u8]) -> (u32, String, Vec<Vec<u8>>) {
    let mut s = TcpStream::connect(addr).expect("connect flight grpc");
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    s.write_all(H2_PREFACE).unwrap();
    h2_write(&mut s, 0x4, 0, 0, &[]);

    let mut hdrs = Vec::new();
    hpack_lit(&mut hdrs, ":method", "POST");
    hpack_lit(&mut hdrs, ":scheme", "http");
    hpack_lit(&mut hdrs, ":path", path);
    hpack_lit(&mut hdrs, "content-type", "application/grpc");
    h2_write(&mut s, 0x1, 0x4, 1, &hdrs);

    let mut frame = Vec::with_capacity(5 + proto.len());
    frame.push(0);
    frame.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    frame.extend_from_slice(proto);
    h2_write(&mut s, 0x0, 0x1, 1, &frame);
    s.flush().unwrap();

    let mut resp_hdrs = HashMap::new();
    let mut resp_data = Vec::new();
    while let Some((ft, fl, sid, pl)) = h2_read(&mut s) {
        if ft == 0x4 && (fl & 0x1) == 0 {
            h2_write(&mut s, 0x4, 0x1, 0, &[]);
            let _ = s.flush();
        } else if sid == 1 && ft == 0x1 {
            let mut pos = 0usize;
            while pos < pl.len() {
                let b = pl[pos];
                if (b & 0x80) != 0 {
                    let _ = hpack_dec_int(&pl, &mut pos, 7);
                } else {
                    let bits = if (b & 0x40) != 0 { 6 } else if (b & 0x20) != 0 { 5 } else { 4 };
                    let idx = hpack_dec_int(&pl, &mut pos, bits).unwrap_or(0);
                    if bits == 5 {
                        continue;
                    }
                    let k = if idx == 0 { hpack_dec_str(&pl, &mut pos).unwrap_or_default() } else { String::new() };
                    let v = hpack_dec_str(&pl, &mut pos).unwrap_or_default();
                    if !k.is_empty() {
                        resp_hdrs.insert(k.to_ascii_lowercase(), v);
                    }
                }
            }
            if (fl & 0x1) != 0 {
                break;
            }
        } else if sid == 1 && ft == 0x0 {
            resp_data.extend_from_slice(&pl);
            if (fl & 0x1) != 0 {
                break;
            }
        }
    }
    let st = resp_hdrs
        .get("grpc-status")
        .and_then(|v| v.parse::<u32>().ok())
        .unwrap_or(0);
    let msg = resp_hdrs.get("grpc-message").cloned().unwrap_or_default();
    let mut msgs = Vec::new();
    let mut p = 0usize;
    while p + 5 <= resp_data.len() {
        let mlen = u32::from_be_bytes(resp_data[p + 1..p + 5].try_into().unwrap()) as usize;
        p += 5;
        if p + mlen <= resp_data.len() {
            msgs.push(resp_data[p..p + mlen].to_vec());
        }
        p += mlen;
    }
    (st, msg, msgs)
}

fn pb_any(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut w = ProtoWriter::new();
    w.write_string(1, type_url);
    w.write_bytes(2, value);
    w.into_bytes()
}

#[test]
fn pgwire_and_flight_sql_tx_guard_and_relational_rollback() {
    let g = DirGuard(temp_dir("tra23_tx_wire"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // Seed all 5 non-transactional targets + 1 plain relational control table
    db.query("CREATE TABLE t_mt (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("CREATE TABLE IF NOT EXISTS t_ine (id INTEGER)")
        .unwrap();
    db.query("CREATE TABLE r_ctrl (id INTEGER PRIMARY KEY)")
        .unwrap();

    let tid_x = TraceId::new_random();
    let tid_y = TraceId::new_random();
    let sp_x = Span {
        trace_id: tid_x,
        span_id: SpanId::new_random(),
        name: "span_x".into(),
        user_id: "u_x".into(),
        ..Default::default()
    };
    let sp_y = Span {
        trace_id: tid_y,
        span_id: SpanId::new_random(),
        name: "span_y".into(),
        user_id: "u_y".into(),
        ..Default::default()
    };
    db.ingest_spans(vec![sp_x, sp_y]).unwrap();
    let sc_json = trajectdb::codec::json::parse(&format!(
        "{{\"trace_id\":\"{}\",\"name\":\"quality\",\"value_num\":0.95}}",
        tid_y.to_hex()
    ))
    .unwrap();
    db.ingest_scores_as_role(vec![EvalScore::from_json(&sc_json).unwrap()], None)
        .unwrap();
    db.flush().unwrap();

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let flight = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // ── PART 1: Real PGwire TCP client ───────────────────────────────────────
    let mut conn = pg_connect(&pg.addr);

    let targets: Vec<(&str, String, String)> = vec![
        ("MergeTree", "INSERT INTO t_mt VALUES (1)".into(), "INSERT INTO t_mt VALUES (2)".into()),
        ("IF_NOT_EXISTS", "INSERT INTO t_ine VALUES (1)".into(), "INSERT INTO t_ine VALUES (2)".into()),
        (
            "DELETE_SPANS",
            format!("DELETE FROM spans WHERE trace_id = '{}'", tid_x.to_hex()),
            format!("DELETE FROM spans WHERE trace_id = '{}'", tid_y.to_hex()),
        ),
        (
            "ALTER_SPANS_DELETE",
            format!("ALTER TABLE spans DELETE WHERE trace_id = '{}'", tid_x.to_hex()),
            format!("ALTER TABLE spans DELETE WHERE trace_id = '{}'", tid_y.to_hex()),
        ),
        (
            "PURGE_TRACE",
            format!("PURGE TRACE '{}'", tid_y.to_hex()),
            format!("PURGE TRACE '{}'", tid_x.to_hex()),
        ),
    ];

    for (label, stmt_a, stmt_b) in &targets {
        // Flow 1: BEGIN; write A; ROLLBACK -> must return SQLSTATE 0A000 with zero data change
        assert_eq!(pg_query(&mut conn, "BEGIN").0, None);
        let (code_a, _) = pg_query(&mut conn, stmt_a);
        assert_eq!(
            code_a.as_deref(),
            Some("0A000"),
            "TRA-23 PGwire {label} BEGIN; write must return SQLSTATE 0A000, got {code_a:?}"
        );
        let _ = pg_query(&mut conn, "ROLLBACK");

        // Flow 2: BEGIN; SAVEPOINT s; write A (0A000 -> aborted 25P02); ROLLBACK TO SAVEPOINT s; write B (0A000); ROLLBACK
        assert_eq!(pg_query(&mut conn, "BEGIN").0, None);
        assert_eq!(pg_query(&mut conn, "SAVEPOINT s").0, None);
        let (code_sp_a, _) = pg_query(&mut conn, stmt_a);
        assert_eq!(code_sp_a.as_deref(), Some("0A000"), "TRA-23 PGwire {label} savepoint flow write A");
        // Verify PGwire enters aborted-tx state (`25P02`) until ROLLBACK TO SAVEPOINT clears it
        assert_eq!(pg_query(&mut conn, "SELECT 1").0.as_deref(), Some("25P02"));
        assert_eq!(pg_query(&mut conn, "ROLLBACK TO SAVEPOINT s").0, None);
        let (code_sp_b, _) = pg_query(&mut conn, stmt_b);
        assert_eq!(code_sp_b.as_deref(), Some("0A000"), "TRA-23 PGwire {label} savepoint flow write B");
        let _ = pg_query(&mut conn, "ROLLBACK");
    }

    // Verify ZERO data changed across ALL 5 targets (including BOTH spans AND scores!)
    assert_eq!(db.query("SELECT COUNT(*) FROM t_mt").unwrap().rows[0][0].as_i64(), Some(0));
    assert_eq!(db.query("SELECT COUNT(*) FROM t_ine").unwrap().rows[0][0].as_i64(), Some(0));
    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
    assert_eq!(db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(), Some(1));

    // Plain relational table control over PGwire MUST roll back AND savepoint-rollback cleanly!
    assert_eq!(pg_query(&mut conn, "BEGIN").0, None);
    assert_eq!(pg_query(&mut conn, "INSERT INTO r_ctrl VALUES (10)").0, None);
    assert_eq!(pg_query(&mut conn, "ROLLBACK").0, None);
    assert_eq!(db.query("SELECT COUNT(*) FROM r_ctrl").unwrap().rows[0][0].as_i64(), Some(0));

    assert_eq!(pg_query(&mut conn, "BEGIN").0, None);
    assert_eq!(pg_query(&mut conn, "INSERT INTO r_ctrl VALUES (10)").0, None);
    assert_eq!(pg_query(&mut conn, "SAVEPOINT s1").0, None);
    assert_eq!(pg_query(&mut conn, "INSERT INTO r_ctrl VALUES (20)").0, None);
    assert_eq!(pg_query(&mut conn, "ROLLBACK TO SAVEPOINT s1").0, None);
    assert_eq!(pg_query(&mut conn, "COMMIT").0, None);
    let r_ids: Vec<i64> = db
        .query("SELECT id FROM r_ctrl ORDER BY id")
        .unwrap()
        .rows
        .iter()
        .filter_map(|r| r[0].as_i64())
        .collect();
    assert_eq!(r_ids, vec![10], "TRA-23 PGwire relational control must keep only id=10");

    // ── PART 2: Real Arrow Flight SQL gRPC client ────────────────────────────
    let begin_tx = || -> Vec<u8> {
        let mut act = ProtoWriter::new();
        act.write_string(1, "BeginTransaction");
        act.write_bytes(2, &pb_any(FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ, &[]));
        let (st, msg, msgs) = flight_grpc_call(
            &flight.addr,
            "/arrow.flight.protocol.FlightService/DoAction",
            &act.into_bytes(),
        );
        assert_eq!(st, 0, "Flight BeginTransaction failed: {msg}");
        let mut r = ProtoReader::new(&msgs[0]);
        let mut body = Vec::new();
        while let Some((f, wt)) = r.read_tag().unwrap() {
            if f == 1 && wt == WireType::LengthDelimited {
                body = r.read_bytes().unwrap().to_vec();
            } else {
                r.skip(wt).unwrap();
            }
        }
        let mut ra = ProtoReader::new(&body);
        let mut any_val = Vec::new();
        while let Some((f, wt)) = ra.read_tag().unwrap() {
            if f == 2 && wt == WireType::LengthDelimited {
                any_val = ra.read_bytes().unwrap().to_vec();
            } else {
                ra.skip(wt).unwrap();
            }
        }
        let mut rt = ProtoReader::new(&any_val);
        while let Some((f, wt)) = rt.read_tag().unwrap() {
            if f == 1 && wt == WireType::LengthDelimited {
                return rt.read_bytes().unwrap().to_vec();
            }
            rt.skip(wt).unwrap();
        }
        Vec::new()
    };

    let end_tx = |tx: &[u8], action: u64| {
        let mut req = ProtoWriter::new();
        req.write_bytes(1, tx);
        req.write_varint(2, action);
        let mut act = ProtoWriter::new();
        act.write_string(1, "EndTransaction");
        act.write_bytes(2, &pb_any(FLIGHT_SQL_ACTION_END_TRANSACTION_REQ, &req.into_bytes()));
        let (st, msg, _) = flight_grpc_call(
            &flight.addr,
            "/arrow.flight.protocol.FlightService/DoAction",
            &act.into_bytes(),
        );
        assert_eq!(st, 0, "Flight EndTransaction failed: {msg}");
    };

    let flight_update = |sql: &str, tx: &[u8]| -> (u32, String) {
        let mut cmd = ProtoWriter::new();
        cmd.write_string(1, sql);
        cmd.write_bytes(2, tx);
        let mut fd = ProtoWriter::new();
        fd.write_varint(1, 2); // CMD
        fd.write_bytes(2, &pb_any(FLIGHT_SQL_CMD_STATEMENT_UPDATE, &cmd.into_bytes()));
        let mut msg = ProtoWriter::new();
        msg.write_bytes(1, &fd.into_bytes());
        let (st, m, _) = flight_grpc_call(
            &flight.addr,
            "/arrow.flight.protocol.FlightService/DoPut",
            &msg.into_bytes(),
        );
        (st, m)
    };

    for (label, stmt_a, _) in &targets {
        let tx = begin_tx();
        let (st, msg) = flight_update(stmt_a, &tx);
        assert_ne!(
            st, 0,
            "TRA-23 Flight SQL {label} inside active tx must fail closed, got status 0"
        );
        assert!(
            msg.contains("0A000"),
            "TRA-23 Flight SQL {label} error must report SQLSTATE 0A000, got: {msg}"
        );
        end_tx(&tx, 2 /* ROLLBACK */);
    }

    // Verify ZERO data changed after Flight SQL tx attempts
    assert_eq!(db.query("SELECT COUNT(*) FROM t_mt").unwrap().rows[0][0].as_i64(), Some(0));
    assert_eq!(db.query("SELECT COUNT(*) FROM t_ine").unwrap().rows[0][0].as_i64(), Some(0));
    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(2));
    assert_eq!(db.query("SELECT COUNT(*) FROM scores").unwrap().rows[0][0].as_i64(), Some(1));

    // Plain relational control over Flight SQL MUST roll back cleanly!
    let tx_ctrl = begin_tx();
    let (st_c, msg_c) = flight_update("INSERT INTO r_ctrl VALUES (99)", &tx_ctrl);
    assert_eq!(st_c, 0, "Flight SQL relational INSERT failed: {msg_c}");
    end_tx(&tx_ctrl, 2 /* ROLLBACK */);
    let r_ids_after: Vec<i64> = db
        .query("SELECT id FROM r_ctrl ORDER BY id")
        .unwrap()
        .rows
        .iter()
        .filter_map(|r| r[0].as_i64())
        .collect();
    assert_eq!(r_ids_after, vec![10], "TRA-23 Flight SQL relational ROLLBACK must undo id=99");

    flight.stop();
    pg.stop();
}
