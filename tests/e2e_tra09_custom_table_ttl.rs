//! Standalone split E2E verification for TRA-9:
//! Each case is its own `#[test]` using only public APIs that predate the fix
//! so each case fails independently on the pre-fix baseline and passes on HEAD.

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::engine::{DbConfig, TrajectDb};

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
    let dir = std::env::temp_dir().join(format!("trajectdb_tra09_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64
}

#[test]
fn tra09_case1_move_only_ttl_rejected_with_ttl_error() {
    let g = DirGuard(temp_dir("case1"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    let err_create = db
        .query("CREATE TABLE move_only (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id TTL ts + INTERVAL 1 DAY TO VOLUME 'cold'")
        .expect_err("move-only TO VOLUME TTL must be rejected at CREATE TABLE");
    let msg = err_create.to_string();
    assert!(
        msg.contains("TTL") && msg.contains("TO VOLUME"),
        "expected error mentioning TTL and TO VOLUME, got: {msg}"
    );

    db.query("CREATE TABLE move_alter (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let old_ts = now_secs() - 5 * 86_400;
    db.query(&format!("INSERT INTO move_alter VALUES (1, {old_ts})"))
        .unwrap();
    let err_alter = db
        .query("ALTER TABLE move_alter MODIFY TTL ts + INTERVAL 1 DAY TO DISK 's3'")
        .expect_err("move-only TO DISK TTL must be rejected at ALTER MODIFY TTL");
    let amsg = err_alter.to_string();
    assert!(
        amsg.contains("TTL") && amsg.contains("TO DISK"),
        "expected error mentioning TTL and TO DISK, got: {amsg}"
    );
    db.query("VACUUM TABLE move_alter").unwrap();
    let cnt = db
        .query("SELECT COUNT(*) FROM move_alter")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt, 1, "rejected ALTER MODIFY TTL must leave rows intact after VACUUM");
}

#[test]
fn tra09_case2_delete_where_honored_and_subqueries_and_unknown_cols_rejected() {
    let g = DirGuard(temp_dir("case2"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let old_ts = now_secs() - 5 * 86_400;

    // Valid DELETE WHERE predicate keeps non-matching rows on both OPTIMIZE and VACUUM!
    db.query(
        "CREATE TABLE t_where (id Int64, ts Int64, keep Int64) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 1 DAY DELETE WHERE keep = 0",
    )
    .unwrap();
    db.query(&format!(
        "INSERT INTO t_where VALUES (1, {old_ts}, 1), (2, {old_ts}, 0)"
    ))
    .unwrap();
    db.query("OPTIMIZE TABLE t_where FINAL").unwrap();
    let ids: Vec<i64> = db
        .query("SELECT id FROM t_where ORDER BY id")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_i64().unwrap())
        .collect();
    assert_eq!(ids, vec![1], "DELETE WHERE keep = 0 must preserve keep = 1 row on OPTIMIZE");

    // Re-insert an expired row with keep = 0 and verify VACUUM TABLE honors DELETE WHERE too
    db.query(&format!("INSERT INTO t_where VALUES (3, {old_ts}, 0), (4, {old_ts}, 1)"))
        .unwrap();
    db.query("VACUUM TABLE t_where").unwrap();
    let ids_after_vac: Vec<i64> = db
        .query("SELECT id FROM t_where ORDER BY id")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_i64().unwrap())
        .collect();
    assert_eq!(
        ids_after_vac,
        vec![1, 4],
        "DELETE WHERE keep = 0 must preserve keep = 1 rows on VACUUM TABLE"
    );

    // Reject subqueries (NOT IN, NOT EXISTS) in TTL DELETE WHERE at DDL time!
    db.query("CREATE TABLE holds (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    let err_not_in = db
        .query(
            "CREATE TABLE t_sub1 (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
             TTL ts + INTERVAL 1 DAY DELETE WHERE id NOT IN (SELECT id FROM holds)",
        )
        .expect_err("TTL DELETE WHERE with NOT IN subquery must fail at DDL time");
    assert!(
        err_not_in.to_string().contains("TTL") && err_not_in.to_string().contains("subquer"),
        "unexpected NOT IN subquery TTL error: {err_not_in}"
    );

    let err_not_exists = db
        .query(
            "CREATE TABLE t_sub2 (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
             TTL ts + INTERVAL 1 DAY DELETE WHERE NOT EXISTS (SELECT 1 FROM holds h WHERE h.id = id)",
        )
        .expect_err("TTL DELETE WHERE with NOT EXISTS subquery must fail at DDL time");
    assert!(
        err_not_exists.to_string().contains("TTL")
            && err_not_exists.to_string().contains("subquer"),
        "unexpected NOT EXISTS subquery TTL error: {err_not_exists}"
    );

    // Reject unknown column (`typo IS NULL`) in TTL DELETE WHERE at DDL time!
    let err_typo = db
        .query(
            "CREATE TABLE t_typo (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
             TTL ts + INTERVAL 1 DAY DELETE WHERE typo IS NULL",
        )
        .expect_err("TTL DELETE WHERE referencing unknown column 'typo' must fail at DDL time");
    assert!(
        err_typo.to_string().contains("TTL") && err_typo.to_string().contains("typo"),
        "unexpected unknown-col TTL error: {err_typo}"
    );
}

#[test]
fn tra09_case3_move_then_delete_rejected() {
    let g = DirGuard(temp_dir("case3_fwd"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let old_5d = now_secs() - 5 * 86_400;

    // True ticket Case 3: TO VOLUME 1 DAY followed by DELETE 30 DAY.
    // Before the fix this was accepted and used 1 DAY to delete the 5-day-old row!
    let err = db
        .query(
            "CREATE TABLE c3_fwd (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
             TTL ts + INTERVAL 1 DAY TO VOLUME 'cold', ts + INTERVAL 30 DAY DELETE",
        )
        .expect_err("ticket case 3 (TO VOLUME + DELETE) must be rejected at DDL time");
    let msg = err.to_string();
    assert!(
        msg.contains("TTL") && msg.contains("TO VOLUME"),
        "expected TTL TO VOLUME error, got: {msg}"
    );

    // Also verify ALTER MODIFY TTL rejects it and leaves 5-day-old row intact
    db.query("CREATE TABLE c3_fwd_a (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(&format!("INSERT INTO c3_fwd_a VALUES (1, {old_5d})"))
        .unwrap();
    let err_a = db
        .query(
            "ALTER TABLE c3_fwd_a MODIFY TTL ts + INTERVAL 1 DAY TO VOLUME 'cold', ts + INTERVAL 30 DAY DELETE",
        )
        .expect_err("ALTER MODIFY TTL for ticket case 3 must be rejected");
    assert!(
        err_a.to_string().contains("TTL") && err_a.to_string().contains("TO VOLUME"),
        "unexpected ALTER error: {err_a}"
    );
    db.query("OPTIMIZE TABLE c3_fwd_a FINAL").unwrap();
    let cnt = db.query("SELECT COUNT(*) FROM c3_fwd_a").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt, 1, "5-day-old row must survive rejected ticket case 3");
}

#[test]
fn tra09_case3_reversed_delete_then_move_rejected() {
    let g = DirGuard(temp_dir("case3_rev"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let old_5d = now_secs() - 5 * 86_400;

    // Reversed order: DELETE 30 DAY first, then TO VOLUME 1 DAY.
    // Before the fix this was silently accepted at DDL time.
    let err = db
        .query(
            "CREATE TABLE c3_rev (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
             TTL ts + INTERVAL 30 DAY DELETE, ts + INTERVAL 1 DAY TO VOLUME 'cold'",
        )
        .expect_err("reversed order (DELETE + TO VOLUME) must be rejected at DDL time");
    let msg = err.to_string();
    assert!(
        msg.contains("TTL") && msg.contains("TO VOLUME"),
        "expected TTL TO VOLUME error, got: {msg}"
    );

    db.query("CREATE TABLE c3_rev_a (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query(&format!("INSERT INTO c3_rev_a VALUES (1, {old_5d})"))
        .unwrap();
    let err_a = db
        .query(
            "ALTER TABLE c3_rev_a MODIFY TTL ts + INTERVAL 30 DAY DELETE, ts + INTERVAL 1 DAY TO VOLUME 'cold'",
        )
        .expect_err("ALTER MODIFY TTL for reversed order must be rejected");
    assert!(
        err_a.to_string().contains("TTL") && err_a.to_string().contains("TO VOLUME"),
        "unexpected ALTER error: {err_a}"
    );
    db.query("VACUUM TABLE c3_rev_a").unwrap();
    let cnt = db.query("SELECT COUNT(*) FROM c3_rev_a").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt, 1, "5-day-old row must survive rejected reversed order TTL");
}

#[test]
fn tra09_multi_delete_rules_forward_and_reversed_with_vacuum() {
    let g = DirGuard(temp_dir("multi_del"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let d2 = now_secs() - 2 * 86_400; // expired under 1 DAY, NOT expired under 10 DAY
    let d15 = now_secs() - 15 * 86_400; // expired under both

    // Order A: 1 DAY WHERE hot = 0, then 10 DAY DELETE
    db.query(
        "CREATE TABLE m_fwd (id Int64, ts Int64, hot Int64) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 1 DAY DELETE WHERE hot = 0, ts + INTERVAL 10 DAY DELETE",
    )
    .unwrap();
    db.query(&format!(
        "INSERT INTO m_fwd VALUES (1, {d2}, 1), (2, {d2}, 0), (3, {d15}, 1)"
    ))
    .unwrap();
    db.query("OPTIMIZE TABLE m_fwd FINAL").unwrap();
    let fwd_ids: Vec<i64> = db
        .query("SELECT id FROM m_fwd ORDER BY id")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_i64().unwrap())
        .collect();
    assert_eq!(fwd_ids, vec![1], "forward multi-rule DELETE TTL must keep only id=1");

    // Order B (reversed): 10 DAY DELETE first, then 1 DAY DELETE WHERE hot = 0, triggered via VACUUM
    db.query(
        "CREATE TABLE m_rev (id Int64, ts Int64, hot Int64) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 10 DAY DELETE, toDateTime(ts) + INTERVAL 1 DAY DELETE WHERE hot = 0",
    )
    .unwrap();
    db.query(&format!(
        "INSERT INTO m_rev VALUES (1, {d2}, 1), (2, {d2}, 0), (3, {d15}, 1)"
    ))
    .unwrap();
    db.query("VACUUM").unwrap();
    let rev_ids: Vec<i64> = db
        .query("SELECT id FROM m_rev ORDER BY id")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_i64().unwrap())
        .collect();
    assert_eq!(
        rev_ids,
        vec![1],
        "reversed multi-rule DELETE TTL with plain VACUUM must keep only id=1"
    );
}

#[test]
fn tra09_calendar_exact_month_and_year_not_deleted_early() {
    let g = DirGuard(temp_dir("cal_month_year"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    // 1. Calendar-exact MONTH: 7 calendar months always spans >= 212 days (> 7 * 30 = 210 days).
    let now = now_secs();
    let ts_211d_ago = now - 211 * 86_400;
    let ts_220d_ago = now - 220 * 86_400;

    db.query(
        "CREATE TABLE m_cal (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 7 MONTH DELETE",
    )
    .unwrap();
    db.query(&format!(
        "INSERT INTO m_cal VALUES (1, {ts_211d_ago}), (2, {ts_220d_ago})"
    ))
    .unwrap();
    db.query("OPTIMIZE TABLE m_cal FINAL").unwrap();
    let ids: Vec<i64> = db
        .query("SELECT id FROM m_cal ORDER BY id")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_i64().unwrap())
        .collect();
    assert_eq!(
        ids,
        vec![1],
        "calendar-exact 7 MONTH TTL must keep row at now-211d and evict row at now-220d"
    );

    // 2. Calendar-exact YEAR: any 4-year span in the 2000s contains a leap day (1461 days > 4 * 365 = 1460 days).
    // So `now - 1460d - 12h` was deleted early by 365-day math, while calendar-exact 4 YEAR keeps it!
    let ts_1460d12h_ago = now - 1460 * 86_400 - 12 * 3_600;
    let ts_1463d_ago = now - 1463 * 86_400;

    db.query(
        "CREATE TABLE y_cal (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 4 YEAR DELETE",
    )
    .unwrap();
    db.query(&format!(
        "INSERT INTO y_cal VALUES (1, {ts_1460d12h_ago}), (2, {ts_1463d_ago})"
    ))
    .unwrap();
    db.query("OPTIMIZE TABLE y_cal FINAL").unwrap();
    let y_ids: Vec<i64> = db
        .query("SELECT id FROM y_cal ORDER BY id")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_i64().unwrap())
        .collect();
    assert_eq!(
        y_ids,
        vec![1],
        "calendar-exact 4 YEAR TTL must keep row at now-1460d12h and evict row at now-1463d"
    );
}

#[test]
fn tra09_probes_dict_unknown_fn_qualified_col_and_year_overflow() {
    let g = DirGuard(temp_dir("probes"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let now = now_secs();

    // Probe (a): dictHas in TTL DELETE WHERE must be rejected at DDL (EvalContext has no dictionaries)
    db.query("CREATE TABLE holds_src (id Int64, flag Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO holds_src VALUES (1, 1)").unwrap();
    db.query(
        "CREATE DICTIONARY holds (id Int64, flag Int64 DEFAULT 0) \
         PRIMARY KEY id SOURCE(CLICKHOUSE(TABLE 'holds_src')) LIFETIME(MIN 60 MAX 300) LAYOUT(HASHED())",
    )
    .unwrap();
    let err_dict = db
        .query(
            "CREATE TABLE t_dict (id Int64, ts Int64, held Int64) ENGINE = MergeTree ORDER BY id \
             TTL ts + INTERVAL 1 DAY DELETE WHERE dictHas('holds', id) = 0",
        )
        .expect_err("probe (a): dictHas in TTL DELETE WHERE must fail at DDL");
    let dmsg = err_dict.to_string();
    assert!(
        dmsg.contains("TTL") && dmsg.to_ascii_lowercase().contains("dict"),
        "expected TTL dictionary error for probe (a), got: {dmsg}"
    );

    // Probe (b): unknown function `nosuchfn(id)` in TTL DELETE WHERE must be rejected at DDL
    let err_fn = db
        .query(
            "CREATE TABLE t_fn (id Int64, ts Int64, held Int64) ENGINE = MergeTree ORDER BY id \
             TTL ts + INTERVAL 1 DAY DELETE WHERE nosuchfn(id) IS NULL",
        )
        .expect_err("probe (b): unknown function in TTL DELETE WHERE must fail at DDL");
    let fmsg = err_fn.to_string();
    assert!(
        fmsg.contains("TTL") && fmsg.to_ascii_lowercase().contains("unknown sql function"),
        "expected TTL unknown SQL function error for probe (b), got: {fmsg}"
    );

    // Probe (c): table-qualified `t_qual.held` in TTL DELETE WHERE must be rejected at DDL
    let err_qual = db
        .query(
            "CREATE TABLE t_qual (id Int64, ts Int64, held Int64) ENGINE = MergeTree ORDER BY id \
             TTL ts + INTERVAL 1 DAY DELETE WHERE t_qual.held IS NULL",
        )
        .expect_err("probe (c): table-qualified column in TTL DELETE WHERE must fail at DDL");
    let qmsg = err_qual.to_string();
    assert!(
        qmsg.contains("TTL") && qmsg.contains("t_qual.held"),
        "expected TTL table-qualified column error for probe (c), got: {qmsg}"
    );

    // Probe (d): extreme overflow `INTERVAL 30000000000000000 YEAR` must be rejected at DDL
    // (never panic in debug or wrap negative in release!)
    let err_ovf = db
        .query(
            "CREATE TABLE t_ovf (id Int64, ts Int64, held Int64) ENGINE = MergeTree ORDER BY id \
             TTL ts + INTERVAL 30000000000000000 YEAR DELETE",
        )
        .expect_err("probe (d): 30000000000000000 YEAR TTL must fail at DDL");
    let omsg = err_ovf.to_string();
    assert!(
        omsg.contains("TTL") && omsg.contains("out of range"),
        "expected TTL out of range error for probe (d), got: {omsg}"
    );

    // Positive control for large valid YEAR interval (1000 YEAR exceeds i64 ns year 2262 -> saturates to i64::MAX, keeps row!)
    db.query(
        "CREATE TABLE t_far (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 1000 YEAR DELETE",
    )
    .unwrap();
    db.query(&format!("INSERT INTO t_far VALUES (1, {now})"))
        .unwrap();
    db.query("OPTIMIZE TABLE t_far FINAL").unwrap();
    let cnt = db.query("SELECT COUNT(*) FROM t_far").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt, 1, "valid 1000 YEAR TTL must saturate safely and keep row at now");
}

/// Plain `VACUUM` and `SYSTEM COMPACT` try every custom table, keep going after a table
/// fails, keep the work already done, and then return one error naming the failed tables
/// (docs/sql/statements-maintenance.md). Tables are visited in name order (`list_tables`
/// sorts by name), so `aa_healthy` is compacted before the broken `leg_ttl` and `zz_healthy`
/// after it.
#[test]
fn tra09_plain_vacuum_and_system_compact_report_invalid_stored_ttl() {
    let g = DirGuard(temp_dir("legacy_ttl_vacuum"));
    let expired_ts = now_secs() - 10 * 86_400;
    let fresh_ts = now_secs();
    let healthy_tables = ["aa_healthy", "zz_healthy"];
    {
        let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
        db.query(
            "CREATE TABLE leg_ttl (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
             TTL ts + INTERVAL 30 DAY DELETE",
        )
        .unwrap();
        db.query(&format!("INSERT INTO leg_ttl VALUES (1, {})", now_secs() - 10 * 86_400))
            .unwrap();
        // Healthy tables use a different TTL text, so the catalog patch below leaves them valid.
        for healthy in healthy_tables {
            db.query(&format!(
                "CREATE TABLE {healthy} (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
                 TTL ts + INTERVAL 1 DAY DELETE"
            ))
            .unwrap();
            db.query(&format!(
                "INSERT INTO {healthy} VALUES (1, {expired_ts}), (2, {fresh_ts})"
            ))
            .unwrap();
        }
    }
    // Simulate a legacy catalog.json containing an unsupported TO VOLUME TTL
    let cat_path = g.0.join("custom_tables").join("catalog.json");
    let raw = std::fs::read_to_string(&cat_path).unwrap();
    let patched = raw.replace(
        "ts + INTERVAL 30 DAY DELETE",
        "ts + INTERVAL 1 DAY TO VOLUME 'cold'",
    );
    assert_ne!(raw, patched, "failed to inject legacy TTL into catalog.json");
    std::fs::write(&cat_path, patched).unwrap();

    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let ids_of = |table: &str| -> Vec<i64> {
        db.query(&format!("SELECT id FROM {table} ORDER BY id"))
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect()
    };
    for healthy in healthy_tables {
        assert_eq!(
            ids_of(healthy),
            vec![1, 2],
            "{healthy} must still hold its expired row before VACUUM"
        );
    }
    let vac_err = db
        .query("VACUUM")
        .expect_err("plain VACUUM must report invalid stored TTL instead of swallowing it");
    assert!(
        vac_err.to_string().contains("leg_ttl") && vac_err.to_string().contains("TTL"),
        "expected VACUUM error naming leg_ttl and TTL, got: {vac_err}"
    );
    let vac_msg = vac_err.to_string();
    assert!(
        vac_msg.contains("VACUUM failed to compact custom table(s)"),
        "expected the VACUUM multi-table failure summary, got: {vac_msg}"
    );
    for healthy in healthy_tables {
        assert!(
            !vac_msg.contains(healthy),
            "VACUUM error must name only the failed table, not {healthy}: {vac_msg}"
        );
        assert_eq!(
            ids_of(healthy),
            vec![2],
            "VACUUM must still compact {healthy} (drop its expired row) when leg_ttl fails"
        );
        // A fresh expired row, so SYSTEM COMPACT has work to do on this table too.
        db.query(&format!("INSERT INTO {healthy} VALUES (3, {expired_ts})"))
            .unwrap();
    }
    let sys_err = db
        .query("SYSTEM COMPACT")
        .expect_err("plain SYSTEM COMPACT must report invalid stored TTL instead of swallowing it");
    assert!(
        sys_err.to_string().contains("leg_ttl") && sys_err.to_string().contains("TTL"),
        "expected SYSTEM COMPACT error naming leg_ttl and TTL, got: {sys_err}"
    );
    let sys_msg = sys_err.to_string();
    assert!(
        sys_msg.contains("SYSTEM COMPACT failed to compact custom table(s)"),
        "expected the SYSTEM COMPACT multi-table failure summary, got: {sys_msg}"
    );
    for healthy in healthy_tables {
        assert!(
            !sys_msg.contains(healthy),
            "SYSTEM COMPACT error must name only the failed table, not {healthy}: {sys_msg}"
        );
        assert_eq!(
            ids_of(healthy),
            vec![2],
            "SYSTEM COMPACT must still compact {healthy} (drop its expired row) when leg_ttl fails"
        );
    }
    // Row must remain intact!
    let cnt = db.query("SELECT COUNT(*) FROM leg_ttl").unwrap().rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(cnt, 1, "legacy invalid TTL must not delete rows on failed compaction");
}

#[test]
fn tra09_if_not_exists_on_existing_table_and_drop_rename_ttl_columns_blocked() {
    let g = DirGuard(temp_dir("ddl_guards"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query(
        "CREATE TABLE guarded (id Int64, ts Int64, flag Int64, other Int64) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 1 DAY DELETE WHERE flag = 0",
    )
    .unwrap();

    // CREATE TABLE IF NOT EXISTS on an existing table must return Ok even with legacy TO VOLUME TTL
    db.query(
        "CREATE TABLE IF NOT EXISTS guarded (id Int64, ts Int64) ENGINE = MergeTree ORDER BY id \
         TTL ts + INTERVAL 1 DAY TO VOLUME 'cold'",
    )
    .expect("CREATE TABLE IF NOT EXISTS on existing table must succeed");

    // Dropping or renaming either the TTL timestamp column (`ts`) or the WHERE column (`flag`) must fail
    let err_drop_ts = db
        .query("ALTER TABLE guarded DROP COLUMN ts")
        .expect_err("DROP COLUMN on TTL timestamp column must be rejected");
    assert!(
        err_drop_ts.to_string().contains("TTL"),
        "expected TTL error on DROP ts, got: {err_drop_ts}"
    );
    let err_drop_flag = db
        .query("ALTER TABLE guarded DROP COLUMN flag")
        .expect_err("DROP COLUMN on TTL WHERE column must be rejected");
    assert!(
        err_drop_flag.to_string().contains("TTL"),
        "expected TTL error on DROP flag, got: {err_drop_flag}"
    );
    let err_ren_ts = db
        .query("ALTER TABLE guarded RENAME COLUMN ts TO ts2")
        .expect_err("RENAME COLUMN on TTL timestamp column must be rejected");
    assert!(
        err_ren_ts.to_string().contains("TTL"),
        "expected TTL error on RENAME ts, got: {err_ren_ts}"
    );
    let err_ren_flag = db
        .query("ALTER TABLE guarded RENAME COLUMN flag TO flag2")
        .expect_err("RENAME COLUMN on TTL WHERE column must be rejected");
    assert!(
        err_ren_flag.to_string().contains("TTL"),
        "expected TTL error on RENAME flag, got: {err_ren_flag}"
    );

    // Non-TTL column (`other`) can still be dropped normally
    db.query("ALTER TABLE guarded DROP COLUMN other")
        .expect("DROP COLUMN on non-TTL column must succeed");
}

#[test]
fn tra09_clickhouse_rejects_ambiguous_ttl_at_create_and_alter() {
    let g = DirGuard(temp_dir("dialect"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let query = |sql: &str| db.query_as_role_clickhouse_dialect(sql, None);
    let schema = "(id Int64, ts DateTime, msg String, flag Bool) ENGINE = MergeTree ORDER BY id";
    query(&format!("CREATE TABLE preserved {schema}")).unwrap();
    query("INSERT INTO preserved VALUES (1, 1700000000, 'keep_x', true)").unwrap();
    let mut admitted = Vec::new();
    for (idx, ttl) in [
        "id + INTERVAL 1 DAY DELETE",
        "flag + INTERVAL 1 DAY DELETE",
        "ts DELETE WHERE uptime() = 0",
        "ts DELETE WHERE version() = '24.8.1.1'",
        "ts DELETE WHERE hostname() = 'localhost'",
        r"ts DELETE WHERE msg NOT LIKE 'keep\_%'",
        "toDate(ts, 'UTC') DELETE",
    ].iter().enumerate() {
        for sql in [
            format!("CREATE TABLE rejected_{idx} {schema} TTL {ttl}"),
            format!("ALTER TABLE preserved MODIFY TTL {ttl}"),
        ] {
            match query(&sql) {
                Ok(_) => admitted.push(sql),
                Err(e) => assert!(e.to_string().contains("TTL"), "{sql} -> {e}"),
            }
        }
    }
    assert!(admitted.is_empty(), "unsafe rules admitted: {admitted:?}");
    query("OPTIMIZE TABLE preserved FINAL").unwrap();
    assert_eq!(query("SELECT id FROM preserved").unwrap().rows.len(), 1);
    query("ALTER TABLE preserved MODIFY TTL toDateTime(id) + INTERVAL 1 DAY DELETE").unwrap();
    query("VACUUM TABLE preserved").unwrap();
    assert!(query("SELECT id FROM preserved").unwrap().rows.is_empty());
}

#[test]
fn tra09_to_date_uses_utc_midnight_for_create_and_alter() {
    let g = DirGuard(temp_dir("utc_day"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let tomorrow = (now_secs().div_euclid(86_400) + 1) * 86_400;
    for (name, action) in [("by_create", "OPTIMIZE TABLE by_create FINAL"), ("by_alter", "VACUUM TABLE by_alter")] {
        let ttl = "toDate(ts) DELETE";
        let clause = if name == "by_create" {format!(" TTL {ttl}")} else {String::new()};
        db.query(&format!("CREATE TABLE {name} (id Int64, ts DateTime) ENGINE = MergeTree ORDER BY id{clause}")).unwrap();
        if name == "by_alter" {
            db.query(&format!("ALTER TABLE {name} MODIFY TTL {ttl}")).unwrap();
        }
        db.query(&format!("INSERT INTO {name} VALUES (1, {}), (2, {tomorrow})", tomorrow - 1)).unwrap();
        db.query(action).unwrap();
        let rows = db.query(&format!("SELECT id FROM {name} ORDER BY id")).unwrap().rows;
        assert_eq!(rows.len(), 1, "{name}: {rows:?}");
        assert_eq!(rows[0][0].as_i64(), Some(2));
    }
}

/// A TTL on a `Date` or `Date32` column whose stored value is an integer day number (days
/// since 1970-01-01) must read that value as days. Of rows at today-5 and today+1 under
/// `d + INTERVAL 1 DAY DELETE`, only today+1 may remain. If the day number were read as epoch
/// seconds, both rows would land in January 1970 and both would be deleted.
/// `Date` runs via CREATE TABLE + OPTIMIZE TABLE, `Date32` via ALTER ... MODIFY TTL + VACUUM TABLE.
#[test]
fn tra09_date_and_date32_integer_day_ttl_deletes_only_expired_rows() {
    let g = DirGuard(temp_dir("date_days"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let today = now_secs().div_euclid(86_400);
    let (expired_day, future_day) = (today - 5, today + 1);

    db.query(
        "CREATE TABLE ttl_date (id Int64, d Date) ENGINE = MergeTree ORDER BY id \
         TTL d + INTERVAL 1 DAY DELETE",
    )
    .unwrap();
    db.query("CREATE TABLE ttl_date32 (id Int64, d Date32) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("ALTER TABLE ttl_date32 MODIFY TTL d + INTERVAL 1 DAY DELETE")
        .unwrap();

    for (table, action) in [
        ("ttl_date", "OPTIMIZE TABLE ttl_date FINAL"),
        ("ttl_date32", "VACUUM TABLE ttl_date32"),
    ] {
        db.query(&format!(
            "INSERT INTO {table} VALUES (1, {expired_day}), (2, {future_day})"
        ))
        .unwrap();
        db.query(action).unwrap();
        let ids: Vec<i64> = db
            .query(&format!("SELECT id FROM {table} ORDER BY id"))
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect();
        assert_eq!(
            ids,
            vec![2],
            "{table}: integer-day TTL must delete the today-5 row and keep the today+1 row ({action})"
        );
    }
}
