//! Standalone regression suite (public APIs that predate the fix):
//! Verifies that `DELETE`, `UPDATE`, and `ALTER TABLE ... DELETE WHERE / UPDATE` precompute
//! uncorrelated subqueries (across MergeTree, ReplacingMergeTree, legacy tables, and built-in
//! `spans` — including cold-tiered remote segments), preserve SQL 3VL NULL semantics, normalize
//! uppercase/dashed `trace_id` on unflushed spans, avoid `inner.read()`-under-`inner.write()`
//! deadlocks for Merkle functions in DML, enforce RBAC & RLS on subquery tables, run owner checks
//! before subquery execution, avoid stale subquery cache reuse across multi-action ALTER, abort
//! atomically on subquery evaluation errors (0 rows modified), and fail closed on correlated DML
//! subqueries (including self-aliased `ev.k` in `FROM ev e2` and unqualified outer columns in
//! `spans`/CTE subqueries).

use std::collections::HashSet;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::storage::columnar_seg::ColumnarStore;
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);
impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn col_ints(db: &TrajectDb, sql: &str) -> Vec<i64> {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed: {sql}: {e}"));
    res.rows
        .iter()
        .map(|r| match &r[0] {
            JsonValue::Int(i) => *i,
            other => panic!("expected Int from {sql}, got {other:?}"),
        })
        .collect()
}

fn col_strings(db: &TrajectDb, sql: &str) -> Vec<String> {
    let res = db.query(sql).unwrap_or_else(|e| panic!("SQL failed: {sql}: {e}"));
    res.rows
        .iter()
        .map(|r| r[0].as_str().unwrap_or_else(|| panic!("expected String from {sql}, got {:?}", r[0])).to_string())
        .collect()
}

fn mk_span(user: &str, name: &str, start_ns: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        start_ns,
        end_ns: start_ns + 1_000,
        user_id: user.to_string(),
        ..Span::default()
    }
}

fn mk_span_with_tid(tid: TraceId, user: &str, name: &str, start_ns: u64) -> Span {
    Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: name.to_string(),
        start_ns,
        end_ns: start_ns + 1_000,
        user_id: user.to_string(),
        ..Span::default()
    }
}

#[test]
fn delete_not_in_and_update_subqueries_across_all_table_engines() {
    let tmp = TempDirGuard::new("tdb_engines");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    // Shared keep table (MergeTree)
    db.query("CREATE TABLE keep_ids (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO keep_ids VALUES (2), (4)").unwrap();

    // 1. MergeTree custom table: DELETE WHERE id NOT IN (SELECT id FROM keep_ids)
    db.query("CREATE TABLE mt (id Int64, val Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO mt VALUES (1, 10), (2, 20), (3, 30), (4, 40), (5, 50)")
        .unwrap();
    db.query("DELETE FROM mt WHERE id NOT IN (SELECT id FROM keep_ids)")
        .unwrap();
    assert_eq!(
        col_ints(&db, "SELECT id FROM mt ORDER BY id"),
        vec![2, 4],
        "MergeTree DELETE NOT IN must keep rows in subquery (must NOT delete every row!)"
    );

    // UPDATE with scalar subquery in SET and IN subquery in WHERE
    db.query("UPDATE mt SET val = (SELECT MAX(id) FROM keep_ids) * 100 WHERE id IN (SELECT id FROM keep_ids WHERE id = 4)")
        .unwrap();
    assert_eq!(
        col_ints(&db, "SELECT val FROM mt ORDER BY id"),
        vec![20, 400],
        "MergeTree UPDATE SET=(SELECT...) WHERE IN (SELECT...) must precompute both subqueries"
    );

    // ALTER TABLE ... UPDATE & ALTER TABLE ... DELETE WHERE with subqueries
    db.query("ALTER TABLE mt UPDATE val = (SELECT MIN(id) FROM keep_ids) WHERE id = (SELECT MIN(id) FROM keep_ids)")
        .unwrap();
    assert_eq!(col_ints(&db, "SELECT val FROM mt ORDER BY id"), vec![2, 400]);

    db.query("ALTER TABLE mt DELETE WHERE id NOT IN (SELECT id FROM keep_ids WHERE id = 2)")
        .unwrap();
    assert_eq!(col_ints(&db, "SELECT id FROM mt ORDER BY id"), vec![2]);

    // Multi-action ALTER TABLE must NOT reuse stale cached subquery results across actions
    // (action 1 also uses a subquery so the cache is populated before action 2 runs!).
    db.query("CREATE TABLE multi_t (id Int64, val Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO multi_t VALUES (1, 0), (2, 0), (3, 0)")
        .unwrap();
    db.query(
        "ALTER TABLE multi_t DELETE WHERE id = (SELECT MIN(id) FROM multi_t), UPDATE val = (SELECT COUNT(*) FROM multi_t) WHERE id = 2",
    )
    .unwrap();
    assert_eq!(
        col_ints(&db, "SELECT val FROM multi_t WHERE id = 2"),
        vec![2],
        "multi-action ALTER TABLE action 2 must see post-action-1 row count (2), not stale cache"
    );

    // Same subquery text in both actions: they share one cache key, so action 2 only sees the
    // post-action-1 MIN if the cache is cleared between actions.
    db.query("CREATE TABLE multi_same (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO multi_same VALUES (1), (2), (3)")
        .unwrap();
    db.query(
        "ALTER TABLE multi_same DELETE WHERE id = (SELECT MIN(id) FROM multi_same), DELETE WHERE id = (SELECT MIN(id) FROM multi_same)",
    )
    .unwrap();
    assert_eq!(
        col_ints(&db, "SELECT id FROM multi_same ORDER BY id"),
        vec![3],
        "second action must recompute MIN after the first delete, not reuse the cached result"
    );

    // 2. ReplacingMergeTree custom table
    db.query("CREATE TABLE rmt (id Int64, ver Int64) ENGINE = ReplacingMergeTree(ver) ORDER BY id")
        .unwrap();
    db.query("INSERT INTO rmt VALUES (1, 1), (2, 1), (3, 1), (4, 1)")
        .unwrap();
    db.query("DELETE FROM rmt WHERE id NOT IN (SELECT id FROM keep_ids)")
        .unwrap();
    assert_eq!(
        col_ints(&db, "SELECT id FROM rmt FINAL ORDER BY id"),
        vec![2, 4],
        "ReplacingMergeTree DELETE NOT IN must preserve kept rows"
    );

    // 3. Legacy relational user table (CREATE TABLE without ENGINE)
    db.query("CREATE TABLE legacy_t (id INT, val INT)").unwrap();
    db.query("INSERT INTO legacy_t VALUES (1, 10), (2, 20), (3, 30), (4, 40)")
        .unwrap();
    db.query("DELETE FROM legacy_t WHERE id NOT IN (SELECT id FROM keep_ids)")
        .unwrap();
    assert_eq!(
        col_ints(&db, "SELECT id FROM legacy_t ORDER BY id"),
        vec![2, 4],
        "Legacy table DELETE NOT IN must preserve kept rows"
    );
    db.query("UPDATE legacy_t SET val = (SELECT MAX(id) FROM keep_ids) + 90 WHERE EXISTS (SELECT 1 FROM keep_ids WHERE id = 4) AND id = 2")
        .unwrap();
    assert_eq!(
        col_ints(&db, "SELECT val FROM legacy_t ORDER BY id"),
        vec![94, 40]
    );
    db.query("ALTER TABLE legacy_t DELETE WHERE id NOT IN (SELECT id FROM keep_ids WHERE id = 4)")
        .unwrap();
    assert_eq!(col_ints(&db, "SELECT id FROM legacy_t ORDER BY id"), vec![4]);

    // 4. Built-in `spans` table (`DELETE FROM spans` and `ALTER TABLE spans DELETE WHERE`)
    db.query("CREATE TABLE keep_users (uid String) ENGINE = MergeTree ORDER BY uid")
        .unwrap();
    db.query("INSERT INTO keep_users VALUES ('alice'), ('carol')")
        .unwrap();
    db.ingest_spans(vec![
        mk_span("alice", "s_alice", 1000),
        mk_span("bob", "s_bob", 2000),
        mk_span("carol", "s_carol", 3000),
        mk_span("dave", "s_dave", 4000),
    ])
    .unwrap();
    db.flush().unwrap();

    db.query("DELETE FROM spans WHERE user_id NOT IN (SELECT uid FROM keep_users)")
        .unwrap();
    assert_eq!(
        col_strings(&db, "SELECT user_id FROM spans ORDER BY user_id"),
        vec!["alice", "carol"],
        "DELETE FROM spans WHERE user_id NOT IN (SELECT ...) must preserve alice & carol"
    );

    db.query("ALTER TABLE spans DELETE WHERE user_id NOT IN (SELECT uid FROM keep_users WHERE uid = 'alice')")
        .unwrap();
    assert_eq!(
        col_strings(&db, "SELECT user_id FROM spans ORDER BY user_id"),
        vec!["alice"]
    );
}

#[test]
fn cold_tier_spans_delete_and_alter_delete_not_in_preserve_kept_users() {
    let tmp = TempDirGuard::new("tdb_cold_spans");
    let data_dir = tmp.0.join("db");
    let cold_dir = tmp.0.join("cold_obj");
    fs::create_dir_all(&data_dir).unwrap();
    fs::create_dir_all(&cold_dir).unwrap();
    let cold_store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&cold_dir).unwrap());

    // Stage 4 spans into a flushed segment and tier that segment to cold remote object storage.
    {
        let segs_dir = data_dir.join("segments");
        let mut store = ColumnarStore::open(&segs_dir).unwrap();
        let spans = vec![
            mk_span("alice", "cold_alice", 1_000),
            mk_span("bob", "cold_bob", 2_000),
            mk_span("carol", "cold_carol", 3_000),
            mk_span("dave", "cold_dave", 4_000),
        ];
        let seg = store.flush_spans(&spans, 1, 4).unwrap();
        let seg_id = seg.zonemap.segment_id;
        let raw = fs::read(&seg.path).unwrap();
        let rkey = "cold/seg_tdb.tseg".to_string();
        cold_store.put(&rkey, &raw).unwrap();
        store.mark_segment_cold(seg_id, rkey, cold_store.clone()).unwrap();
    }

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    let mounted = db.attach_cold_object_store(cold_store.clone()).unwrap();
    assert_eq!(mounted, 1, "expected 1 mounted cold segment");
    assert_eq!(
        col_strings(&db, "SELECT user_id FROM spans ORDER BY user_id"),
        vec!["alice", "bob", "carol", "dave"]
    );

    db.query("CREATE TABLE keep_users (uid String) ENGINE = MergeTree ORDER BY uid")
        .unwrap();
    db.query("INSERT INTO keep_users VALUES ('alice'), ('carol')")
        .unwrap();

    // DELETE FROM spans on cold remote segment MUST use eval_ctx (precomputed NOT IN set),
    // NOT eval_where_on_span (which drops ctx and deletes every cold span!).
    db.query("DELETE FROM spans WHERE user_id NOT IN (SELECT uid FROM keep_users)")
        .unwrap();
    assert_eq!(
        col_strings(&db, "SELECT user_id FROM spans ORDER BY user_id"),
        vec!["alice", "carol"],
        "cold-tier DELETE FROM spans NOT IN must preserve alice & carol"
    );

    // Tier a fresh cold remote segment in a clean DB and run ALTER TABLE spans DELETE NOT IN
    // directly with no earlier DELETE so the remote cold-tier path is genuinely exercised!
    let tmp2 = TempDirGuard::new("tdb_cold_alter");
    let data_dir2 = tmp2.0.join("db");
    let cold_dir2 = tmp2.0.join("cold_store");
    fs::create_dir_all(&cold_dir2).unwrap();
    let cold_store2: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(&cold_dir2).unwrap());
    {
        let segs_dir2 = data_dir2.join("segments");
        let mut store2 = ColumnarStore::open(&segs_dir2).unwrap();
        let spans2 = vec![
            mk_span("alice", "cold_alice", 10_000),
            mk_span("bob", "cold_bob", 20_000),
            mk_span("carol", "cold_carol", 30_000),
            mk_span("dave", "cold_dave", 40_000),
        ];
        let seg2 = store2.flush_spans(&spans2, 1, 4).unwrap();
        let seg_id2 = seg2.zonemap.segment_id;
        let raw2 = fs::read(&seg2.path).unwrap();
        let rkey2 = "cold/seg_tdb_alter.tseg".to_string();
        cold_store2.put(&rkey2, &raw2).unwrap();
        store2
            .mark_segment_cold(seg_id2, rkey2, cold_store2.clone())
            .unwrap();
    }
    let db2 = TrajectDb::open(DbConfig::new(&data_dir2)).unwrap();
    let mounted2 = db2.attach_cold_object_store(cold_store2).unwrap();
    assert_eq!(mounted2, 1, "expected 1 mounted cold segment for ALTER test");
    db2.query("CREATE TABLE keep_users (uid String) ENGINE = MergeTree ORDER BY uid")
        .unwrap();
    db2.query("INSERT INTO keep_users VALUES ('alice'), ('carol')")
        .unwrap();
    db2.query("ALTER TABLE spans DELETE WHERE user_id NOT IN (SELECT uid FROM keep_users)")
        .unwrap();
    assert_eq!(
        col_strings(&db2, "SELECT user_id FROM spans ORDER BY user_id"),
        vec!["alice", "carol"],
        "fresh cold-tier ALTER TABLE spans DELETE NOT IN must preserve alice & carol"
    );
}

#[test]
fn unflushed_span_trace_id_normalization_and_merkle_dml_no_deadlock() {
    let tmp = TempDirGuard::new("tdb_traceid_merkle");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    let tid_upper = TraceId::new_random();
    let tid_dashed = TraceId::new_random();
    let tid_alter = TraceId::new_random();
    let tid_keep = TraceId::new_random();

    // Keep spans UNFLUSHED in memtable to test memtable pre-check trace_id normalization!
    db.ingest_spans(vec![
        mk_span_with_tid(tid_upper, "u1", "s_upper", 1_000),
        mk_span_with_tid(tid_dashed, "u2", "s_dashed", 2_000),
        mk_span_with_tid(tid_alter, "u3", "s_alter", 3_000),
        mk_span_with_tid(tid_keep, "u4", "s_keep", 4_000),
    ])
    .unwrap();

    let hex_upper = tid_upper.to_hex().to_ascii_uppercase();
    let raw_dashed = tid_dashed.to_hex();
    let uuid_dashed = format!(
        "{}-{}-{}-{}-{}",
        &raw_dashed[0..8],
        &raw_dashed[8..12],
        &raw_dashed[12..16],
        &raw_dashed[16..20],
        &raw_dashed[20..32],
    );
    let hex_alter = tid_alter.to_hex().to_ascii_uppercase();
    let hex_keep = tid_keep.to_hex();

    // 1. Uppercase trace_id DELETE FROM spans on unflushed span MUST match and flush
    let d1 = db
        .query(&format!("DELETE FROM spans WHERE trace_id = '{hex_upper}'"))
        .unwrap();
    assert_eq!(
        d1.rows[0][1],
        JsonValue::Int(1),
        "DELETE FROM spans with uppercase trace_id must delete 1 unflushed span"
    );

    // 2. Dashed UUID trace_id DELETE FROM spans on unflushed span MUST match and flush
    let d2 = db
        .query(&format!("DELETE FROM spans WHERE trace_id = '{uuid_dashed}'"))
        .unwrap();
    assert_eq!(
        d2.rows[0][1],
        JsonValue::Int(1),
        "DELETE FROM spans with dashed trace_id must delete 1 unflushed span"
    );

    // 3. ALTER TABLE spans DELETE WHERE with uppercase trace_id matches parity
    let d3 = db
        .query(&format!(
            "ALTER TABLE spans DELETE WHERE trace_id = '{hex_alter}'"
        ))
        .unwrap();
    assert_eq!(d3.rows[0][1], JsonValue::Int(1));
    assert_eq!(
        col_strings(&db, "SELECT name FROM spans ORDER BY name"),
        vec!["s_keep"]
    );

    // 4. MERKLE_LCA / DIVERGENCE_POINT / MERKLE_PREFIX_SHARE inside DML MUST fail closed
    //    with InvalidArgument (never deadlock and never silently return NULL to delete rows!).
    let tid_mem = TraceId::new_random();
    db.ingest_spans(vec![mk_span_with_tid(tid_mem, "u5", "s_mem", 5_000)])
        .unwrap();
    let e_m1 = db
        .query(&format!(
            "DELETE FROM spans WHERE MERKLE_LCA(trace_id, '{hex_keep}') IS NULL"
        ))
        .expect_err("MERKLE_LCA in DELETE FROM spans must fail closed");
    assert!(e_m1.to_string().contains("MERKLE_LCA"));
    let e_m2 = db
        .query(&format!(
            "ALTER TABLE spans DELETE WHERE MERKLE_PREFIX_SHARE(trace_id, '{hex_keep}') > 0.5"
        ))
        .expect_err("MERKLE_PREFIX_SHARE in ALTER TABLE spans DELETE must fail closed");
    assert!(e_m2.to_string().contains("MERKLE_PREFIX_SHARE"));
    assert_eq!(
        col_strings(&db, "SELECT name FROM spans ORDER BY name"),
        vec!["s_keep", "s_mem"],
        "failed Merkle DML must leave all spans intact"
    );

    db.query("CREATE TABLE legacy_m (id INT, v INT)").unwrap();
    db.query("INSERT INTO legacy_m VALUES (1, 10)").unwrap();
    let e_m3 = db
        .query(&format!(
            "UPDATE legacy_m SET v = DIVERGENCE_POINT('{hex_keep}', '{}')",
            tid_mem.to_hex()
        ))
        .expect_err("DIVERGENCE_POINT in UPDATE must fail closed");
    assert!(e_m3.to_string().contains("DIVERGENCE_POINT"));
    let e_m4 = db
        .query(&format!(
            "ALTER TABLE legacy_m UPDATE v = DIVERGENCE_POINT('{hex_keep}', '{}') WHERE id = 1",
            tid_mem.to_hex()
        ))
        .expect_err("DIVERGENCE_POINT in ALTER UPDATE must fail closed");
    assert!(e_m4.to_string().contains("DIVERGENCE_POINT"));
    assert_eq!(col_ints(&db, "SELECT id FROM legacy_m"), vec![1]);
}

#[test]
fn dml_subquery_3vl_null_errors_correlated_fail_closed_rbac_and_rls() {
    let tmp = TempDirGuard::new("tdb_safety");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    db.query("CREATE TABLE items (id Int64, val Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO items VALUES (1, 10), (2, 20), (3, 30)")
        .unwrap();
    db.query("CREATE TABLE two_rows (v Int64) ENGINE = MergeTree ORDER BY v")
        .unwrap();
    db.query("INSERT INTO two_rows VALUES (10), (20)").unwrap();

    // 1. SQL 3VL: NOT IN (subquery containing NULL) must evaluate to UNKNOWN -> delete 0 rows!
    db.query("CREATE TABLE nullable_ids (id Nullable(Int64)) ENGINE = MergeTree ORDER BY tuple()")
        .unwrap();
    db.query("INSERT INTO nullable_ids VALUES (1), (NULL)")
        .unwrap();
    db.query("DELETE FROM items WHERE id NOT IN (SELECT id FROM nullable_ids)")
        .unwrap();
    assert_eq!(
        col_ints(&db, "SELECT id FROM items ORDER BY id"),
        vec![1, 2, 3],
        "NOT IN subquery containing NULL must delete 0 rows per SQL 3VL"
    );

    // 2. Uncorrelated NOT EXISTS positive control
    db.query("DELETE FROM items WHERE NOT EXISTS (SELECT 1 FROM two_rows WHERE v = 10)")
        .unwrap();
    assert_eq!(
        col_ints(&db, "SELECT id FROM items ORDER BY id"),
        vec![1, 2, 3],
        "uncorrelated NOT EXISTS over non-empty subquery must delete 0 rows"
    );
    db.query("DELETE FROM items WHERE id = 3 AND NOT EXISTS (SELECT 1 FROM two_rows WHERE v = 999)")
        .unwrap();
    assert_eq!(col_ints(&db, "SELECT id FROM items ORDER BY id"), vec![1, 2]);
    db.query("INSERT INTO items VALUES (3, 30)").unwrap();

    // 3. Missing table in subquery MUST fail closed with 0 rows deleted!
    let err = db
        .query("DELETE FROM items WHERE id NOT IN (SELECT id FROM missing_table_xyz)")
        .expect_err("missing table in DELETE subquery must error");
    assert!(
        err.to_string().contains("missing_table_xyz") || !err.to_string().is_empty(),
        "unexpected error: {err}"
    );
    assert_eq!(col_ints(&db, "SELECT id FROM items ORDER BY id"), vec![1, 2, 3]);

    // 4. Multi-row scalar subquery in DELETE & UPDATE must fail closed atomically (0 rows changed)
    let err_del = db
        .query("DELETE FROM items WHERE id = 1 OR val = (SELECT v FROM two_rows)")
        .expect_err("multi-row scalar subquery in DELETE must error");
    assert!(
        err_del.to_string().contains("more than one row"),
        "unexpected error: {err_del}"
    );
    assert_eq!(
        col_ints(&db, "SELECT id FROM items ORDER BY id"),
        vec![1, 2, 3],
        "failed DELETE must modify 0 rows"
    );

    let err_upd = db
        .query("UPDATE items SET val = 999 WHERE id = 1 OR val = (SELECT v FROM two_rows)")
        .expect_err("multi-row scalar subquery in UPDATE WHERE must error");
    assert!(
        err_upd.to_string().contains("more than one row"),
        "unexpected error: {err_upd}"
    );
    assert_eq!(
        col_ints(&db, "SELECT val FROM items ORDER BY id"),
        vec![10, 20, 30],
        "failed UPDATE WHERE must modify 0 rows atomically"
    );

    let err_set = db
        .query("UPDATE items SET val = (SELECT v FROM two_rows) WHERE id = 1")
        .expect_err("multi-row scalar subquery in UPDATE SET must error");
    assert!(
        err_set.to_string().contains("more than one row"),
        "unexpected error: {err_set}"
    );
    assert_eq!(
        col_ints(&db, "SELECT val FROM items ORDER BY id"),
        vec![10, 20, 30],
        "failed UPDATE SET must modify 0 rows atomically"
    );

    // 5. Correlated subquery in DELETE & UPDATE must fail closed cleanly:
    //    (a) explicit table-qualified correlation
    let err_corr = db
        .query("DELETE FROM items WHERE EXISTS (SELECT 1 FROM two_rows tw WHERE tw.v = items.val)")
        .expect_err("correlated subquery in DELETE must fail closed");
    assert!(
        err_corr.to_string().to_ascii_lowercase().contains("correlated"),
        "expected correlated error, got: {err_corr}"
    );
    assert_eq!(col_ints(&db, "SELECT id FROM items ORDER BY id"), vec![1, 2, 3]);

    //    (b) self-aliased NOT EXISTS (`ev.k` in `FROM ev e2` — previously missed by alias set!)
    db.query("CREATE TABLE ev (k Int64, ts Int64, outer_only Int64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("INSERT INTO ev VALUES (1, 100, 7), (1, 200, 8), (2, 100, 9)")
        .unwrap();
    let err_self_alias = db
        .query("DELETE FROM ev WHERE NOT EXISTS (SELECT 1 FROM ev e2 WHERE e2.k = ev.k AND e2.ts > ev.ts)")
        .expect_err("self-aliased correlated NOT EXISTS in DELETE must fail closed");
    assert!(
        err_self_alias
            .to_string()
            .to_ascii_lowercase()
            .contains("correlated"),
        "expected correlated error for self-aliased NOT EXISTS, got: {err_self_alias}"
    );
    assert_eq!(
        col_ints(&db, "SELECT ts FROM ev ORDER BY k, ts"),
        vec![100, 200, 100],
        "self-aliased correlated NOT EXISTS must delete 0 rows"
    );

    //    (c) unqualified outer column inside spans subquery & CTE subquery
    let err_spans_corr = db
        .query("DELETE FROM ev WHERE EXISTS (SELECT 1 FROM spans WHERE step_index = outer_only)")
        .expect_err("unqualified outer column in spans DML subquery must fail closed");
    assert!(
        err_spans_corr
            .to_string()
            .to_ascii_lowercase()
            .contains("correlated"),
        "expected correlated error for unqualified outer col in spans subquery, got: {err_spans_corr}"
    );
    let err_cte_corr = db
        .query("DELETE FROM ev WHERE EXISTS (WITH c AS (SELECT v FROM two_rows) SELECT v FROM c WHERE v = outer_only)")
        .expect_err("unqualified outer column in CTE DML subquery must fail closed");
    assert!(
        err_cte_corr
            .to_string()
            .to_ascii_lowercase()
            .contains("correlated"),
        "expected correlated error for unqualified outer col in CTE subquery, got: {err_cte_corr}"
    );
    assert_eq!(col_ints(&db, "SELECT ts FROM ev ORDER BY k, ts"), vec![100, 200, 100]);

    let err_corr_upd = db
        .query("UPDATE items SET val = 0 WHERE EXISTS (SELECT 1 FROM two_rows tw WHERE tw.v = items.val)")
        .expect_err("correlated subquery in UPDATE must fail closed");
    assert!(
        err_corr_upd.to_string().to_ascii_lowercase().contains("correlated"),
        "expected correlated error, got: {err_corr_upd}"
    );
    assert_eq!(col_ints(&db, "SELECT val FROM items ORDER BY id"), vec![10, 20, 30]);

    // 6. RBAC enforcement on subquery table using a `limited_writer`-OWNED target table
    //    so `check_owner_access` succeeds on the target and the error genuinely names `secret_tbl`!
    db.query("CREATE TABLE secret_tbl (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO secret_tbl VALUES (1)").unwrap();

    let mut allowed = HashSet::new();
    allowed.insert("lw_items".into());
    allowed.insert("lw_keep".into());
    allowed.insert("items".into());
    db.create_role_or_replace(RoleDef {
        role_name: "limited_writer".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: allowed,
        api_key: Some("key_lw".into()),
        created_ns: 1,
    })
    .unwrap();

    db.query_as_role(
        "CREATE TABLE lw_items (id Int64, val Int64) ENGINE = MergeTree ORDER BY id",
        Some("limited_writer"),
    )
    .unwrap();
    db.query_as_role(
        "INSERT INTO lw_items VALUES (1, 10), (2, 20), (3, 30)",
        Some("limited_writer"),
    )
    .unwrap();
    db.query_as_role(
        "CREATE TABLE lw_keep (id Int64) ENGINE = MergeTree ORDER BY id",
        Some("limited_writer"),
    )
    .unwrap();
    db.query_as_role("INSERT INTO lw_keep VALUES (2)", Some("limited_writer"))
        .unwrap();

    // Target `lw_items` is owned by `limited_writer`, subquery `secret_tbl` is NOT allowed ->
    // denial MUST explicitly name `secret_tbl`!
    let rbac_err = db
        .query_as_role(
            "DELETE FROM lw_items WHERE id NOT IN (SELECT id FROM secret_tbl)",
            Some("limited_writer"),
        )
        .expect_err("role without SELECT on secret_tbl must be denied in DELETE subquery");
    let rbac_msg = rbac_err.to_string();
    assert!(
        rbac_msg.contains("secret_tbl")
            && (rbac_msg.to_ascii_lowercase().contains("permission")
                || rbac_msg.to_ascii_lowercase().contains("denied")),
        "expected RBAC denial naming 'secret_tbl', got: {rbac_msg}"
    );
    assert_eq!(
        col_ints(&db, "SELECT id FROM lw_items ORDER BY id"),
        vec![1, 2, 3],
        "RBAC-denied DELETE subquery must delete 0 rows"
    );

    // Owner check MUST run BEFORE subquery execution on admin-owned `items` (no secret_tbl leak!)
    let owner_err = db
        .query_as_role(
            "DELETE FROM items WHERE id NOT IN (SELECT id FROM secret_tbl)",
            Some("limited_writer"),
        )
        .expect_err("non-owner DELETE on admin-owned table must fail at owner check first");
    assert!(
        !owner_err.to_string().contains("secret_tbl"),
        "owner check must run before subquery execution (must not leak secret_tbl): {owner_err}"
    );

    // Positive control: `limited_writer` CAN delete from `lw_items` using its allowed `lw_keep`
    db.query_as_role(
        "DELETE FROM lw_items WHERE id NOT IN (SELECT id FROM lw_keep)",
        Some("limited_writer"),
    )
    .unwrap();
    assert_eq!(col_ints(&db, "SELECT id FROM lw_items ORDER BY id"), vec![2]);

    // 7. RLS policy on `keep_rls` subquery table: DELETE as tenant must see ONLY tenant's
    //    RLS-filtered rows in `keep_rls`, matching the same-role SELECT count!
    db.query("CREATE TABLE keep_rls (id Int64, tenant String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO keep_rls VALUES (1, 'tenant_a'), (2, 'tenant_b'), (3, 'tenant_a')")
        .unwrap();

    let mut tenant_allowed = HashSet::new();
    tenant_allowed.insert("keep_rls".into());
    tenant_allowed.insert("tenant_target".into());
    db.create_role_or_replace(RoleDef {
        role_name: "role_tenant_a".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: tenant_allowed,
        api_key: Some("key_ta".into()),
        created_ns: 2,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "rls_keep_ta".into(),
        table_name: "keep_rls".into(),
        role_name: "role_tenant_a".into(),
        filter_column: "tenant".into(),
        filter_value: "tenant_a".into(),
        created_ns: 2,
    })
    .unwrap();
    db.query_as_role(
        "CREATE TABLE tenant_target (id Int64) ENGINE = MergeTree ORDER BY id",
        Some("role_tenant_a"),
    )
    .unwrap();
    db.query_as_role(
        "INSERT INTO tenant_target VALUES (1), (2), (3), (4)",
        Some("role_tenant_a"),
    )
    .unwrap();

    // Same-role SELECT sees rows matching `id NOT IN (SELECT id FROM keep_rls)`:
    // Under RLS, `keep_rls` only exposes `{1, 3}` to `role_tenant_a`, so NOT IN matches `{2, 4}` (count = 2).
    let expected_select_cnt = db
        .query_as_role(
            "SELECT id FROM tenant_target WHERE id NOT IN (SELECT id FROM keep_rls) ORDER BY id",
            Some("role_tenant_a"),
        )
        .unwrap()
        .rows
        .len();
    assert_eq!(expected_select_cnt, 2);

    let del_rls = db
        .query_as_role(
            "DELETE FROM tenant_target WHERE id NOT IN (SELECT id FROM keep_rls)",
            Some("role_tenant_a"),
        )
        .unwrap();
    assert_eq!(
        del_rls.rows[0][1],
        JsonValue::Int(expected_select_cnt as i64),
        "RLS-scoped DELETE affected count must match same-role SELECT count"
    );
    assert_eq!(
        col_ints(&db, "SELECT id FROM tenant_target ORDER BY id"),
        vec![1, 3],
        "tenant_b's id=2 in keep_rls must NOT be visible to role_tenant_a's DELETE subquery"
    );
}


#[test]
fn nested_unqualified_derived_observations_service_name_oracle_and_default() {
    let tmp = TempDirGuard::new("tdb_hardening");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    // 1. Unqualified outer column two levels down MUST fail closed with InvalidArgument, 2 rows left
    db.query("CREATE TABLE ev (k Int64, outer_only Int64) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("INSERT INTO ev VALUES (1, 7), (2, 8)").unwrap();
    db.query("CREATE TABLE a (k2 Int64) ENGINE = MergeTree ORDER BY k2")
        .unwrap();
    db.query("INSERT INTO a VALUES (1)").unwrap();
    db.query("CREATE TABLE b (z Int64) ENGINE = MergeTree ORDER BY z")
        .unwrap();
    db.query("INSERT INTO b VALUES (7)").unwrap();

    let e_nest = db
        .query("DELETE FROM ev WHERE k NOT IN (SELECT k2 FROM a WHERE EXISTS (SELECT 1 FROM b WHERE z = outer_only))")
        .expect_err("unqualified outer column 2 levels down must be rejected as correlated");
    assert!(
        e_nest.to_string().to_ascii_lowercase().contains("correlated"),
        "unexpected nested-unqualified error: {e_nest}"
    );
    assert_eq!(col_ints(&db, "SELECT k FROM ev ORDER BY k"), vec![1, 2]);

    // 2. Outer reference inside a derived table MUST fail closed with InvalidArgument, 2 rows left
    let e_derived = db
        .query("DELETE FROM ev WHERE k NOT IN (SELECT kk FROM (SELECT k2 AS kk FROM a WHERE a.k2 = ev.outer_only) d)")
        .expect_err("outer ref inside derived table must be rejected as correlated");
    assert!(
        e_derived
            .to_string()
            .to_ascii_lowercase()
            .contains("correlated"),
        "unexpected derived-table error: {e_derived}"
    );
    assert_eq!(col_ints(&db, "SELECT k FROM ev ORDER BY k"), vec![1, 2]);

    // 3. Unflushed span `ALTER TABLE observations DELETE WHERE trace_id='<UPPER hex>'` deletes 1
    let tid_obs = TraceId::new_random();
    let tid_obs_keep = TraceId::new_random();
    let mut sp_obs = mk_span_with_tid(tid_obs, "u1", "obs_del", 1_000);
    sp_obs
        .attributes
        .insert("service_name".into(), JsonValue::String("api".into()));
    let mut sp_keep = mk_span_with_tid(tid_obs_keep, "u2", "obs_keep", 2_000);
    sp_keep
        .attributes
        .insert("service_name".into(), JsonValue::String("worker".into()));
    db.ingest_spans(vec![sp_obs, sp_keep]).unwrap();
    let upper_hex = tid_obs.to_hex().to_ascii_uppercase();
    let d_obs = db
        .query(&format!(
            "ALTER TABLE observations DELETE WHERE trace_id = '{upper_hex}'"
        ))
        .unwrap();
    assert_eq!(
        d_obs.rows[0][1],
        JsonValue::Int(1),
        "ALTER TABLE observations DELETE must normalize uppercase trace_id"
    );
    assert_eq!(
        col_strings(&db, "SELECT name FROM spans ORDER BY name"),
        vec!["obs_keep"]
    );

    // 4. `service_name` (and other span_to_row columns) in DML subquery MUST NOT be falsely flagged correlated
    let tid_api = TraceId::new_random();
    let mut sp_api = mk_span_with_tid(tid_api, "u3", "api_span", 3_000);
    sp_api
        .attributes
        .insert("service_name".into(), JsonValue::String("api".into()));
    db.ingest_spans(vec![sp_api]).unwrap();
    db.flush().unwrap();
    db.query("CREATE TABLE lbl (trace_id String) ENGINE = MergeTree ORDER BY trace_id")
        .unwrap();
    db.query(&format!(
        "INSERT INTO lbl VALUES ('{}'), ('{}')",
        tid_api.to_hex(),
        tid_obs_keep.to_hex()
    ))
    .unwrap();
    let expected_cnt = db
        .query("SELECT count(*) FROM lbl WHERE trace_id IN (SELECT trace_id FROM spans WHERE service_name = 'api')")
        .unwrap()
        .rows[0][0]
        .as_i64()
        .unwrap();
    assert_eq!(expected_cnt, 1);
    let del_lbl = db
        .query("DELETE FROM lbl WHERE trace_id IN (SELECT trace_id FROM spans WHERE service_name = 'api')")
        .unwrap();
    assert_eq!(del_lbl.rows[0][1], JsonValue::Int(expected_cnt));
    assert_eq!(
        col_strings(&db, "SELECT trace_id FROM lbl"),
        vec![tid_obs_keep.to_hex()]
    );

    // 5. `ADD COLUMN .. DEFAULT (SELECT 1), DELETE WHERE ..` must fail BEFORE adding the column
    db.query("CREATE TABLE add_def (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO add_def VALUES (1), (2)").unwrap();
    let _ = db
        .query("ALTER TABLE add_def ADD COLUMN c Int64 DEFAULT (SELECT 1), DELETE WHERE id = 1")
        .expect_err("DEFAULT (SELECT 1) in ALTER ADD COLUMN must fail closed");
    assert_eq!(
        col_ints(&db, "SELECT id FROM add_def ORDER BY id"),
        vec![1, 2],
        "aborted ALTER ADD COLUMN DEFAULT must not execute subsequent DELETE"
    );
    let cols_after = db.custom_tables().describe_table("add_def").unwrap();
    assert!(
        !cols_after.columns.iter().any(|c| c.name == "c"),
        "failed ADD COLUMN DEFAULT must not leave column 'c' added"
    );

    // 6. Schema oracle: denied table returns permission denied for both real and fake columns
    db.query("CREATE TABLE secret_o (real_col Int64) ENGINE = MergeTree ORDER BY real_col")
        .unwrap();
    let mut allowed_dml = std::collections::HashSet::new();
    allowed_dml.insert("r_own".to_string());
    db.create_role_or_replace(RoleDef {
        role_name: "dml_r".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: allowed_dml,
        api_key: Some("key_dml_r".into()),
        created_ns: 1,
    })
    .unwrap();
    db.query_as_role(
        "CREATE TABLE r_own (k Int64) ENGINE = MergeTree ORDER BY k",
        Some("dml_r"),
    )
    .unwrap();
    let e_real = db
        .query_as_role(
            "DELETE FROM r_own WHERE k IN (SELECT real_col FROM secret_o)",
            Some("dml_r"),
        )
        .expect_err("denied table with real col must fail");
    let e_fake = db
        .query_as_role(
            "DELETE FROM r_own WHERE k IN (SELECT nonexistent_col FROM secret_o)",
            Some("dml_r"),
        )
        .expect_err("denied table with fake col must fail");
    assert!(
        e_real.to_string().to_ascii_lowercase().contains("permission denied")
            && e_fake.to_string().to_ascii_lowercase().contains("permission denied"),
        "denied table must return permission denied for both real and fake cols: real={e_real}, fake={e_fake}"
    );
}

#[test]
fn json_path_and_attributes_outer_refs_fail_closed() {
    let tmp = TempDirGuard::new("tdb_json_attr");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    // 1. `ev.meta->'x'` (a JSON path on the DML target) inside a derived table is an outer
    //    reference: it must be rejected as correlated, not run as an empty NOT IN set.
    db.query("CREATE TABLE ev (k Int64, meta String) ENGINE = MergeTree ORDER BY k")
        .unwrap();
    db.query("INSERT INTO ev VALUES (1, 'm1'), (2, 'm2')").unwrap();
    db.query("CREATE TABLE a (k2 Int64) ENGINE = MergeTree ORDER BY k2")
        .unwrap();
    db.query("INSERT INTO a VALUES (1)").unwrap();
    let e_json = db
        .query("DELETE FROM ev WHERE k NOT IN (SELECT kk FROM (SELECT k2 AS kk FROM a WHERE a.k2 = ev.meta->'x') d)")
        .expect_err("JSON path on the DML target inside a derived table must be rejected as correlated");
    assert!(
        e_json.to_string().to_ascii_lowercase().contains("correlated"),
        "unexpected derived-table JSON path error: {e_json}"
    );
    assert_eq!(col_ints(&db, "SELECT k FROM ev ORDER BY k"), vec![1, 2]);

    // 2. `attributes.tag` in a subquery over a table with no `attributes` column can only reach
    //    the outer span row: it must be rejected as correlated and delete no span.
    let mut sp_gone = mk_span("u1", "attr_gone", 1_000);
    sp_gone
        .attributes
        .insert("tag".into(), JsonValue::String("gone".into()));
    let mut sp_gone2 = mk_span("u2", "attr_gone2", 2_000);
    sp_gone2
        .attributes
        .insert("tag".into(), JsonValue::String("gone2".into()));
    let mut sp_keep = mk_span("u3", "attr_keep", 3_000);
    sp_keep
        .attributes
        .insert("tag".into(), JsonValue::String("keep".into()));
    let keep_tid = sp_keep.trace_id.to_hex();
    db.ingest_spans(vec![sp_gone, sp_gone2, sp_keep]).unwrap();
    db.flush().unwrap();
    db.query("CREATE TABLE lbl (trace_id String, tag String) ENGINE = MergeTree ORDER BY trace_id")
        .unwrap();
    db.query(&format!("INSERT INTO lbl VALUES ('{keep_tid}', 'keep')"))
        .unwrap();
    let e_attr = db
        .query("DELETE FROM spans WHERE trace_id NOT IN (SELECT trace_id FROM lbl WHERE lbl.tag = attributes.tag)")
        .expect_err("attributes.<key> with no in-scope attributes column must be rejected as correlated");
    assert!(
        e_attr.to_string().to_ascii_lowercase().contains("correlated"),
        "unexpected attributes error: {e_attr}"
    );
    assert_eq!(
        col_strings(&db, "SELECT name FROM spans ORDER BY name"),
        vec!["attr_gone", "attr_gone2", "attr_keep"],
        "a rejected DELETE must leave every span"
    );

    // 3. Positive controls: `attributes.<key>` and `attributes->'key'` against `FROM spans` bind
    //    to the subquery's own span row, so these stay uncorrelated and run.
    db.query("DELETE FROM spans WHERE trace_id IN (SELECT trace_id FROM spans WHERE attributes.tag = 'gone')")
        .unwrap();
    assert_eq!(
        col_strings(&db, "SELECT name FROM spans ORDER BY name"),
        vec!["attr_gone2", "attr_keep"]
    );
    db.query("DELETE FROM spans WHERE trace_id IN (SELECT trace_id FROM spans WHERE attributes->'tag' = 'gone2')")
        .unwrap();
    assert_eq!(
        col_strings(&db, "SELECT name FROM spans ORDER BY name"),
        vec!["attr_keep"]
    );
}

/// Trace rows carry the merged span `attributes`, so a subquery over `traces` that reads
/// `attributes->'k'` or `attributes.k` reads its own trace row. It is uncorrelated and must run
/// for a custom-table target and for `spans`, not be rejected as correlated.
#[test]
fn traces_subquery_reading_attributes_is_not_rejected() {
    let tmp = TempDirGuard::new("tdb_traces_attr");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    let mut gone = mk_span("u1", "trace_attr_gone", 1_000);
    gone.attributes
        .insert("tag".into(), JsonValue::String("gone".into()));
    let mut keep = mk_span("u2", "trace_attr_keep", 2_000);
    keep.attributes
        .insert("tag".into(), JsonValue::String("keep".into()));
    let gone_tid = gone.trace_id.to_hex();
    let keep_tid = keep.trace_id.to_hex();
    db.ingest_spans(vec![gone, keep]).unwrap();
    db.flush().unwrap();
    db.query("CREATE TABLE lbl_tr (trace_id String, note String) ENGINE = MergeTree ORDER BY trace_id")
        .unwrap();
    db.query(&format!(
        "INSERT INTO lbl_tr VALUES ('{gone_tid}', 'g'), ('{keep_tid}', 'k')"
    ))
    .unwrap();

    // 1. `attributes->'tag'` over traces, custom-table target (which has no `attributes`).
    db.query("DELETE FROM lbl_tr WHERE trace_id IN (SELECT trace_id FROM traces WHERE attributes->'tag' = 'gone')")
        .unwrap_or_else(|e| panic!("traces subquery reading attributes->'tag' must run: {e}"));
    assert_eq!(col_strings(&db, "SELECT note FROM lbl_tr ORDER BY note"), vec!["k"]);

    // 2. `attributes.tag` over traces: not rejected, and it deletes exactly the rows whose trace
    //    the same traces filter selects.
    let count = |sql: &str| {
        db.query(sql)
            .unwrap_or_else(|e| panic!("SQL failed: {sql}: {e}"))
            .rows[0][0]
            .as_i64()
            .unwrap_or_else(|| panic!("expected a count from {sql}"))
    };
    let selected = count("SELECT count() FROM traces WHERE attributes.tag = 'keep'");
    let res = db
        .query("DELETE FROM lbl_tr WHERE trace_id IN (SELECT trace_id FROM traces WHERE attributes.tag = 'keep')")
        .unwrap_or_else(|e| panic!("traces subquery reading attributes.tag must run: {e}"));
    assert_eq!(
        res.rows[0][1].as_i64(),
        Some(selected),
        "affected rows must match the traces filter"
    );
    assert_eq!(count("SELECT count() FROM lbl_tr"), 1 - selected);

    // 3. `attributes->'tag'` over traces with `spans` as the target.
    db.query("DELETE FROM spans WHERE trace_id IN (SELECT trace_id FROM traces WHERE attributes->'tag' = 'gone')")
        .unwrap_or_else(|e| panic!("traces subquery reading attributes->'tag' must run for spans: {e}"));
    assert_eq!(
        col_strings(&db, "SELECT name FROM spans ORDER BY name"),
        vec!["trace_attr_keep"]
    );
}

/// The live P0 shape: a self-referencing `DELETE FROM spans ... NOT IN (SELECT trace_id FROM
/// spans WHERE user_id = 'u1')` deletes only the non-`u1` spans, memtable-only and flushed, in
/// both the `NOT IN` and `NOT (... IN ...)` forms, and the deletion survives a reopen.
#[test]
fn self_referencing_spans_not_in_memtable_flushed_and_reopen() {
    let forms = [
        "DELETE FROM spans WHERE trace_id NOT IN (SELECT trace_id FROM spans WHERE user_id = 'u1')",
        "DELETE FROM spans WHERE NOT (trace_id IN (SELECT trace_id FROM spans WHERE user_id = 'u1'))",
    ];
    let users = ["u0", "u1", "u2"];
    let total = 30usize;
    let kept = (0..total).filter(|i| i % 3 == 1).count();
    for sql in forms {
        for flushed in [false, true] {
            let tmp = TempDirGuard::new("tdb_p0_self_ref");
            {
                let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
                let spans: Vec<Span> = (0..total)
                    .map(|i| mk_span(users[i % 3], &format!("p0_{i}"), 1_000 + 10 * i as u64))
                    .collect();
                db.ingest_spans(spans).unwrap();
                if flushed {
                    db.flush().unwrap();
                }
                let select_cnt = db
                    .query("SELECT trace_id FROM spans WHERE trace_id NOT IN (SELECT trace_id FROM spans WHERE user_id = 'u1')")
                    .unwrap()
                    .rows
                    .len();
                assert_eq!(select_cnt, total - kept, "SELECT parity (flushed={flushed})");
                let res = db
                    .query(sql)
                    .unwrap_or_else(|e| panic!("{sql} failed (flushed={flushed}): {e}"));
                assert_eq!(
                    res.rows[0][1],
                    JsonValue::Int(select_cnt as i64),
                    "affected count must equal the same SELECT count: {sql} (flushed={flushed})"
                );
                let left = col_strings(&db, "SELECT user_id FROM spans");
                assert_eq!(left.len(), kept, "{sql} (flushed={flushed}) must keep every u1 span");
                assert!(
                    left.iter().all(|u| u == "u1"),
                    "{sql} (flushed={flushed}) left non-u1 spans: {left:?}"
                );
            }
            let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
            let left = col_strings(&db, "SELECT user_id FROM spans");
            assert_eq!(
                left.len(),
                kept,
                "{sql} (flushed={flushed}): deletion must hold after reopen"
            );
            assert!(
                left.iter().all(|u| u == "u1"),
                "{sql} (flushed={flushed}): non-u1 spans came back after reopen: {left:?}"
            );
        }
    }
}

/// Migration statements run in replicated-apply mode, where the newer DML correlation checks are
/// off, so `apply_migrations_dir` runs the full check before each statement. A migration with the
/// derived-table JSON-path `DELETE` fails as correlated and deletes nothing; the same migration
/// without the outer reference applies.
#[test]
fn migration_file_correlated_dml_fails_closed() {
    let tmp = TempDirGuard::new("tdb_migration");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
    let mig_dir = tmp.0.join("migrations");
    fs::create_dir_all(&mig_dir).unwrap();
    fs::write(
        mig_dir.join("0000_tables.sql"),
        "CREATE TABLE ev (k Int64, meta String) ENGINE = MergeTree ORDER BY k;\n\
         INSERT INTO ev VALUES (1, 'm1'), (2, 'm2');\n\
         CREATE TABLE a (k2 Int64) ENGINE = MergeTree ORDER BY k2;\n\
         INSERT INTO a VALUES (1);\n",
    )
    .unwrap();
    db.apply_migrations_dir(&mig_dir, None)
        .expect("the table migration applies");
    assert_eq!(col_ints(&db, "SELECT k FROM ev ORDER BY k"), vec![1, 2]);

    fs::write(
        mig_dir.join("0001_purge.sql"),
        "DELETE FROM ev WHERE k NOT IN \
         (SELECT kk FROM (SELECT k2 AS kk FROM a WHERE a.k2 = ev.meta->'x') d);\n",
    )
    .unwrap();
    let err = db
        .apply_migrations_dir(&mig_dir, None)
        .expect_err("a correlated migration DELETE must fail closed");
    assert!(
        err.to_string().to_ascii_lowercase().contains("correlated"),
        "unexpected migration error: {err}"
    );
    assert_eq!(
        col_ints(&db, "SELECT k FROM ev ORDER BY k"),
        vec![1, 2],
        "a refused migration DELETE must delete nothing"
    );

    // Positive control: without the outer reference the migration applies.
    fs::remove_file(mig_dir.join("0001_purge.sql")).unwrap();
    fs::write(
        mig_dir.join("0001_purge_fixed.sql"),
        "DELETE FROM ev WHERE k NOT IN \
         (SELECT kk FROM (SELECT k2 AS kk FROM a WHERE a.k2 = 1) d);\n",
    )
    .unwrap();
    db.apply_migrations_dir(&mig_dir, None)
        .expect("an uncorrelated migration DELETE applies");
    assert_eq!(col_ints(&db, "SELECT k FROM ev ORDER BY k"), vec![1]);
}

fn seed_three_billing_spans(db: &TrajectDb, flush: bool) {
    db.query("DELETE FROM spans").unwrap();
    let tid1 = TraceId::new_random();
    let tid2 = TraceId::new_random();
    let tid3 = TraceId::new_random();
    let mk = |tid: TraceId, name: &str, out: &str| Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        name: name.into(),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_001_000_000_000,
        output_text: out.into(),
        ..Span::default()
    };
    db.ingest_spans(vec![
        mk(tid1, "s1", "billing invoice generated"),
        mk(tid2, "s2", "billing payment settled"),
        mk(tid3, "s3", "shipping label printed"),
    ])
    .unwrap();
    if flush {
        db.flush().unwrap();
    }
    assert_eq!(
        db.query("SELECT count(*) FROM spans WHERE MATCHES 'billing'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
}

#[test]
fn dml_search_predicates_are_refused() {
    let tmp = TempDirGuard::new("dml_search_pred_refused");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    for flush in [false, true] {
        for sql in [
            "DELETE FROM spans WHERE MATCHES 'billing'",
            "DELETE FROM spans WHERE NOT MATCHES 'billing'",
            "DELETE FROM spans WHERE NOT SIMILAR_TO 'billing' TOP 1",
            "DELETE FROM spans WHERE NOT TRAJECTORY 'TOOL(x)'",
            "DELETE FROM spans WHERE NOT spans.TRAJECTORY 'TOOL(x)'",
            "DELETE FROM spans WHERE CASE WHEN MATCHES 'billing' THEN 1 ELSE 0 END = 1",
            "EXPLAIN ANALYZE DELETE FROM spans WHERE NOT MATCHES 'billing'",
            "ALTER TABLE spans DELETE WHERE MATCHES 'billing'",
            "ALTER TABLE spans DELETE WHERE NOT MATCHES 'billing'",
            "ALTER TABLE spans DELETE WHERE NOT SIMILAR_TO 'billing' TOP 1",
            "ALTER TABLE spans DELETE WHERE NOT TRAJECTORY 'TOOL(x)'",
            "ALTER TABLE spans DELETE WHERE NOT spans.TRAJECTORY 'TOOL(x)'",
            "ALTER TABLE spans DELETE WHERE CASE WHEN MATCHES 'billing' THEN 1 ELSE 0 END = 1",
            "EXPLAIN ANALYZE ALTER TABLE spans DELETE WHERE NOT MATCHES 'billing'",
        ] {
            seed_three_billing_spans(&db, flush);
            let err = db
                .query(sql)
                .expect_err(&format!("must refuse `{sql}` (flush={flush})"));
            let msg = err.to_string();
            assert!(
                msg.contains("not supported directly in DELETE, UPDATE, or ALTER TABLE"),
                "unexpected error for `{sql}`: {msg}"
            );
            assert!(
                !msg.to_ascii_lowercase().contains("apply level"),
                "error must not mention apply level: {msg}"
            );
            if sql.contains("SIMILAR_TO") {
                assert!(
                    !msg.contains("IN (SELECT"),
                    "SIMILAR_TO refusal must not suggest IN (SELECT ...): {msg}"
                );
            } else {
                assert!(
                    msg.contains("(trace_id, span_id) IN (SELECT trace_id, span_id FROM spans WHERE"),
                    "MATCHES/TRAJECTORY refusal must include subquery hint: {msg}"
                );
            }
            assert_eq!(
                db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(),
                Some(3),
                "refused `{sql}` (flush={flush}) must leave all 3 spans intact"
            );
        }

        // PREPARE / EXECUTE path must also refuse on EXECUTE.
        seed_three_billing_spans(&db, flush);
        db.query("PREPARE p_bad_del AS DELETE FROM spans WHERE NOT MATCHES 'billing'")
            .unwrap();
        let err = db
            .query("EXECUTE p_bad_del")
            .expect_err("EXECUTE of bad DELETE must be refused");
        assert!(
            err.to_string()
                .contains("not supported directly in DELETE, UPDATE, or ALTER TABLE"),
            "unexpected EXECUTE error: {err}"
        );
        assert_eq!(
            db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(3),
            "refused EXECUTE must leave all 3 spans intact"
        );
        db.query("DEALLOCATE p_bad_del").unwrap();
    }
}

#[test]
fn search_subquery_delete_works() {
    let tmp = TempDirGuard::new("search_subquery_delete");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    for flush in [false, true] {
        seed_three_billing_spans(&db, flush);
        db.query(
            "DELETE FROM spans WHERE (trace_id, span_id) NOT IN (SELECT trace_id, span_id FROM spans WHERE MATCHES 'billing')",
        )
        .unwrap();
        assert_eq!(
            db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(2),
            "NOT IN (SELECT ... WHERE MATCHES 'billing') must delete only the 1 non-billing span (flush={flush})"
        );
        assert_eq!(
            db.query("SELECT count(*) FROM spans WHERE MATCHES 'billing'")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(2),
            "both billing spans must survive (flush={flush})"
        );

        // Positive IN hint form must delete only the 2 billing spans and keep the 1 non-billing span.
        seed_three_billing_spans(&db, flush);
        db.query(
            "DELETE FROM spans WHERE (trace_id, span_id) IN (SELECT trace_id, span_id FROM spans WHERE MATCHES 'billing')",
        )
        .unwrap();
        assert_eq!(
            db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(1),
            "IN (SELECT ... WHERE MATCHES 'billing') must delete the 2 billing spans (flush={flush})"
        );
        assert_eq!(
            db.query("SELECT count(*) FROM spans WHERE MATCHES 'billing'")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(0),
            "no billing spans must remain after IN subquery delete (flush={flush})"
        );
    }
}

#[test]
fn multi_action_alter_refused_first() {
    let tmp = TempDirGuard::new("multi_action_alter_search_refusal");
    let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();

    // Custom MergeTree table: multi-action ALTER, UPDATE WHERE, and UPDATE assignment.
    db.query("CREATE TABLE t (id Int64, label String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t (id, label) VALUES (1, 'one'), (2, 'two'), (3, 'three')")
        .unwrap();

    for sql in [
        "ALTER TABLE t DELETE WHERE id = 1, DELETE WHERE NOT MATCHES 'x'",
        "ALTER TABLE t UPDATE label = 'changed' WHERE id = 1, UPDATE label = 'bad' WHERE NOT MATCHES 'x'",
        "ALTER TABLE t UPDATE label = CASE WHEN MATCHES 'x' THEN 'a' ELSE 'b' END WHERE id = 1",
        "UPDATE t SET label = 'z' WHERE NOT MATCHES 'x'",
        "UPDATE t SET label = CASE WHEN MATCHES 'x' THEN 'a' ELSE 'b' END WHERE id = 1",
        "DELETE FROM t WHERE NOT SIMILAR_TO 'x' TOP 1",
    ] {
        let err = db.query(sql).expect_err(&format!("must refuse `{sql}`"));
        let msg = err.to_string();
        assert!(
            msg.contains("not supported directly in DELETE, UPDATE, or ALTER TABLE predicates"),
            "unexpected error for `{sql}`: {msg}"
        );
        assert_eq!(
            db.query("SELECT id, label FROM t ORDER BY id").unwrap().rows,
            vec![
                vec![JsonValue::Int(1), JsonValue::String("one".into())],
                vec![JsonValue::Int(2), JsonValue::String("two".into())],
                vec![JsonValue::Int(3), JsonValue::String("three".into())],
            ],
            "refused `{sql}` must leave custom table rows completely unchanged"
        );
    }

    // Relational table: DELETE and UPDATE (WHERE and SET assignment) must also be refused.
    db.query("CREATE TABLE rel_t (id INT PRIMARY KEY, label TEXT)")
        .unwrap();
    db.query("INSERT INTO rel_t (id, label) VALUES (1, 'r1'), (2, 'r2')")
        .unwrap();
    for sql in [
        "DELETE FROM rel_t WHERE NOT MATCHES 'x'",
        "UPDATE rel_t SET label = 'z' WHERE NOT MATCHES 'x'",
        "UPDATE rel_t SET label = CASE WHEN MATCHES 'x' THEN 'a' ELSE 'b' END WHERE id = 1",
    ] {
        let err = db.query(sql).expect_err(&format!("must refuse `{sql}`"));
        let msg = err.to_string();
        assert!(
            msg.contains("not supported directly in DELETE, UPDATE, or ALTER TABLE predicates"),
            "unexpected error for `{sql}`: {msg}"
        );
        assert_eq!(
            db.query("SELECT id, label FROM rel_t ORDER BY id").unwrap().rows,
            vec![
                vec![JsonValue::Int(1), JsonValue::String("r1".into())],
                vec![JsonValue::Int(2), JsonValue::String("r2".into())],
            ],
            "refused `{sql}` must leave relational table rows unchanged"
        );
    }
}

#[test]
fn migration_file_refuses_dml_search_predicates_and_resumes_past_it() {
    use trajectdb::server::http::HttpRequest;
    use trajectdb::server::routes::handle_request;
    use trajectdb::storage::migrations::{MigrationProgressStep, statement_hash};

    let tmp = TempDirGuard::new("mig_file_dml_search");
    let db_dir = tmp.0.join("db");
    let mig_dir = tmp.0.join("migrations");
    std::fs::create_dir_all(&mig_dir).unwrap();

    let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    db.query("CREATE TABLE mig_t (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    seed_three_billing_spans(&db, false);

    let s1 = "INSERT INTO mig_t (id) VALUES (1)";
    let s2 = "DELETE FROM spans WHERE NOT MATCHES 'billing'";
    let s3 = "INSERT INTO mig_t (id) VALUES (2)";
    let mig_sql = format!("{s1};\n{s2};\n{s3};\n");
    std::fs::write(mig_dir.join("0001_bad_search_delete.sql"), &mig_sql).unwrap();

    // 1. Fresh run: refused BEFORE statement 1 runs; neither INSERT nor DELETE executes.
    let err = db
        .apply_migrations_dir(&mig_dir, None)
        .expect_err("migration file containing bad DELETE must be refused upfront");
    assert!(
        err.to_string()
            .contains("not supported directly in DELETE, UPDATE, or ALTER TABLE predicates"),
        "unexpected migration file error: {err}"
    );
    assert_eq!(
        db.query("SELECT count(*) FROM mig_t").unwrap().rows[0][0].as_i64(),
        Some(0),
        "statement 1 INSERT must not run when statement 2 is refused upfront"
    );
    assert_eq!(
        db.query("SELECT count(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(3),
        "all 3 spans must remain intact"
    );

    // 2. With resume progress already past the bad DELETE, remaining statements complete cleanly.
    db.migrations()
        .set_progress(
            "0001_bad_search_delete",
            vec![
                MigrationProgressStep {
                    hash: statement_hash(s1),
                    irreversible: true,
                },
                MigrationProgressStep {
                    hash: statement_hash(s2),
                    irreversible: true,
                },
            ],
        )
        .unwrap();
    let applied = db
        .apply_migrations_dir(&mig_dir, None)
        .expect("resuming past already-applied bad DELETE must complete");
    assert_eq!(applied.iter().map(|r| r.version.as_str()).collect::<Vec<_>>(), vec!["0001_bad_search_delete"]);
    assert_eq!(
        db.query("SELECT id FROM mig_t ORDER BY id").unwrap().rows,
        vec![vec![JsonValue::Int(2)]]
    );

    // 3. Direct HTTP /api/v1/admin/migrations/record (forward + down) and /rollback must refuse upfront.
    let post = |path: &str, body: &str| {
        handle_request(
            &db,
            &HttpRequest {
                method: "POST".into(),
                path: path.into(),
                query: String::new(),
                headers: std::collections::HashMap::from([("content-type".into(), "application/json".into())]),
                body: body.as_bytes().to_vec(),
            },
        )
    };
    let r_fwd = post(
        "/api/v1/admin/migrations/record",
        r#"{"version":"0002_http_fwd","statements":["INSERT INTO mig_t (id) VALUES (99)","DELETE FROM spans WHERE NOT MATCHES 'billing'"]}"#,
    );
    assert_eq!(r_fwd.status, 400);
    assert!(
        String::from_utf8_lossy(&r_fwd.body)
            .contains("not supported directly in DELETE, UPDATE, or ALTER TABLE predicates"),
        "unexpected HTTP record error: {}",
        String::from_utf8_lossy(&r_fwd.body)
    );
    assert_eq!(
        db.query("SELECT id FROM mig_t ORDER BY id").unwrap().rows,
        vec![vec![JsonValue::Int(2)]],
        "forward HTTP migration must not run INSERT before refusing bad DELETE"
    );

    let r_down = post(
        "/api/v1/admin/migrations/record",
        r#"{"version":"0003_http_down","statements":["INSERT INTO mig_t (id) VALUES (100)"],"down":["DELETE FROM spans WHERE NOT MATCHES 'billing'"]}"#,
    );
    assert_eq!(r_down.status, 400);
    assert!(
        String::from_utf8_lossy(&r_down.body)
            .contains("not supported directly in DELETE, UPDATE, or ALTER TABLE predicates"),
        "unexpected HTTP down error: {}",
        String::from_utf8_lossy(&r_down.body)
    );
    assert_eq!(
        db.query("SELECT id FROM mig_t ORDER BY id").unwrap().rows,
        vec![vec![JsonValue::Int(2)]],
        "bad down statement must refuse HTTP migration before INSERT runs"
    );

    let r_rb = post(
        "/api/v1/admin/migrations/rollback",
        r#"{"version":"0001_bad_search_delete","inverse_sqls":["DELETE FROM spans WHERE NOT MATCHES 'billing'"]}"#,
    );
    assert_eq!(r_rb.status, 400);
    assert!(
        String::from_utf8_lossy(&r_rb.body)
            .contains("not supported directly in DELETE, UPDATE, or ALTER TABLE predicates"),
        "unexpected HTTP rollback error: {}",
        String::from_utf8_lossy(&r_rb.body)
    );
}

fn seed_qualified_delete_spans(db: &TrajectDb, flush: bool, s1_tag: &str) -> TraceId {
    let tid1 = TraceId::new_random();
    let mut s1 = mk_span_with_tid(tid1, "u1", "s1", 1_700_000_001_000_000_000);
    s1.input_tokens = 1200;
    s1.tags = vec![s1_tag.to_string()];
    s1.attributes
        .insert("environment".into(), JsonValue::String("prod".into()));
    s1.attributes
        .insert("region".into(), JsonValue::String("us".into()));

    let mut s2 = mk_span("u2", "s2", 1_700_000_002_000_000_000);
    s2.input_tokens = 60;
    s2.tags = vec!["other_2".to_string()];
    s2.attributes
        .insert("region".into(), JsonValue::String("eu".into()));

    let mut s3 = mk_span("u2", "s3", 1_700_000_003_000_000_000);
    s3.input_tokens = 60;
    s3.tags = vec!["other_3".to_string()];

    db.ingest_span(s1).unwrap();
    db.ingest_span(s2).unwrap();
    db.ingest_span(s3).unwrap();
    if flush {
        db.flush().unwrap();
    }
    tid1
}

#[test]
fn span_qualified_name_delete_and_alter_flushed_unflushed_and_restart() {
    for flush in [false, true] {
        for use_alter in [false, true] {
            let mode = format!("flush={flush},alter={use_alter}");

            // Every table- and database-qualified predicate case (plus bracket/arrow/mapContains/OR).
            let cases: Vec<(&str, i64, Vec<&str>)> = vec![
                ("spans.environment IS NULL", 2, vec!["s1"]),
                ("default.spans.environment IS NULL", 2, vec!["s1"]),
                ("spans.attributes.environment IS NULL", 2, vec!["s1"]),
                ("coalesce(spans.attributes.environment, '') = ''", 2, vec!["s1"]),
                ("NOT mapContains(spans.attrs_string, 'environment')", 2, vec!["s1"]),
                ("spans.user_id IS NULL", 0, vec!["s1", "s2", "s3"]),
                ("spans.user_id = 'u1'", 1, vec!["s2", "s3"]),
                ("spans.input_tokens > '500'", 1, vec!["s2", "s3"]),
                ("spans.attributes.region IS NULL OR spans.name = 's1'", 2, vec!["s2"]),
                ("spans.attributes['region'] IS NULL", 1, vec!["s1", "s2"]),
                ("spans.attributes->'region' IS NULL", 1, vec!["s1", "s2"]),
                ("NOT mapContains(spans.attrs_string, 'region')", 1, vec!["s1", "s2"]),
                ("arrayExists(name -> name = spans.name, tags)", 0, vec!["s1", "s2", "s3"]),
                ("arrayExists(span_id -> span_id = spans.id, tags)", 0, vec!["s1", "s2", "s3"]),
                ("arrayExists(user_id -> user_id = spans.end_user_id, tags)", 0, vec!["s1", "s2", "s3"]),
            ];

            for (case_idx, (pred, want_removed, want_remaining)) in cases.into_iter().enumerate() {
                let tmp = TempDirGuard::new(&format!("tdb_qnd_{flush}_{use_alter}_{case_idx}"));
                let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
                let _tid1 = seed_qualified_delete_spans(&db, flush, "other_1");

                let sql = if use_alter {
                    format!("ALTER TABLE spans DELETE WHERE {pred}")
                } else {
                    format!("DELETE FROM spans WHERE {pred}")
                };
                let res = db
                    .query(&sql)
                    .unwrap_or_else(|e| panic!("[{mode}] `{sql}` failed: {e}"));
                let removed = res.rows[0][1].as_i64().unwrap();
                assert_eq!(removed, want_removed, "[{mode}] `{sql}` affected mismatch");
                let want: Vec<String> = want_remaining.iter().map(|s| (*s).to_string()).collect();
                assert_eq!(
                    col_strings(&db, "SELECT name FROM spans ORDER BY name"),
                    want,
                    "[{mode}] `{sql}` remaining rows mismatch before restart"
                );

                // Verify durability and replay across a full database restart.
                drop(db);
                let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
                assert_eq!(
                    col_strings(&reopened, "SELECT name FROM spans ORDER BY name"),
                    want,
                    "[{mode}] `{sql}` remaining rows mismatch after restart"
                );
            }

            // Trace-id qualified delete (`spans.trace_id = '<trace of s1>'`).
            {
                let tmp = TempDirGuard::new(&format!("tdb_qnd_tid_{flush}_{use_alter}"));
                let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
                let tid1 = seed_qualified_delete_spans(&db, flush, "other_1");
                let pred = format!("spans.trace_id = '{}'", tid1.to_hex());
                let sql = if use_alter {
                    format!("ALTER TABLE spans DELETE WHERE {pred}")
                } else {
                    format!("DELETE FROM spans WHERE {pred}")
                };
                let removed = db.query(&sql).unwrap().rows[0][1].as_i64().unwrap();
                assert_eq!(removed, 1, "[{mode}] `{sql}` must remove 1");
                let want = vec!["s2".to_string(), "s3".to_string()];
                assert_eq!(col_strings(&db, "SELECT name FROM spans ORDER BY name"), want);
                drop(db);
                let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
                assert_eq!(col_strings(&reopened, "SELECT name FROM spans ORDER BY name"), want);
            }

            // Lambda with non-shadowing parameter strips `spans.name` and deletes matching span,
            // while shadowing parameter `name` removes 0 even when tags match.
            {
                let tmp = TempDirGuard::new(&format!("tdb_qnd_lam_{flush}_{use_alter}"));
                let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
                let _tid1 = seed_qualified_delete_spans(&db, flush, "s1");

                let shadow_sql = if use_alter {
                    "ALTER TABLE spans DELETE WHERE arrayExists(name -> name = spans.name, tags)"
                } else {
                    "DELETE FROM spans WHERE arrayExists(name -> name = spans.name, tags)"
                };
                let removed_shadow = db.query(shadow_sql).unwrap().rows[0][1].as_i64().unwrap();
                assert_eq!(removed_shadow, 0, "[{mode}] shadowed lambda must remove 0");
                assert_eq!(
                    col_strings(&db, "SELECT name FROM spans ORDER BY name"),
                    vec!["s1", "s2", "s3"]
                );

                let match_sql = if use_alter {
                    "ALTER TABLE spans DELETE WHERE arrayExists(t -> t = spans.name, tags)"
                } else {
                    "DELETE FROM spans WHERE arrayExists(t -> t = spans.name, tags)"
                };
                let removed_match = db.query(match_sql).unwrap().rows[0][1].as_i64().unwrap();
                assert_eq!(removed_match, 1, "[{mode}] non-shadowed lambda must remove s1");
                let want = vec!["s2".to_string(), "s3".to_string()];
                assert_eq!(col_strings(&db, "SELECT name FROM spans ORDER BY name"), want);
                drop(db);
                let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
                assert_eq!(col_strings(&reopened, "SELECT name FROM spans ORDER BY name"), want);
            }

            // Invalid numeric literal error parity: `spans.input_tokens > 'abc'` gives the exact
            // error of bare `input_tokens > 'abc'` and removes 0 spans.
            {
                let tmp = TempDirGuard::new(&format!("tdb_qnd_numerr_{flush}_{use_alter}"));
                let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
                let _tid1 = seed_qualified_delete_spans(&db, flush, "other_1");

                let (bare_sql, qual_sql) = if use_alter {
                    (
                        "ALTER TABLE spans DELETE WHERE input_tokens > 'abc'",
                        "ALTER TABLE spans DELETE WHERE spans.input_tokens > 'abc'",
                    )
                } else {
                    (
                        "DELETE FROM spans WHERE input_tokens > 'abc'",
                        "DELETE FROM spans WHERE spans.input_tokens > 'abc'",
                    )
                };
                let bare_err = db
                    .query(bare_sql)
                    .expect_err("bare invalid numeric comparison must fail")
                    .to_string();
                let qual_err = db
                    .query(qual_sql)
                    .expect_err("qualified invalid numeric comparison must fail")
                    .to_string();
                assert_eq!(
                    qual_err, bare_err,
                    "[{mode}] `{qual_sql}` error must match `{bare_sql}`"
                );
                let want = vec!["s1".to_string(), "s2".to_string(), "s3".to_string()];
                assert_eq!(col_strings(&db, "SELECT name FROM spans ORDER BY name"), want);
                drop(db);
                let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
                assert_eq!(col_strings(&reopened, "SELECT name FROM spans ORDER BY name"), want);
            }
        }

        // `ALTER TABLE observations` (and `default.observations`) with `observations.` prefix.
        for (alias_idx, sql) in [
            "ALTER TABLE observations DELETE WHERE observations.environment IS NULL",
            "ALTER TABLE default.observations DELETE WHERE default.observations.environment IS NULL",
        ]
        .into_iter()
        .enumerate()
        {
            let tmp = TempDirGuard::new(&format!("tdb_qnd_obs_{flush}_{alias_idx}"));
            let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
            let _tid1 = seed_qualified_delete_spans(&db, flush, "other_1");
            let removed = db.query(sql).unwrap().rows[0][1].as_i64().unwrap();
            assert_eq!(removed, 2, "flush={flush} `{sql}` must remove 2");
            let want = vec!["s1".to_string()];
            assert_eq!(col_strings(&db, "SELECT name FROM spans ORDER BY name"), want);
            drop(db);
            let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
            assert_eq!(col_strings(&reopened, "SELECT name FROM spans ORDER BY name"), want);
        }
    }
}


#[test]
fn other_table_qualified_name_delete_update_and_alter() {
    let fetch_id_val = |db: &TrajectDb, tbl: &str| -> Vec<(i64, Option<i64>)> {
        db.query(&format!("SELECT id, val FROM {tbl} ORDER BY id"))
            .unwrap()
            .rows
            .into_iter()
            .map(|r| (r[0].as_i64().unwrap(), r[1].as_i64()))
            .collect()
    };

    // 1. `items (id, val)` with (1, 10), (2, NULL) — tested with ENGINE, without ENGINE
    //    (ClickHouse-typed custom table), and as a legacy relational user table without ENGINE.
    for (variant, ddl) in [
        (
            "with_engine",
            "CREATE TABLE items (id Int64, val Nullable(Int64)) ENGINE = MergeTree ORDER BY id",
        ),
        (
            "without_engine_ch",
            "CREATE TABLE items (id Int64, val Nullable(Int64))",
        ),
        (
            "without_engine_legacy",
            "CREATE TABLE items (id INT, val INT)",
        ),
    ] {
        // DELETE FROM / ALTER TABLE DELETE WHERE with `items.` and `default.items.` prefixes.
        for (idx, sql) in [
            "DELETE FROM items WHERE items.val IS NULL",
            "DELETE FROM items WHERE default.items.val IS NULL",
            "ALTER TABLE items DELETE WHERE items.val IS NULL",
            "ALTER TABLE items DELETE WHERE default.items.val IS NULL",
        ]
        .into_iter()
        .enumerate()
        {
            let tmp = TempDirGuard::new(&format!("tdb_qnd2_del_{variant}_{idx}"));
            let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
            db.query(ddl).unwrap();
            db.query("INSERT INTO items (id, val) VALUES (1, 10), (2, NULL)")
                .unwrap();

            let removed = db.query(sql).unwrap().rows[0][1].as_i64().unwrap();
            assert_eq!(removed, 1, "[{variant}] `{sql}` must remove 1, not 2");
            assert_eq!(fetch_id_val(&db, "items"), vec![(1, Some(10))]);

            drop(db);
            let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
            assert_eq!(fetch_id_val(&reopened, "items"), vec![(1, Some(10))]);
        }

        // UPDATE and ALTER TABLE UPDATE on both assignment values and WHERE expression.
        for (idx, sql) in [
            "UPDATE items SET val = items.val + 1 WHERE id = 1",
            "UPDATE items SET val = items.val + 1 WHERE items.id = 1",
            "UPDATE items SET val = default.items.val + 1 WHERE default.items.id = 1",
            "ALTER TABLE items UPDATE val = items.val + 1 WHERE id = 1",
            "ALTER TABLE items UPDATE val = items.val + 1 WHERE items.id = 1",
        ]
        .into_iter()
        .enumerate()
        {
            let tmp = TempDirGuard::new(&format!("tdb_qnd2_upd_{variant}_{idx}"));
            let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
            db.query(ddl).unwrap();
            db.query("INSERT INTO items (id, val) VALUES (1, 10), (2, NULL)")
                .unwrap();

            let updated = db.query(sql).unwrap().rows[0][1].as_i64().unwrap();
            assert_eq!(updated, 1, "[{variant}] `{sql}` must update 1 row");
            let want = vec![(1, Some(11)), (2, None)];
            assert_eq!(
                fetch_id_val(&db, "items"),
                want,
                "[{variant}] `{sql}` must write 11, not NULL"
            );

            drop(db);
            let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
            assert_eq!(fetch_id_val(&reopened, "items"), want);
        }
    }

    // 2. Table `ev (id Int64, ev JSON)` (column named like the table):
    //    `ev.id = 1` strips and removes 1; `ev.status = 'x'` stays a JSON path and works as today;
    //    same-ALTER ADD COLUMN / RENAME COLUMN / DROP COLUMN stay deterministic on replay.
    for (variant, ddl) in [
        (
            "with_engine",
            "CREATE TABLE ev (id Int64, ev JSON) ENGINE = MergeTree ORDER BY id",
        ),
        ("without_engine", "CREATE TABLE ev (id Int64, ev JSON)"),
    ] {
        let tmp = TempDirGuard::new(&format!("tdb_qnd2_ev_{variant}"));
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        db.query(ddl).unwrap();
        db.query(
            r#"INSERT INTO ev (id, ev) VALUES (1, '{"status":"keep"}'), (2, '{"status":"x"}'), (3, '{"status":"other"}')"#,
        )
        .unwrap();

        let removed_id = db
            .query("DELETE FROM ev WHERE ev.id = 1")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(removed_id, 1, "[{variant}] `ev.id = 1` must remove 1");

        let removed_json = db
            .query("DELETE FROM ev WHERE ev.status = 'x'")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(
            removed_json, 1,
            "[{variant}] `ev.status = 'x'` must resolve JSON field of column `ev` and remove 1"
        );

        let updated_ev = db
            .query("UPDATE ev SET id = ev.id + 10 WHERE ev.status = 'other'")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(updated_ev, 1, "[{variant}] UPDATE ev must strip ev.id and preserve ev.status");
        let ids: Vec<i64> = db
            .query("SELECT id FROM ev ORDER BY id")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect();
        assert_eq!(ids, vec![13]);

        // ALTER TABLE ev DELETE WHERE ev.kind IS NULL, ADD COLUMN kind String:
        // DELETE runs before `kind` exists, and `kind` is added by the same ALTER, so `ev.kind`
        // stays unstripped and reads the JSON field on both the first run and post-crash replay.
        let fetch_ev_ids = |db: &TrajectDb| -> Vec<i64> {
            db.query("SELECT id FROM ev ORDER BY id")
                .unwrap()
                .rows
                .into_iter()
                .map(|r| r[0].as_i64().unwrap())
                .collect()
        };
        db.query("DELETE FROM ev").unwrap();
        db.query(
            r#"INSERT INTO ev (id, ev) VALUES (1, '{"kind":"keep"}'), (2, '{}')"#,
        )
        .unwrap();
        db.query("ALTER TABLE ev DELETE WHERE ev.kind IS NULL, ADD COLUMN kind String")
            .unwrap();
        assert_eq!(
            fetch_ev_ids(&db),
            vec![1],
            "[{variant}] ALTER DELETE+ADD must read JSON ev.kind and remove only row 2"
        );

        // Crash behind action 1 (DELETE commits, crash before ADD, then reopen and replay):
        // and crash behind action 1 of ADD+UPDATE (ADD commits, crash before UPDATE, then reopen and replay).
        {
            let crash_tmp = TempDirGuard::new(&format!("tdb_qnd2_ev_crash_{variant}"));
            let alter_del_add =
                "ALTER TABLE ev DELETE WHERE ev.kind IS NULL, ADD COLUMN IF NOT EXISTS kind String DEFAULT 'x'";
            {
                let cdb = TrajectDb::open(DbConfig::new(&crash_tmp.0)).unwrap();
                cdb.query(ddl).unwrap();
                cdb.query(
                    r#"INSERT INTO ev (id, ev) VALUES (1, '{"kind":"keep"}'), (2, '{}')"#,
                )
                .unwrap();
                // Simulate crash right after action 1 (DELETE committed, ADD did not run yet).
                cdb.query("ALTER TABLE ev DELETE WHERE ev.kind IS NULL").unwrap();
                assert_eq!(fetch_ev_ids(&cdb), vec![1]);
            }
            {
                let cdb = TrajectDb::open(DbConfig::new(&crash_tmp.0)).unwrap();
                // Replaying the full statement completes ADD while preserving row 1.
                cdb.query(alter_del_add).unwrap();
                assert_eq!(fetch_ev_ids(&cdb), vec![1]);
                // Replaying again after ADD already exists still reads JSON ev.kind (removes only row 4).
                cdb.query(
                    r#"INSERT INTO ev (id, ev, kind) VALUES (3, '{"kind":"keep"}', 'x'), (4, '{}', 'x')"#,
                )
                .unwrap();
                cdb.query(alter_del_add).unwrap();
                assert_eq!(
                    fetch_ev_ids(&cdb),
                    vec![1, 3],
                    "[{variant}] replay after ADD must read JSON ev.kind and remove only row 4"
                );
            }

            // Crash behind action 1 of ALTER ... ADD COLUMN, UPDATE (expects JSON field).
            let alter_add_upd =
                "ALTER TABLE ev ADD COLUMN IF NOT EXISTS kind2 String DEFAULT 'a', UPDATE id = ev.id + 100 WHERE ev.kind2 = 'a'";
            {
                let cdb = TrajectDb::open(DbConfig::new(&crash_tmp.0)).unwrap();
                cdb.query("DELETE FROM ev").unwrap();
                cdb.query(
                    r#"INSERT INTO ev (id, ev) VALUES (1, '{"kind2":"a"}'), (2, '{"kind2":"b"}')"#,
                )
                .unwrap();
                // Simulate crash right after action 1 (ADD COLUMN committed, UPDATE not yet run).
                cdb.query("ALTER TABLE ev ADD COLUMN IF NOT EXISTS kind2 String DEFAULT 'a'")
                    .unwrap();
            }
            {
                let cdb = TrajectDb::open(DbConfig::new(&crash_tmp.0)).unwrap();
                cdb.query(alter_add_upd).unwrap();
                assert_eq!(
                    fetch_ev_ids(&cdb),
                    vec![2, 101],
                    "[{variant}] crash replay of ADD+UPDATE must read JSON ev.kind2 and update only row 1"
                );
            }
        }

        // ALTER TABLE ev ADD COLUMN + UPDATE in one statement (fresh run): expects JSON field.
        db.query("DELETE FROM ev").unwrap();
        db.query(
            r#"INSERT INTO ev (id, ev) VALUES (10, '{"kind3":"a"}'), (11, '{"kind3":"b"}')"#,
        )
        .unwrap();
        db.query(
            "ALTER TABLE ev ADD COLUMN IF NOT EXISTS kind3 String DEFAULT 'a', UPDATE id = ev.id + 100 WHERE ev.kind3 = 'a'",
        )
        .unwrap();
        assert_eq!(
            fetch_ev_ids(&db),
            vec![11, 110],
            "[{variant}] fresh ALTER ADD+UPDATE must read JSON ev.kind3 and update only row 10"
        );

        // DROP COLUMN in same ALTER: `ev.tag` stays unstripped and reads JSON both before drop
        // and on replay after crash behind the first action.
        db.query("DELETE FROM ev").unwrap();
        db.query("ALTER TABLE ev ADD COLUMN tag String DEFAULT 'b'")
            .unwrap();
        db.query(
            r#"INSERT INTO ev (id, ev, tag) VALUES (1, '{"tag":"keep"}', 'a'), (2, '{"tag":"a"}', 'b'), (3, '{}', 'c')"#,
        )
        .unwrap();
        let alter_del_drop = "ALTER TABLE ev DELETE WHERE ev.tag = 'a', DROP COLUMN IF EXISTS tag";
        db.query(alter_del_drop).unwrap();
        assert_eq!(
            fetch_ev_ids(&db),
            vec![1, 3],
            "[{variant}] DELETE+DROP must read JSON ev.tag and remove only row 2"
        );
        db.query(
            r#"INSERT INTO ev (id, ev) VALUES (4, '{"tag":"a"}'), (5, '{"tag":"keep"}')"#,
        )
        .unwrap();
        db.query(alter_del_drop).unwrap();
        assert_eq!(
            fetch_ev_ids(&db),
            vec![1, 3, 5],
            "[{variant}] replay after DROP COLUMN must still read JSON ev.tag and remove only row 4"
        );

        // RENAME COLUMN in same ALTER: both old and new names stay unstripped and read JSON
        // before rename AND after crash behind the first action (RENAME committed, DELETE replayed).
        db.query("DELETE FROM ev").unwrap();
        db.query("ALTER TABLE ev ADD COLUMN old_tag String DEFAULT 'b'")
            .unwrap();
        db.query(
            r#"INSERT INTO ev (id, ev, old_tag) VALUES (1, '{"old_tag":"keep","new_tag":"keep"}', 'a'), (2, '{"old_tag":"a","new_tag":"keep"}', 'b'), (3, '{"old_tag":"keep","new_tag":"a"}', 'b')"#,
        )
        .unwrap();
        let alter_del_rename =
            "ALTER TABLE ev DELETE WHERE ev.old_tag = 'a', RENAME COLUMN IF EXISTS old_tag TO new_tag";
        db.query(alter_del_rename).unwrap();
        assert_eq!(
            fetch_ev_ids(&db),
            vec![1, 3],
            "[{variant}] DELETE+RENAME must read JSON ev.old_tag and remove only row 2"
        );
        let alter_rename_del =
            "ALTER TABLE ev RENAME COLUMN IF EXISTS old_tag TO new_tag, DELETE WHERE ev.new_tag = 'a'";
        db.query(alter_rename_del).unwrap();
        assert_eq!(
            fetch_ev_ids(&db),
            vec![1],
            "[{variant}] replay of RENAME+DELETE (after rename) must read JSON ev.new_tag and remove only row 3"
        );

        // Added or dropped column with the table's own name still counts for `has_table_named_col`.
        {
            let self_tmp = TempDirGuard::new(&format!("tdb_qnd2_ev_self_{variant}"));
            let sdb = TrajectDb::open(DbConfig::new(&self_tmp.0)).unwrap();
            let self_ddl = if variant == "with_engine" {
                "CREATE TABLE ev_self (id Int64, note String) ENGINE = MergeTree ORDER BY id"
            } else {
                "CREATE TABLE ev_self (id Int64, note String)"
            };
            sdb.query(self_ddl).unwrap();
            sdb.query("INSERT INTO ev_self (id, note) VALUES (1, 'a'), (2, 'b')")
                .unwrap();
            // ADD column named `ev_self` with default JSON, then DELETE WHERE `ev_self.status = 'x'`.
            sdb.query(
                r#"ALTER TABLE ev_self ADD COLUMN IF NOT EXISTS ev_self JSON DEFAULT '{"status":"keep"}', DELETE WHERE ev_self.status = 'x'"#,
            )
            .unwrap();
            assert_eq!(
                sdb.query("SELECT id FROM ev_self ORDER BY id").unwrap().rows.len(),
                2,
                "[{variant}] added self-named JSON column must prevent stripping ev_self.status"
            );
            sdb.query(
                r#"INSERT INTO ev_self (id, note, ev_self) VALUES (3, 'c', '{"status":"x"}')"#,
            )
            .unwrap();
            sdb.query(
                "ALTER TABLE ev_self DELETE WHERE ev_self.status = 'x', DROP COLUMN IF EXISTS ev_self",
            )
            .unwrap();
            let rem_ids: Vec<i64> = sdb
                .query("SELECT id FROM ev_self ORDER BY id")
                .unwrap()
                .rows
                .into_iter()
                .map(|r| r[0].as_i64().unwrap())
                .collect();
            assert_eq!(
                rem_ids,
                vec![1, 2],
                "[{variant}] dropped self-named JSON column must read JSON ev_self.status and remove only row 3"
            );
        }
    }

    // 3. Guard for JSON column named like the database: table `events.raw` with
    //    `{"raw":{"id":7}}` in JSON column `events` keeps `events.raw.id = 7` unstripped.
    {
        let tmp = TempDirGuard::new("tdb_qnd2_events_raw");
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        db.query("CREATE DATABASE events").unwrap();
        db.query("CREATE TABLE events.raw (events JSON)").unwrap();
        db.query(
            r#"INSERT INTO events.raw (events) VALUES ('{"raw":{"id":7}}'), ('{"raw":{"id":9}}')"#,
        )
        .unwrap();

        let removed = db
            .query("DELETE FROM events.raw WHERE events.raw.id = 7")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(removed, 1, "`events.raw.id = 7` must remove the matching JSON row");
        assert_eq!(
            db.query("SELECT events FROM events.raw").unwrap().rows.len(),
            1
        );

        let removed_alter = db
            .query("ALTER TABLE events.raw DELETE WHERE events.raw.id = 9")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(removed_alter, 1, "ALTER DELETE `events.raw.id = 9` must remove remaining row");
        assert!(db.query("SELECT events FROM events.raw").unwrap().rows.is_empty());

        // When `events.raw2` also has a scalar `id`, `raw2.id` strips while `events.raw2.id` stays JSON.
        db.query("CREATE TABLE events.raw2 (id Int64, events JSON) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query(
            r#"INSERT INTO events.raw2 (id, events) VALUES (1, '{"raw2":{"id":7}}'), (2, '{"raw2":{"id":9}}')"#,
        )
        .unwrap();
        let upd = db
            .query("UPDATE events.raw2 SET id = raw2.id + 100 WHERE events.raw2.id = 7")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(upd, 1);
        let ids: Vec<i64> = db
            .query("SELECT id FROM events.raw2 ORDER BY id")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect();
        assert_eq!(ids, vec![2, 101]);
    }

    // 4. Lambda parameter guard on custom-table DELETE and UPDATE.
    {
        let tmp = TempDirGuard::new("tdb_qnd2_lambda_custom");
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        db.query("CREATE TABLE docs (id Int64, title String, tags Array(String)) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO docs (id, title, tags) VALUES (1, 't1', ['t1']), (2, 't2', ['other'])")
            .unwrap();

        let del_shadow = db
            .query("DELETE FROM docs WHERE arrayExists(title -> title = docs.title, tags)")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(del_shadow, 0, "shadowed lambda param must not delete any row");

        let upd_shadow = db
            .query("UPDATE docs SET title = 'hit' WHERE arrayExists(title -> title = docs.title, tags)")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(upd_shadow, 0, "shadowed lambda param in UPDATE WHERE must update 0 rows");

        let upd_non_shadow = db
            .query("UPDATE docs SET title = 'hit' WHERE arrayExists(t -> t = docs.title, tags)")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(upd_non_shadow, 1, "non-shadowed lambda in UPDATE WHERE must update row 1");
        assert_eq!(
            col_strings(&db, "SELECT title FROM docs ORDER BY id"),
            vec!["hit".to_string(), "t2".to_string()]
        );

        db.query("UPDATE docs SET title = 't1' WHERE docs.id = 1").unwrap();
        let del_non_shadow = db
            .query("DELETE FROM docs WHERE arrayExists(t -> t = docs.title, tags)")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(del_non_shadow, 1, "non-shadowed lambda in DELETE WHERE must remove row 1");
        assert_eq!(
            col_strings(&db, "SELECT title FROM docs ORDER BY id"),
            vec!["t2".to_string()]
        );
    }

    // 5. Column whose own name begins with the table's name: ``CREATE TABLE ev (id Int64, `ev.kind` Nullable(String))``
    //    leaves `` `ev.kind` `` intact (case-insensitive) so DELETE removes only NULL rows and UPDATE keeps values.
    for (variant, ddl) in [
        (
            "with_engine",
            "CREATE TABLE ev (id Int64, `ev.kind` Nullable(String)) ENGINE = MergeTree ORDER BY id",
        ),
        (
            "without_engine",
            "CREATE TABLE ev (id Int64, `ev.kind` Nullable(String))",
        ),
    ] {
        let tmp = TempDirGuard::new(&format!("tdb_qnd2_dotted_col_{variant}"));
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        db.query(ddl).unwrap();
        db.query("INSERT INTO ev (id, `ev.kind`) VALUES (1, 'alpha'), (2, NULL)")
            .unwrap();

        let removed = db
            .query("DELETE FROM ev WHERE `ev.kind` IS NULL")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(removed, 1, "[{variant}] DELETE WHERE `ev.kind` IS NULL must remove 1, not 2");

        let updated = db
            .query("UPDATE ev SET `ev.kind` = concat(`ev.kind`, '_ok') WHERE id = 1")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(updated, 1, "[{variant}] UPDATE on `ev.kind` must update row 1");
        assert_eq!(
            db.query("SELECT `ev.kind` FROM ev ORDER BY id").unwrap().rows[0][0].as_str(),
            Some("alpha_ok"),
            "[{variant}] UPDATE must preserve `ev.kind`, not write NULL"
        );

        db.query("INSERT INTO ev (id, `ev.kind`) VALUES (3, NULL)").unwrap();
        let removed_ci = db
            .query("DELETE FROM ev WHERE `EV.KIND` IS NULL")
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(removed_ci, 1, "[{variant}] case-insensitive `EV.KIND` must remove only row 3");

        drop(db);
        let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        let rows = reopened.query("SELECT id, `ev.kind` FROM ev ORDER BY id").unwrap().rows;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0][0].as_i64(), Some(1));
        assert_eq!(rows[0][1].as_str(), Some("alpha_ok"));
    }

    // 6. Relational table created in the same open transaction:
    //    `BEGIN; CREATE TABLE ev (id INT, ev TEXT); INSERT ..; DELETE FROM ev WHERE ev.status IS NULL`
    //    sees column `ev` via session lookup so only the row with missing JSON `status` is removed.
    {
        let tmp = TempDirGuard::new("tdb_qnd2_open_tx_rel");
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        let sess = "qnd2_open_tx";
        db.query_in_session("BEGIN", None, sess).unwrap();
        db.query_in_session("CREATE TABLE ev (id INT, ev TEXT)", None, sess)
            .unwrap();
        db.query_in_session(
            r#"INSERT INTO ev (id, ev) VALUES (1, '{"status":"ok"}'), (2, '{}')"#,
            None,
            sess,
        )
        .unwrap();

        let removed = db
            .query_in_session("DELETE FROM ev WHERE ev.status IS NULL", None, sess)
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(removed, 1, "open-tx DELETE WHERE ev.status IS NULL must remove only row 2");

        let updated = db
            .query_in_session("UPDATE ev SET id = ev.id + 10 WHERE ev.status = 'ok'", None, sess)
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(updated, 1, "open-tx UPDATE must strip ev.id and preserve JSON ev.status");

        db.query_in_session("COMMIT", None, sess).unwrap();
        let ids: Vec<i64> = db
            .query("SELECT id FROM ev ORDER BY id")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect();
        assert_eq!(ids, vec![11]);

        drop(db);
        let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        let reopened_ids: Vec<i64> = reopened
            .query("SELECT id FROM ev ORDER BY id")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect();
        assert_eq!(reopened_ids, vec![11]);
    }

    // 7. Numeric comparison with non-numeric string (`items.val > 'abc'`) is refused as with bare `val > 'abc'`.
    {
        let tmp = TempDirGuard::new("tdb_qnd2_num_refusal");
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        db.query("CREATE TABLE items (id Int64, val Nullable(Int64)) ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO items (id, val) VALUES (1, 10)").unwrap();
        assert!(
            db.query("DELETE FROM items WHERE val > 'abc'").is_err(),
            "bare `val > 'abc'` must be refused"
        );
        assert!(
            db.query("DELETE FROM items WHERE items.val > 'abc'").is_err(),
            "qualified `items.val > 'abc'` must be refused as with bare name"
        );
    }
}

#[test]
fn open_tx_dml_in_subquery_delete_and_update() {
    let fetch_ids = |db: &TrajectDb, sess: Option<&str>| -> Vec<i64> {
        let res = match sess {
            Some(s) => db.query_in_session("SELECT id FROM a ORDER BY id", None, s),
            None => db.query("SELECT id FROM a ORDER BY id"),
        };
        res.unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_i64().unwrap())
            .collect()
    };

    // 1. Open-transaction DELETE with uncorrelated IN (SELECT id FROM b):
    //    must delete matching row without reporting a correlated subquery error.
    {
        let tmp = TempDirGuard::new("tdb_open_tx_dml_subq_del");
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        let sess = "open_tx_dml_subq_del";
        db.query_in_session("BEGIN", None, sess).unwrap();
        db.query_in_session("CREATE TABLE a (id INT)", None, sess).unwrap();
        db.query_in_session("CREATE TABLE b (id INT)", None, sess).unwrap();
        db.query_in_session("INSERT INTO a VALUES (1), (2)", None, sess).unwrap();
        db.query_in_session("INSERT INTO b VALUES (1)", None, sess).unwrap();

        let removed = db
            .query_in_session("DELETE FROM a WHERE id IN (SELECT id FROM b)", None, sess)
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(removed, 1, "open-tx DELETE WHERE id IN (SELECT id FROM b) must remove row 1");
        assert_eq!(fetch_ids(&db, Some(sess)), vec![2]);

        db.query_in_session("COMMIT", None, sess).unwrap();
        assert_eq!(fetch_ids(&db, None), vec![2]);

        drop(db);
        let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        assert_eq!(fetch_ids(&reopened, None), vec![2]);
    }

    // 2. Open-transaction UPDATE with uncorrelated IN (SELECT id FROM b):
    //    must update matching row without reporting a correlated subquery error.
    {
        let tmp = TempDirGuard::new("tdb_open_tx_dml_subq_upd");
        let db = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        let sess = "open_tx_dml_subq_upd";
        db.query_in_session("BEGIN", None, sess).unwrap();
        db.query_in_session("CREATE TABLE a (id INT)", None, sess).unwrap();
        db.query_in_session("CREATE TABLE b (id INT)", None, sess).unwrap();
        db.query_in_session("INSERT INTO a VALUES (1), (2)", None, sess).unwrap();
        db.query_in_session("INSERT INTO b VALUES (1)", None, sess).unwrap();

        let updated = db
            .query_in_session("UPDATE a SET id = 10 WHERE id IN (SELECT id FROM b)", None, sess)
            .unwrap()
            .rows[0][1]
            .as_i64()
            .unwrap();
        assert_eq!(updated, 1, "open-tx UPDATE WHERE id IN (SELECT id FROM b) must update row 1");
        assert_eq!(fetch_ids(&db, Some(sess)), vec![2, 10]);

        db.query_in_session("COMMIT", None, sess).unwrap();
        assert_eq!(fetch_ids(&db, None), vec![2, 10]);

        drop(db);
        let reopened = TrajectDb::open(DbConfig::new(&tmp.0)).unwrap();
        assert_eq!(fetch_ids(&reopened, None), vec![2, 10]);
    }
}
