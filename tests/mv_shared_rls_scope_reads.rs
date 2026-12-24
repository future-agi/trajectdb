//! Regression tests verifying reads of admin-created shared materialized views for roles with
//! `user_id` row-level security policies, multi-policy roles (`project_id` + `tenant_id`), and
//! multi-key views where another tenant key (`org_id`) sorts before the role's policy key.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use trajectdb::codec::json::JsonValue;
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
    let dir = std::env::temp_dir().join(format!("trajectdb_mv_shared_rls_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn mk_span(
    id_byte: u8,
    user_id: &str,
    project_id: Option<&str>,
    tenant_id: Option<&str>,
    org_id: Option<&str>,
) -> Span {
    let mut sp = Span {
        trace_id: TraceId::from_hex(&format!("{id_byte:02x}02030405060708090a0b0c0d0e0f10")).unwrap(),
        span_id: SpanId::from_hex(&format!("00000000000000{id_byte:02x}")).unwrap(),
        name: format!("span_{id_byte}"),
        user_id: user_id.into(),
        ..Span::default()
    };
    let mut attrs = BTreeMap::new();
    if let Some(p) = project_id {
        attrs.insert("project_id".into(), JsonValue::String(p.into()));
    }
    if let Some(t) = tenant_id {
        attrs.insert("tenant_id".into(), JsonValue::String(t.into()));
    }
    if let Some(o) = org_id {
        attrs.insert("org_id".into(), JsonValue::String(o.into()));
    }
    sp.attributes = attrs;
    sp
}

/// Positive control: a role scoped on a single `project_id` policy reads only its own rows from a
/// shared admin materialized view grouped by `project_id`.
#[test]
fn shared_mv_single_project_id_policy_positive_control() {
    let g = DirGuard(temp_dir("pos"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.ingest_spans(vec![
        mk_span(1, "alice", Some("p1"), None, None),
        mk_span(2, "alice", Some("p1"), None, None),
        mk_span(3, "bob", Some("p2"), None, None),
    ])
    .unwrap();

    db.query("CREATE ROLE proj1_role API_KEY 'k_p1'").unwrap();
    db.query("CREATE POLICY pol_p1 ON spans FOR proj1_role USING project_id = 'p1'")
        .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW by_proj ENGINE = AggregatingMergeTree() ORDER BY project_id POPULATE AS \
         SELECT project_id, countState() AS c FROM spans GROUP BY project_id",
    )
    .unwrap();
    db.query("GRANT SELECT ON by_proj TO proj1_role").unwrap();

    let res = db
        .query_as_role(
            "SELECT project_id, countMerge(c) FROM by_proj GROUP BY project_id",
            Some("proj1_role"),
        )
        .unwrap();
    assert_eq!(res.rows.len(), 1);
    assert_eq!(res.rows[0][0], JsonValue::String("p1".into()));
    assert_eq!(res.rows[0][1].as_i64(), Some(2));
}

/// A role scoped on `user_id = 'alice'` reading a shared admin MV grouped by `user_id` must
/// receive Alice's rows (matching direct `SELECT` on `spans`) while still excluding Bob's rows.
#[test]
fn shared_mv_read_for_user_id_scoped_role_returns_matching_rows() {
    let g = DirGuard(temp_dir("user_id"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.ingest_spans(vec![
        mk_span(1, "alice", Some("p1"), None, None),
        mk_span(2, "alice", Some("p1"), None, None),
        mk_span(3, "bob", Some("p1"), None, None),
    ])
    .unwrap();

    db.query("CREATE ROLE alice_role API_KEY 'k_alice'").unwrap();
    db.query("GRANT SELECT ON spans TO alice_role").unwrap();
    db.query("CREATE POLICY pol_alice ON spans FOR alice_role USING user_id = 'alice'")
        .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW by_user ENGINE = AggregatingMergeTree() ORDER BY user_id POPULATE AS \
         SELECT user_id, countState() AS c FROM spans GROUP BY user_id",
    )
    .unwrap();
    db.query("GRANT SELECT ON by_user TO alice_role").unwrap();

    let direct = db
        .query_as_role(
            "SELECT user_id, count() FROM spans GROUP BY user_id ORDER BY user_id",
            Some("alice_role"),
        )
        .unwrap();
    let mv = db
        .query_as_role(
            "SELECT user_id, countMerge(c) FROM by_user GROUP BY user_id ORDER BY user_id",
            Some("alice_role"),
        )
        .unwrap();

    assert_eq!(direct.rows.len(), 1);
    assert_eq!(
        mv.rows, direct.rows,
        "by_user rows {:?} for alice_role must match direct spans query {:?}",
        mv.rows, direct.rows
    );
    assert_eq!(mv.rows[0][0], JsonValue::String("alice".into()));
    assert_eq!(mv.rows[0][1].as_i64(), Some(2));
}

/// Multi-policy roles (`project_id = 'p1'` AND `tenant_id = 't1'`) and single-policy roles reading
/// a multi-key view where another tenant key (`org_id`) sorts alphabetically before `project_id`
/// must return matching rows and strictly exclude non-matching tenants.
#[test]
fn shared_mv_read_for_multi_policy_and_multi_tenant_key_views() {
    let g = DirGuard(temp_dir("multi_pol"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.ingest_spans(vec![
        mk_span(1, "u1", Some("p1"), Some("t1"), Some("o1")),
        mk_span(2, "u2", Some("p1"), Some("t1"), Some("o1")),
        mk_span(3, "u3", Some("p1"), Some("t2"), Some("o1")),
        mk_span(4, "u4", Some("p2"), Some("t1"), Some("o1")),
        mk_span(5, "u5", Some("p2"), Some("t2"), Some("o2")),
    ])
    .unwrap();

    // Case A: role with BOTH project_id='p1' AND tenant_id='t1' policies.
    db.query("CREATE ROLE combo_role API_KEY 'k_combo'").unwrap();
    db.query("GRANT SELECT ON spans TO combo_role").unwrap();
    db.query("CREATE POLICY pol_c_proj ON spans FOR combo_role USING project_id = 'p1'")
        .unwrap();
    db.query("CREATE POLICY pol_c_ten ON spans FOR combo_role USING tenant_id = 't1'")
        .unwrap();

    db.query(
        "CREATE MATERIALIZED VIEW by_proj_tenant ENGINE = AggregatingMergeTree() ORDER BY (project_id, tenant_id) POPULATE AS \
         SELECT project_id, tenant_id, countState() AS c FROM spans GROUP BY project_id, tenant_id",
    )
    .unwrap();
    db.query("GRANT SELECT ON by_proj_tenant TO combo_role").unwrap();

    let direct_a = db
        .query_as_role("SELECT count() FROM spans", Some("combo_role"))
        .unwrap();
    let mv_a = db
        .query_as_role(
            "SELECT project_id, tenant_id, countMerge(c) FROM by_proj_tenant GROUP BY project_id, tenant_id",
            Some("combo_role"),
        )
        .unwrap();
    assert_eq!(direct_a.rows[0][0].as_i64(), Some(2));
    assert_eq!(
        mv_a.rows.len(),
        1,
        "by_proj_tenant must return matching (p1, t1) row and exclude others, got {:?}",
        mv_a.rows
    );
    assert_eq!(mv_a.rows[0][0], JsonValue::String("p1".into()));
    assert_eq!(mv_a.rows[0][1], JsonValue::String("t1".into()));
    assert_eq!(mv_a.rows[0][2].as_i64(), Some(2));

    // Case B: role with ONLY project_id='p1' reading a view grouped by (org_id, project_id),
    // where `org_id` sorts alphabetically before `project_id` in group_keys.
    db.query("CREATE ROLE proj_only API_KEY 'k_po'").unwrap();
    db.query("GRANT SELECT ON spans TO proj_only").unwrap();
    db.query("CREATE POLICY pol_po ON spans FOR proj_only USING project_id = 'p1'")
        .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW by_org_proj ENGINE = AggregatingMergeTree() ORDER BY (org_id, project_id) POPULATE AS \
         SELECT org_id, project_id, countState() AS c FROM spans GROUP BY org_id, project_id",
    )
    .unwrap();
    db.query("GRANT SELECT ON by_org_proj TO proj_only").unwrap();

    let direct_b = db
        .query_as_role(
            "SELECT org_id, project_id, count() FROM spans GROUP BY org_id, project_id ORDER BY org_id, project_id",
            Some("proj_only"),
        )
        .unwrap();
    let mv_b = db
        .query_as_role(
            "SELECT org_id, project_id, countMerge(c) FROM by_org_proj GROUP BY org_id, project_id ORDER BY org_id, project_id",
            Some("proj_only"),
        )
        .unwrap();
    assert_eq!(direct_b.rows.len(), 1);
    assert_eq!(
        mv_b.rows, direct_b.rows,
        "by_org_proj rows {:?} must match direct spans {:?}",
        mv_b.rows, direct_b.rows
    );
    assert_eq!(mv_b.rows[0][0], JsonValue::String("o1".into()));
    assert_eq!(mv_b.rows[0][1], JsonValue::String("p1".into()));
    assert_eq!(mv_b.rows[0][2].as_i64(), Some(3));
}

/// Shared admin materialized views over custom tables must keep tenant isolation even when a
/// role also has a non-tenant policy (such as `region = 'eu'`), enforce ALL active policies with
/// `AND` semantics (never `OR`), and enforce `customer_id` / `user_id` policies consistently.
#[test]
fn shared_custom_mv_keeps_tenant_filter_with_non_tenant_policy_and_enforces_all_policies() {
    let g = DirGuard(temp_dir("custom_shared"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query(
        "CREATE TABLE ev (id Int64, project_id String, tenant_id String, region String, customer_id String, v Int64) \
         ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query(
        "INSERT INTO ev VALUES \
         (1, 'p1', 't1', 'eu', 'cust_a', 10), \
         (2, 'p2', 't1', 'eu', 'cust_b', 20), \
         (3, 'p1', 't2', 'eu', 'cust_a', 30), \
         (4, 'p1', 't1', 'us', 'cust_a', 40), \
         (5, 'p2', 't2', 'eu', 'cust_b', 50)",
    )
    .unwrap();

    // Shared admin MVs over `ev`:
    db.query(
        "CREATE MATERIALIZED VIEW ev_proj_reg_mv ENGINE = AggregatingMergeTree() \
         ORDER BY (project_id, region) POPULATE AS \
         SELECT project_id, region, sumState(v) AS s FROM ev GROUP BY project_id, region",
    )
    .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW ev_ten_reg_mv ENGINE = AggregatingMergeTree() \
         ORDER BY (tenant_id, region) POPULATE AS \
         SELECT tenant_id, region, sumState(v) AS s FROM ev GROUP BY tenant_id, region",
    )
    .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW ev_reg_only_mv ENGINE = AggregatingMergeTree() \
         ORDER BY region POPULATE AS \
         SELECT region, sumState(v) AS s FROM ev GROUP BY region",
    )
    .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW ev_proj_ten_mv ENGINE = AggregatingMergeTree() \
         ORDER BY (project_id, tenant_id) POPULATE AS \
         SELECT project_id, tenant_id, sumState(v) AS s FROM ev GROUP BY project_id, tenant_id",
    )
    .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW ev_cust_reg_mv ENGINE = AggregatingMergeTree() \
         ORDER BY (customer_id, region) POPULATE AS \
         SELECT customer_id, region, sumState(v) AS s FROM ev GROUP BY customer_id, region",
    )
    .unwrap();

    // Case 1: Role has `project_id = 'p1'` on `spans` AND a non-tenant policy `region = 'eu'` on `ev`.
    db.query("CREATE ROLE eu_p1_role API_KEY 'k_eu_p1'").unwrap();
    db.query("CREATE POLICY p_spans_p1 ON spans FOR eu_p1_role USING project_id = 'p1'")
        .unwrap();
    db.query("CREATE POLICY p_ev_eu ON ev FOR eu_p1_role USING region = 'eu'")
        .unwrap();
    for v in ["ev", "ev_proj_reg_mv", "ev_ten_reg_mv", "ev_reg_only_mv"] {
        db.query(&format!("GRANT SELECT ON {v} TO eu_p1_role"))
            .unwrap();
    }

    // Must see ONLY ('p1', 'eu') = 40 (rows 1 + 3), NEVER ('p2', 'eu')!
    let r1 = db
        .query_as_role(
            "SELECT project_id, region, sumMerge(s) FROM ev_proj_reg_mv GROUP BY project_id, region ORDER BY project_id, region",
            Some("eu_p1_role"),
        )
        .unwrap();
    assert_eq!(r1.rows.len(), 1, "must keep tenant filter alongside region policy: {:?}", r1.rows);
    assert_eq!(r1.rows[0][0], JsonValue::String("p1".into()));
    assert_eq!(r1.rows[0][1], JsonValue::String("eu".into()));
    assert_eq!(r1.rows[0][2].as_i64(), Some(40));

    // View without `project_id` must be denied when `ev` declares `project_id` and role has spans `project_id` policy.
    assert!(
        db.query_as_role(
            "SELECT region, sumMerge(s) FROM ev_reg_only_mv GROUP BY region",
            Some("eu_p1_role"),
        )
        .is_err(),
        "shared custom MV missing required tenant policy column must fail closed"
    );

    // Table with ONLY `tenant_id` (not `project_id`) + shared MV `(tenant_id, region)` + role with
    // `project_id = 'p1'` on spans and `region = 'eu'` on table: tenant name filter stays active!
    db.query(
        "CREATE TABLE ev_ten_only (id Int64, tenant_id String, region String, v Int64) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO ev_ten_only VALUES (1, 'p1', 'eu', 7), (2, 'p2', 'eu', 80)")
        .unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW ev_to_mv ENGINE = AggregatingMergeTree() ORDER BY (tenant_id, region) POPULATE AS \
         SELECT tenant_id, region, sumState(v) AS s FROM ev_ten_only GROUP BY tenant_id, region",
    )
    .unwrap();
    db.query("CREATE POLICY p_ev_to_eu ON ev_ten_only FOR eu_p1_role USING region = 'eu'")
        .unwrap();
    db.query("GRANT SELECT ON ev_to_mv TO eu_p1_role").unwrap();
    let r_to = db
        .query_as_role(
            "SELECT tenant_id, region, sumMerge(s) FROM ev_to_mv GROUP BY tenant_id, region",
            Some("eu_p1_role"),
        )
        .unwrap();
    assert_eq!(
        r_to.rows.len(),
        1,
        "region policy must never disable tenant column filtering on shared custom MV: {:?}",
        r_to.rows
    );
    assert_eq!(r_to.rows[0][0], JsonValue::String("p1".into()));
    assert_eq!(r_to.rows[0][2].as_i64(), Some(7));

    // Case 2: Role with TWO policies on `ev` (`project_id = 'p1'` AND `tenant_id = 't1'`):
    // BOTH must match (AND, never OR).
    db.query("CREATE ROLE two_pol_role API_KEY 'k_two'").unwrap();
    db.query("CREATE POLICY p_ev_p1 ON ev FOR two_pol_role USING project_id = 'p1'")
        .unwrap();
    db.query("CREATE POLICY p_ev_t1 ON ev FOR two_pol_role USING tenant_id = 't1'")
        .unwrap();
    db.query("GRANT SELECT ON ev_proj_ten_mv TO two_pol_role")
        .unwrap();
    let r2 = db
        .query_as_role(
            "SELECT project_id, tenant_id, sumMerge(s) FROM ev_proj_ten_mv GROUP BY project_id, tenant_id",
            Some("two_pol_role"),
        )
        .unwrap();
    assert_eq!(
        r2.rows.len(),
        1,
        "two policies must enforce AND semantics, got {:?}",
        r2.rows
    );
    assert_eq!(r2.rows[0][0], JsonValue::String("p1".into()));
    assert_eq!(r2.rows[0][1], JsonValue::String("t1".into()));
    assert_eq!(r2.rows[0][2].as_i64(), Some(50)); // rows 1 (10) + 4 (40)

    // Direct `query_mv_rows_scoped` on multi-tenant-key MV must ALSO enforce AND, never OR:
    // caller_tenant = "t1" must NOT match row (project_id="p2", tenant_id="t1")!
    let scoped_direct = db
        .mv_catalog()
        .query_mv_rows_scoped("ev_proj_ten_mv", Some("t1"), false)
        .unwrap();
    assert!(
        scoped_direct.is_empty(),
        "query_mv_rows_scoped must require all present tenant keys to match (AND), got {:?}",
        scoped_direct
    );

    // Case 3: Role scoped by `customer_id = 'cust_a'` on `spans` reading both a shared `spans` MV
    // and a shared custom-table MV exposing `customer_id`.
    let mut sp_a = mk_span(21, "ua", Some("p1"), None, None);
    sp_a.attributes
        .insert("customer_id".into(), JsonValue::String("cust_a".into()));
    let mut sp_b = mk_span(22, "ub", Some("p1"), None, None);
    sp_b.attributes
        .insert("customer_id".into(), JsonValue::String("cust_b".into()));
    db.ingest_spans(vec![sp_a, sp_b]).unwrap();
    db.query(
        "CREATE MATERIALIZED VIEW spans_by_cust ENGINE = AggregatingMergeTree() ORDER BY customer_id POPULATE AS \
         SELECT customer_id, countState() AS c FROM spans GROUP BY customer_id",
    )
    .unwrap();
    db.query("CREATE ROLE cust_a_role API_KEY 'k_cust_a'").unwrap();
    db.query("CREATE POLICY p_cust_a ON spans FOR cust_a_role USING customer_id = 'cust_a'")
        .unwrap();
    db.query("GRANT SELECT ON spans_by_cust TO cust_a_role").unwrap();
    db.query("GRANT SELECT ON ev_cust_reg_mv TO cust_a_role").unwrap();
    db.query("GRANT SELECT ON ev_reg_only_mv TO cust_a_role").unwrap();

    let rc_spans = db
        .query_as_role(
            "SELECT customer_id, countMerge(c) FROM spans_by_cust GROUP BY customer_id",
            Some("cust_a_role"),
        )
        .unwrap();
    assert_eq!(rc_spans.rows.len(), 1, "got {:?}", rc_spans.rows);
    assert_eq!(rc_spans.rows[0][0], JsonValue::String("cust_a".into()));
    assert_eq!(rc_spans.rows[0][1].as_i64(), Some(1));

    let rc_custom = db
        .query_as_role(
            "SELECT customer_id, region, sumMerge(s) FROM ev_cust_reg_mv GROUP BY customer_id, region ORDER BY region",
            Some("cust_a_role"),
        )
        .unwrap();
    assert_eq!(rc_custom.rows.len(), 2, "got {:?}", rc_custom.rows);
    assert!(rc_custom
        .rows
        .iter()
        .all(|r| r[0] == JsonValue::String("cust_a".into())));

    assert!(
        db.query_as_role(
            "SELECT region, sumMerge(s) FROM ev_reg_only_mv GROUP BY region",
            Some("cust_a_role"),
        )
        .is_err(),
        "shared custom MV omitting customer_id must fail closed for customer_id-scoped role"
    );
}

/// Startup WAL replay of a `user_id`-scoped span MV on a persisted apply-level-2 shard must
/// keep level-2 `mv_shared_rls_read_filter_active() == false` semantics (matching live level-2
/// apply and `v1.13.2`), while a level-3 shard replays with level-3 `user_id` scope support.
#[test]
fn user_id_scoped_mv_startup_wal_replay_respects_persisted_level2_shard_state() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;

    let g = DirGuard(temp_dir("uid_replay_l2"));
    {
        let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
        db.query("CREATE ROLE u_alice WRITE API_KEY 'k_u_alice'")
            .unwrap();
        db.query("GRANT WRITE ON * TO u_alice").unwrap();
        db.query("CREATE POLICY p_uid ON spans FOR u_alice USING user_id = 'alice'")
            .unwrap();

        {
            let _lvl = ApplyLevelScope::enter(2);
            db.query_as_role(
                "CREATE MATERIALIZED VIEW alice_l2_mv ENGINE = AggregatingMergeTree() ORDER BY name AS \
                 SELECT name, countState() AS c FROM spans GROUP BY name",
                Some("u_alice"),
            )
            .unwrap();
            db.ingest_spans(vec![mk_span(41, "alice", None, None, None)])
                .unwrap();

            let live_l2 = db
                .query_as_role(
                    "SELECT name, countMerge(c) FROM alice_l2_mv GROUP BY name",
                    Some("u_alice"),
                )
                .unwrap();
            assert_eq!(
                live_l2.rows.len(),
                0,
                "live level-2 ingest must not populate user_id-only span without core tenant col"
            );
        }
        drop(db);
    }

    let shard_dir = g.0.join("multi_raft").join("shard_0");
    std::fs::create_dir_all(&shard_dir).unwrap();
    std::fs::write(shard_dir.join("apply_level.state"), "active_level=2\n").unwrap();
    let wm_path = g.0.join("mv_watermark.lsn");
    let _ = std::fs::remove_file(&wm_path);
    let _ = std::fs::remove_file(g.0.join("mv_states").join("alice_l2_mv.wal"));
    let _ = std::fs::remove_file(g.0.join("mv_states").join("alice_l2_mv.bin"));

    {
        let reopened_l2 = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
        let res_l2 = reopened_l2
            .query_as_role(
                "SELECT name, countMerge(c) FROM alice_l2_mv GROUP BY name",
                Some("u_alice"),
            )
            .unwrap();
        assert_eq!(
            res_l2.rows.len(),
            0,
            "persisted level-2 shard WAL replay must match live level-2 state, got {:?}",
            res_l2.rows
        );
    }

    // Once the shard adopts level 3, startup WAL replay applies level-3 `user_id` scope matching.
    std::fs::write(shard_dir.join("apply_level.state"), "active_level=3\n").unwrap();
    assert!(wm_path.exists(), "expected mv_watermark.lsn after l2 reopen");
    std::fs::remove_file(&wm_path).unwrap();
    let _ = std::fs::remove_file(g.0.join("mv_states").join("alice_l2_mv.wal"));
    let _ = std::fs::remove_file(g.0.join("mv_states").join("alice_l2_mv.bin"));

    let reopened_l3 = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let res_l3 = reopened_l3
        .query_as_role(
            "SELECT name, countMerge(c) FROM alice_l2_mv GROUP BY name",
            Some("u_alice"),
        )
        .unwrap();
    assert_eq!(res_l3.rows.len(), 1, "got {:?}", res_l3.rows);
    assert_eq!(res_l3.rows[0][1].as_i64(), Some(1));
}
