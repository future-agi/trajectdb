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
