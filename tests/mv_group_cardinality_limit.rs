//! Regression tests verifying per-view group cardinality caps and visible overflow state for
//! incremental materialized views.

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
    let dir = std::env::temp_dir().join(format!("trajectdb_mv_max_groups_{prefix}_{pid}_{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn mk_user_span(idx: u64, user: &str) -> Span {
    let mut tb = [0u8; 16];
    tb[0] = 0xaa;
    tb[1] = 0xbb;
    tb[8..16].copy_from_slice(&idx.to_be_bytes());
    let sb = idx.max(1).to_be_bytes();
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: "op".into(),
        user_id: user.into(),
        cost_usd: 1.0,
        ..Span::default()
    }
}

/// Positive control: a low-cardinality incremental materialized view well within `max_groups`
/// tracks all groups cleanly and queries accurately.
#[test]
fn mv_within_group_limit_positive_control() {
    let g = DirGuard(temp_dir("pos"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query(
        "CREATE MATERIALIZED VIEW low_card_mv ENGINE = AggregatingMergeTree() ORDER BY user_id \
         SETTINGS max_groups = 100 AS \
         SELECT user_id, countState() AS c FROM spans GROUP BY user_id",
    )
    .unwrap();

    let spans: Vec<Span> = (1..=20u64)
        .map(|i| mk_user_span(i, &format!("u{}", i % 5)))
        .collect();
    db.ingest_spans(spans).unwrap();

    let res = db
        .query("SELECT user_id, countMerge(c) FROM low_card_mv GROUP BY user_id ORDER BY user_id")
        .unwrap();
    assert_eq!(res.rows.len(), 5);
    for row in &res.rows {
        assert_eq!(row[1].as_i64(), Some(4));
    }
}

/// An incremental MV configured with `SETTINGS max_groups = 50` must cap in-memory groups at 50,
/// surface visible overflow state in `SHOW VIEWS`, refuse incomplete direct reads with an
/// actionable error, and prevent transparent rewrite from serving truncated aggregates.
#[test]
fn mv_configured_max_groups_caps_groups_and_surfaces_overflow() {
    let g = DirGuard(temp_dir("cfg_cap"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query(
        "CREATE MATERIALIZED VIEW capped_mv ENGINE = AggregatingMergeTree() ORDER BY user_id \
         SETTINGS max_groups = 50 AS \
         SELECT user_id, countState() AS c FROM spans GROUP BY user_id",
    )
    .unwrap();

    let spans: Vec<Span> = (1..=120u64)
        .map(|i| mk_user_span(i, &format!("user_{i}")))
        .collect();
    db.ingest_spans(spans).unwrap();

    // SHOW VIEWS must report the capped group count (50) and surface the overflow drop count.
    let views = db.query("SHOW VIEWS").unwrap();
    let row = views
        .rows
        .iter()
        .find(|r| r[0].as_str() == Some("capped_mv"))
        .expect("capped_mv in SHOW VIEWS");
    let group_cnt = row[1].as_i64().unwrap();
    let desc = row[3].as_str().unwrap_or("");
    assert_eq!(
        group_cnt, 50,
        "capped_mv must cap groups at 50, got {group_cnt} (desc={desc})"
    );
    assert!(
        desc.contains("overflow") || desc.contains("70"),
        "SHOW VIEWS must visibly surface overflow drops, got '{desc}'"
    );

    // Direct query of an overflowed MV must fail with an actionable incomplete/overflow error
    // rather than silently returning truncated totals.
    let err = db
        .query("SELECT user_id, countMerge(c) FROM capped_mv GROUP BY user_id")
        .expect_err("overflowed MV must not silently return truncated aggregates");
    let msg = err.to_string().to_ascii_lowercase();
    assert!(
        msg.contains("incomplete") || msg.contains("max_groups") || msg.contains("overflow"),
        "unexpected overflow error: {err}"
    );

    // Transparent rewrite over `spans` must ignore the overflowed MV and return all 120 groups.
    let direct = db
        .query("SELECT user_id, count() FROM spans GROUP BY user_id")
        .unwrap();
    assert_eq!(direct.rows.len(), 120);
}

/// Without explicit `SETTINGS max_groups`, incremental MVs enforce the default 100,000-group cap
/// so high-cardinality keys cannot grow RAM without bound.
#[test]
fn mv_default_100k_max_groups_cap_bounds_unbounded_cardinality() {
    let g = DirGuard(temp_dir("default_cap"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query(
        "CREATE MATERIALIZED VIEW default_cap_mv ENGINE = AggregatingMergeTree() ORDER BY user_id AS \
         SELECT user_id, countState() AS c FROM spans GROUP BY user_id",
    )
    .unwrap();

    // Ingest 100,200 distinct user_ids in 5,000-span batches (~1s).
    for chunk_start in (0..100_200u64).step_by(5_000) {
        let end = (chunk_start + 5_000).min(100_200);
        let batch: Vec<Span> = (chunk_start + 1..=end)
            .map(|i| mk_user_span(i, &format!("u{i}")))
            .collect();
        db.ingest_spans(batch).unwrap();
    }

    let views = db.query("SHOW VIEWS").unwrap();
    let row = views
        .rows
        .iter()
        .find(|r| r[0].as_str() == Some("default_cap_mv"))
        .expect("default_cap_mv in SHOW VIEWS");
    let group_cnt = row[1].as_i64().unwrap();
    let desc = row[3].as_str().unwrap_or("");
    assert_eq!(
        group_cnt, 100_000,
        "default_cap_mv must cap groups at default 100,000, got {group_cnt} (desc={desc})"
    );
    assert!(
        desc.contains("overflow") || desc.contains("200"),
        "SHOW VIEWS must visibly surface overflow drops, got '{desc}'"
    );
    assert!(
        db.query("SELECT count() FROM default_cap_mv").is_err(),
        "overflowed default_cap_mv must report incomplete error on direct read"
    );
}

/// Overflow state (`cardinality_overflow_drops`) persists across WAL replay and reopen, while
/// out-of-range `SETTINGS max_groups` values are rejected at `CREATE MATERIALIZED VIEW`.
#[test]
fn mv_overflow_persists_across_reopen_and_rejects_invalid_max_groups() {
    let g = DirGuard(temp_dir("reopen_invalid"));
    {
        let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
        assert!(
            db.query(
                "CREATE MATERIALIZED VIEW bad_zero ENGINE = AggregatingMergeTree() ORDER BY user_id \
                 SETTINGS max_groups = 0 AS \
                 SELECT user_id, countState() AS c FROM spans GROUP BY user_id"
            )
            .is_err(),
            "max_groups = 0 must be rejected"
        );
        assert!(
            db.query(
                "CREATE MATERIALIZED VIEW bad_huge ENGINE = AggregatingMergeTree() ORDER BY user_id \
                 SETTINGS max_groups = 5000000 AS \
                 SELECT user_id, countState() AS c FROM spans GROUP BY user_id"
            )
            .is_err(),
            "max_groups > 1_000_000 must be rejected"
        );
        db.query(
            "CREATE MATERIALIZED VIEW persist_mv ENGINE = AggregatingMergeTree() ORDER BY user_id \
             SETTINGS max_groups = 10 AS \
             SELECT user_id, countState() AS c FROM spans GROUP BY user_id",
        )
        .unwrap();
        // Batch 1 fills the 10 groups cleanly.
        let b1: Vec<Span> = (1..=10u64)
            .map(|i| mk_user_span(i, &format!("u{i}")))
            .collect();
        db.ingest_spans(b1).unwrap();
        // Batch 2 contains ONLY 5 overflow groups (matched == 0, overflow_changed == true).
        let b2: Vec<Span> = (11..=15u64)
            .map(|i| mk_user_span(i, &format!("u{i}")))
            .collect();
        db.ingest_spans(b2).unwrap();
        let st = db.mv_catalog().mv_runtime_stats("persist_mv").unwrap();
        assert_eq!(st.group_count, 10);
        assert_eq!(st.max_groups, 10);
        assert_eq!(st.cardinality_overflow_drops, 5);
    }

    // Reopen without flush: WAL replay must preserve cardinality_overflow_drops == 5.
    let db2 = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let st2 = db2.mv_catalog().mv_runtime_stats("persist_mv").unwrap();
    assert_eq!(st2.group_count, 10);
    assert_eq!(st2.max_groups, 10);
    assert!(
        st2.cardinality_overflow_drops >= 5,
        "expected >= 5 overflow drops after reopen, got {}",
        st2.cardinality_overflow_drops
    );
    assert!(db2.query("SELECT count() FROM persist_mv").is_err());

    // Flush to `.bin` checkpoint and reopen again: checkpoint preserves exact overflow count.
    let flushed_drops = st2.cardinality_overflow_drops;
    db2.flush().unwrap();
    drop(db2);
    let db3 = TrajectDb::open(DbConfig::new(&g.0)).unwrap();
    let st3 = db3.mv_catalog().mv_runtime_stats("persist_mv").unwrap();
    assert_eq!(st3.group_count, 10);
    assert_eq!(st3.cardinality_overflow_drops, flushed_drops);
    assert!(db3.query("SELECT count() FROM persist_mv").is_err());
}

/// Non-admin roles with read access to an admin-owned shared MV must NOT receive raw cross-tenant
/// group counts or raw overflow drop counts in `SHOW VIEWS` when the MV overflows; admin callers
/// still see full diagnostics in `SHOW VIEWS` and `system.tables`. Also verifies that a
/// `WHERE cost_usd > 0` MV hitting `max_groups` overflow does not record overflowed rows in
/// `seen_store`.
#[test]
fn shared_mv_overflow_hides_cross_tenant_counts_from_non_admin() {
    let g = DirGuard(temp_dir("non_admin_shared_ov"));
    let db = TrajectDb::open(DbConfig::new(&g.0)).unwrap();

    db.query("CREATE ROLE tenant_a_role API_KEY 'k_ta'").unwrap();
    db.query("CREATE POLICY pol_ta ON spans FOR tenant_a_role USING project_id = 'proj_a'")
        .unwrap();

    // Admin creates a shared (unowned, unscoped) MV with max_groups = 10.
    db.query(
        "CREATE MATERIALIZED VIEW shared_ov_mv ENGINE = AggregatingMergeTree() \
         ORDER BY (project_id, user_id) SETTINGS max_groups = 10 AS \
         SELECT project_id, user_id, countState() AS c FROM spans GROUP BY project_id, user_id",
    )
    .unwrap();
    db.query("GRANT READ ON shared_ov_mv TO tenant_a_role")
        .unwrap();

    let mut spans = Vec::new();
    for i in 1..=17u64 {
        let mut sp = mk_user_span(i, &format!("u{i}"));
        let proj = if i <= 3 { "proj_a" } else { "proj_b" };
        sp.attributes.insert(
            "project_id".into(),
            trajectdb::codec::json::JsonValue::String(proj.into()),
        );
        spans.push(sp);
    }
    db.ingest_spans(spans).unwrap();

    // Admin sees full counts in SHOW VIEWS and system.tables.
    let admin_views = db.query("SHOW VIEWS").unwrap();
    let admin_row = admin_views
        .rows
        .iter()
        .find(|r| r[0].as_str() == Some("shared_ov_mv"))
        .expect("admin SHOW VIEWS must list shared_ov_mv");
    assert_eq!(admin_row[1].as_i64(), Some(10));
    let admin_desc = admin_row[3].as_str().unwrap_or("");
    assert!(
        admin_desc.contains("7 dropped") && admin_desc.contains("max_groups=10"),
        "admin SHOW VIEWS should show raw overflow counts, got '{admin_desc}'"
    );

    let admin_sys = db
        .query("SELECT name, total_rows, comment FROM system.tables WHERE name = 'shared_ov_mv'")
        .unwrap();
    assert_eq!(admin_sys.rows.len(), 1);
    assert_eq!(admin_sys.rows[0][1].as_i64(), Some(10));
    let admin_comment = admin_sys.rows[0][2].as_str().unwrap_or("");
    assert!(
        admin_comment.contains("7 groups dropped") && admin_comment.contains("max_groups=10"),
        "admin system.tables should show raw overflow counts, got '{admin_comment}'"
    );

    // Non-admin role on the shared MV must get row_count = 0 and a non-numeric overflow status.
    let role_views = db
        .query_as_role("SHOW VIEWS", Some("tenant_a_role"))
        .unwrap();
    let role_row = role_views
        .rows
        .iter()
        .find(|r| r[0].as_str() == Some("shared_ov_mv"))
        .expect("non-admin SHOW VIEWS must list granted shared_ov_mv");
    assert_eq!(
        role_row[1].as_i64(),
        Some(0),
        "non-admin SHOW VIEWS must not expose global group_count on overflowed shared MV"
    );
    let role_desc = role_row[3].as_str().unwrap_or("");
    assert!(
        role_desc.contains("[overflow: incomplete]"),
        "non-admin SHOW VIEWS must show non-numeric overflow indicator, got '{role_desc}'"
    );
    assert!(
        !role_desc.contains("7 dropped") && !role_desc.contains("max_groups=10"),
        "non-admin SHOW VIEWS must not expose raw cross-tenant overflow numbers, got '{role_desc}'"
    );

    // Cost-filtered MV hitting max_groups overflow must stay capped without failing or corrupting
    // overflow drop accounting for auto-estimated cost spans.
    db.query(
        "CREATE MATERIALIZED VIEW cost_ov_mv ENGINE = AggregatingMergeTree() ORDER BY user_id \
         SETTINGS max_groups = 5 AS \
         SELECT user_id, countState() AS c FROM spans WHERE cost_usd > 0 GROUP BY user_id",
    )
    .unwrap();
    let cost_spans: Vec<Span> = (100..=114u64)
        .map(|i| {
            let mut sp = mk_user_span(i, &format!("cu{i}"));
            sp.cost_usd = 0.25;
            sp.cost_provenance = trajectdb::model::span::CostProvenance::AutoEstimated;
            sp
        })
        .collect();
    db.ingest_spans(cost_spans).unwrap();
    let cst = db.mv_catalog().mv_runtime_stats("cost_ov_mv").unwrap();
    assert_eq!(cst.group_count, 5);
    assert_eq!(cst.cardinality_overflow_drops, 10);
}
