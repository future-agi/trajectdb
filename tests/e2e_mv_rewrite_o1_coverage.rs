use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::time::Instant;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::materialized_views::{
    MaterializedViewCatalog, MaterializedViewDef, MvAggregateFunc, MvAggregateSpec, MvGroupKey,
    MvSourceTable,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", SpanId::new_random().to_hex()));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(idx: u64, ver: i64, deleted: bool, session: &str) -> Span {
    let mut attrs = BTreeMap::new();
    attrs.insert("session_id".into(), JsonValue::String(session.into()));
    if ver > 0 {
        attrs.insert("_version".into(), JsonValue::Int(ver));
    }
    if deleted {
        attrs.insert("is_deleted".into(), JsonValue::Bool(true));
    }
    let mut tb = [0u8; 16];
    tb[0..8].copy_from_slice(&(idx + 1).to_be_bytes());
    let mut sb = [0u8; 8];
    sb.copy_from_slice(&(idx + 1).to_be_bytes());
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: "n1".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: "m1".into(),
        session_id: session.into(),
        conversation_id: session.into(),
        start_ns: 1_760_000_000_000_000_000 + idx * 1_000,
        end_ns: 1_760_000_000_000_000_500 + idx * 1_000,
        cost_usd: 1.0,
        attributes: attrs,
        ..Default::default()
    }
}

fn assert_running_total_matches_groups(cat: &MaterializedViewCatalog, mv_name: &str, expected: u64) {
    let cands = cat.list_span_rewrite_candidates().expect("list candidates");
    let cand = cands
        .iter()
        .find(|c| c.def.name == mv_name)
        .expect("mv candidate must exist");
    let rows = cat.query_mv_rows(mv_name).expect("query mv rows");
    let fresh_sum: u64 = rows
        .iter()
        .map(|r| r.values.get("c").and_then(|v| v.as_u64()).unwrap_or(0))
        .sum();
    assert_eq!(cand.total_count_rows, fresh_sum);
    assert_eq!(cand.total_count_rows, expected);
}

#[test]
fn running_total_exact_across_lww_tombstones_flush_reopen_and_import() {
    let dir = TempDirGuard::new("tdb_total");
    let mv_name = "per_session";
    let def = MaterializedViewDef::new(
        mv_name,
        MvSourceTable::Spans,
        None,
        vec![MvGroupKey::Column("session_id".into())],
        None,
        vec![MvAggregateSpec {
            alias: "c".into(),
            func: MvAggregateFunc::Count,
            expr: String::new(),
            condition: None,
        }],
    );

    let exported: Vec<u8>;
    {
        let cat = MaterializedViewCatalog::open(&dir.0).expect("open cat");
        cat.create_mv(def, false).expect("create mv");

        // 1. Ingest 2,000 distinct spans.
        let batch1: Vec<Span> = (0..2_000u64)
            .map(|i| make_span(i, 1, false, &format!("s-{i}")))
            .collect();
        cat.on_spans_ingested(&batch1).expect("ingest v1");
        assert_running_total_matches_groups(&cat, mv_name, 2_000);

        // 2. LWW re-ingest of 1,000 spans at v2 (moving half to new sessions).
        let batch2: Vec<Span> = (0..1_000u64)
            .map(|i| make_span(i, 2, false, &format!("s-v2-{i}")))
            .collect();
        cat.on_spans_ingested(&batch2).expect("ingest v2");
        assert_running_total_matches_groups(&cat, mv_name, 2_000);

        // 3. Tombstones for 500 spans.
        let tombs: Vec<Span> = (0..500u64)
            .map(|i| make_span(i, 3, true, &format!("s-v2-{i}")))
            .collect();
        cat.on_spans_ingested(&tombs).expect("tombstones");
        assert_running_total_matches_groups(&cat, mv_name, 1_500);

        // 4. Unflushed WAL delta + reopen check, then flush + reopen check.
        cat.on_spans_ingested(&[make_span(9_999, 1, false, "s-wal")])
            .expect("wal delta");
        assert_running_total_matches_groups(&cat, mv_name, 1_501);
    }

    // Reopen from WAL replay.
    {
        let cat = MaterializedViewCatalog::open(&dir.0).expect("reopen wal");
        assert_running_total_matches_groups(&cat, mv_name, 1_501);
        cat.flush().expect("flush checkpoint");
        assert_running_total_matches_groups(&cat, mv_name, 1_501);
    }

    // Reopen from `.bin` checkpoint + export/import.
    {
        let cat = MaterializedViewCatalog::open(&dir.0).expect("reopen bin");
        assert_running_total_matches_groups(&cat, mv_name, 1_501);
        exported = cat.export_state_bytes().expect("export");
    }

    let dir2 = TempDirGuard::new("tdb_import");
    let cat2 = MaterializedViewCatalog::open(&dir2.0).expect("open cat2");
    cat2.import_state_bytes(&exported).expect("import");
    assert_running_total_matches_groups(&cat2, mv_name, 1_501);
}

#[test]
fn mv_rewrite_positive_controls_and_o1_candidate_check() {
    let dir = TempDirGuard::new("tdb_e2e");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    db.query(
        "CREATE MATERIALIZED VIEW per_session ENGINE = AggregatingMergeTree() ORDER BY session_id \
         AS SELECT session_id, countState() AS c FROM spans GROUP BY session_id",
    )
    .expect("create per_session");

    let spans: Vec<Span> = (1..=500u64)
        .map(|i| make_span(i, 0, false, &format!("s-{i:04}")))
        .collect();
    db.ingest_spans(spans).expect("ingest 500 spans");

    // Non-matching query must not take O(groups) and must not rewrite.
    let t0 = Instant::now();
    for _ in 0..50 {
        let defs = db.mv_catalog().list_span_rewrite_defs();
        assert_eq!(defs.len(), 1);
    }
    assert!(
        t0.elapsed().as_millis() < 50,
        "50 candidate def snapshots must be sub-millisecond O(1)"
    );

    // Matching query uses `mv_rewrite = "per_session"`.
    let qr = db
        .query("SELECT session_id, count() AS c FROM spans GROUP BY session_id ORDER BY session_id LIMIT 3")
        .expect("matching mv query");
    assert_eq!(qr.rows.len(), 3);
    assert_eq!(
        qr.extra_json.as_ref().and_then(|v| v.get("mv_rewrite")),
        Some(&JsonValue::String("per_session".into()))
    );
    for r in &qr.rows {
        assert_eq!(r[1], JsonValue::Int(1));
    }

    // Ingest one more span -> still uses MV and totals match.
    db.ingest_spans(vec![make_span(501, 0, false, "s-0501")])
        .expect("ingest 501");
    let qr2 = db
        .query("SELECT count() FROM spans")
        .expect("total count");
    assert_eq!(qr2.rows[0][0], JsonValue::Int(501));
    let qr3 = db
        .query("SELECT session_id, count() AS c FROM spans GROUP BY session_id ORDER BY session_id LIMIT 3")
        .expect("matching mv query after ingest");
    assert_eq!(
        qr3.extra_json.as_ref().and_then(|v| v.get("mv_rewrite")),
        Some(&JsonValue::String("per_session".into()))
    );
    assert_eq!(qr3.rows, qr.rows);
    let qr_all = db
        .query("SELECT session_id, count() AS c FROM spans GROUP BY session_id")
        .expect("matching mv query, all groups");
    assert_eq!(
        qr_all.extra_json.as_ref().and_then(|v| v.get("mv_rewrite")),
        Some(&JsonValue::String("per_session".into()))
    );
    let mv_total: i64 = qr_all
        .rows
        .iter()
        .map(|r| r[1].as_i64().expect("count column is an integer"))
        .sum();
    assert_eq!(mv_total, 501);

    // After DELETE FROM spans -> falls back cleanly (no mv_rewrite) and returns 500.
    db.query("DELETE FROM spans WHERE session_id = 's-0001'")
        .expect("delete s-0001");
    let qr_after = db
        .query("SELECT session_id, count() AS c FROM spans GROUP BY session_id ORDER BY session_id LIMIT 3")
        .expect("fallback query after delete");
    assert_ne!(
        qr_after.extra_json.as_ref().and_then(|v| v.get("mv_rewrite")),
        Some(&JsonValue::String("per_session".into())),
        "must fall back after untracked DELETE"
    );
    assert_eq!(qr_after.rows[0][0], JsonValue::String("s-0002".into()));

    // No-MV control: same spans, same rows, no rewrite.
    let dir_nomv = TempDirGuard::new("tdb_nomv");
    let db_nomv = TrajectDb::open(DbConfig::new(&dir_nomv.0)).expect("open no-mv db");
    let spans_nomv: Vec<Span> = (1..=501u64)
        .map(|i| make_span(i, 0, false, &format!("s-{i:04}")))
        .collect();
    db_nomv.ingest_spans(spans_nomv).expect("ingest 501 spans, no mv");
    let qr_nomv = db_nomv
        .query("SELECT session_id, count() AS c FROM spans GROUP BY session_id ORDER BY session_id LIMIT 3")
        .expect("no-mv query");
    assert!(
        qr_nomv
            .extra_json
            .as_ref()
            .and_then(|v| v.get("mv_rewrite"))
            .is_none(),
        "a db with no MVs must not report mv_rewrite"
    );
    assert_eq!(qr_nomv.rows, qr.rows);
}

/// A retracted MV that cannot answer a MIN/MAX/uniq/quantile query must be rejected under the
/// MV read lock BEFORE any group is copied, so the failed probe costs O(1), not O(groups).
#[test]
fn retracted_non_retractable_mv_rejected_before_copying_groups() {
    let dir = TempDirGuard::new("tdb_retracted");
    let mv_name = "per_session_max";
    let def = MaterializedViewDef::new(
        mv_name,
        MvSourceTable::Spans,
        None,
        vec![MvGroupKey::Column("session_id".into())],
        None,
        vec![
            MvAggregateSpec::new("c", MvAggregateFunc::Count, ""),
            MvAggregateSpec::new("max_cost", MvAggregateFunc::Max, "cost"),
        ],
    );
    let cat = MaterializedViewCatalog::open(&dir.0).expect("open cat");
    cat.create_mv(def, false).expect("create mv");

    let batch: Vec<Span> = (0..100u64)
        .map(|i| make_span(i, 1, false, &format!("s-{i}")))
        .collect();
    cat.on_spans_ingested(&batch).expect("ingest v1");

    // Positive control before any retraction: rows are copied and counted.
    let before = cat.work_stats().span_rewrite_rows_copied;
    let (cand, rows) = cat
        .query_span_rewrite_candidate_and_rows_checked(mv_name, 100, None, true, true)
        .expect("checked probe")
        .expect("non-retracted MV answers");
    assert!(!cand.has_retraction);
    assert_eq!(rows.len(), 100);
    assert_eq!(cat.work_stats().span_rewrite_rows_copied - before, 100);

    // LWW re-ingest of one span at a higher version retracts its old contribution.
    cat.on_spans_ingested(&[make_span(0, 2, false, "s-v2-0")])
        .expect("ingest v2");
    let cands = cat.list_span_rewrite_candidates().expect("list candidates");
    let listed = cands
        .iter()
        .find(|c| c.def.name == mv_name)
        .expect("candidate listed");
    assert!(listed.has_retraction);
    assert_eq!(listed.total_count_rows, 100);

    // A query that needs a retraction-free MAX: rejected, and no group is copied.
    let before = cat.work_stats().span_rewrite_rows_copied;
    assert!(
        cat.query_span_rewrite_candidate_and_rows_checked(mv_name, 100, None, true, true)
            .expect("checked probe")
            .is_none(),
        "a retracted MV must not answer a MIN/MAX/uniq/quantile rewrite"
    );
    assert_eq!(
        cat.work_stats().span_rewrite_rows_copied,
        before,
        "the rejected probe must not copy any MV group"
    );

    // A COUNT-only query can still use the retracted MV, through both entry points.
    let (cand, rows) = cat
        .query_span_rewrite_candidate_and_rows_checked(mv_name, 100, None, true, false)
        .expect("checked probe")
        .expect("COUNT-only probe answers");
    assert!(cand.has_retraction);
    assert_eq!(rows.len(), 100);
    assert_eq!(cat.work_stats().span_rewrite_rows_copied - before, 100);
    assert!(
        cat.query_span_rewrite_candidate_and_rows(mv_name, 100, None, true)
            .expect("legacy probe")
            .is_some()
    );
}

fn make_project_span(idx: u64, ver: i64, deleted: bool, project: Option<&str>) -> Span {
    let mut span = make_span(idx, ver, deleted, &format!("s-{idx:04}"));
    if let Some(p) = project {
        span.attributes
            .insert("project_id".into(), JsonValue::String(p.into()));
    }
    span
}

fn mv_rewrite_of(extra_json: &Option<JsonValue>) -> Option<JsonValue> {
    extra_json.as_ref().and_then(|v| v.get("mv_rewrite")).cloned()
}

/// Probe the atomic check the way a query that groups or filters on `project_id` does (or does
/// not, with `refs_pk = false`). Returns whether the MV answered, how many rows came back after
/// the tenant filter, and how many MV groups were copied under the read lock.
fn probe_project_mv(
    cat: &MaterializedViewCatalog,
    mv_name: &str,
    live: u64,
    tenant: Option<&str>,
    is_admin: bool,
    refs_pk: bool,
) -> (bool, usize, usize) {
    let before = cat.work_stats().span_rewrite_rows_copied;
    let hit = cat
        .query_span_rewrite_candidate_and_rows_gated(mv_name, live, tenant, is_admin, false, refs_pk)
        .expect("gated probe");
    let copied = cat.work_stats().span_rewrite_rows_copied - before;
    match hit {
        Some((_, rows)) => (true, rows.len(), copied),
        None => (false, 0, copied),
    }
}

/// One span with no `project_id` creates a live `""` group. A query that groups or filters on
/// `project_id` cannot use that MV, and must be refused BEFORE any group is copied. The live
/// `""`-group count is derived from the groups, so it must stay exact across WAL replay, `.bin`
/// reload, export/import and the tombstone that removes the group.
#[test]
fn empty_project_group_rejected_before_copy_across_reopen_import_and_tombstone() {
    let dir = TempDirGuard::new("tdb_empty_project");
    let mv_name = "per_project";
    let def = MaterializedViewDef::new(
        mv_name,
        MvSourceTable::Spans,
        None,
        vec![MvGroupKey::Column("project_id".into())],
        None,
        vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "")],
    );

    let exported: Vec<u8>;
    {
        let cat = MaterializedViewCatalog::open(&dir.0).expect("open cat");
        cat.create_mv(def, false).expect("create mv");
        let batch: Vec<Span> = (0..20u64)
            .map(|i| make_project_span(i, 1, false, Some(&format!("p-{}", i % 4))))
            .collect();
        cat.on_spans_ingested(&batch).expect("ingest projects");

        // Positive control: 4 project groups, all copied for a project_id query.
        assert_eq!(probe_project_mv(&cat, mv_name, 20, None, true, true), (true, 4, 4));

        // One span with no project_id -> a live "" group.
        cat.on_spans_ingested(&[make_project_span(100, 1, false, None)])
            .expect("ingest empty project");
        assert_eq!(
            probe_project_mv(&cat, mv_name, 21, None, true, true),
            (false, 0, 0),
            "admin project_id query must be refused before any group is copied"
        );
        assert_eq!(
            probe_project_mv(&cat, mv_name, 21, None, false, true),
            (false, 0, 0),
            "a caller with no tenant sees the \"\" group too"
        );
        // Control: a query that does not reference project_id still uses the MV.
        assert_eq!(probe_project_mv(&cat, mv_name, 21, None, true, false), (true, 5, 5));
        // A tenant caller on this unscoped MV never sees the "" group, so the MV still answers
        // with that tenant's rows (the exact check runs on the filtered copy).
        assert_eq!(
            probe_project_mv(&cat, mv_name, 21, Some("p-0"), false, true),
            (true, 1, 5)
        );
    }

    // Reopen from WAL replay.
    {
        let cat = MaterializedViewCatalog::open(&dir.0).expect("reopen wal");
        assert_eq!(probe_project_mv(&cat, mv_name, 21, None, true, true), (false, 0, 0));
        assert_eq!(probe_project_mv(&cat, mv_name, 21, None, true, false), (true, 5, 5));
        cat.flush().expect("flush checkpoint");
    }

    // Reopen from the `.bin` checkpoint, export, then tombstone the empty-project span.
    {
        let cat = MaterializedViewCatalog::open(&dir.0).expect("reopen bin");
        assert_eq!(probe_project_mv(&cat, mv_name, 21, None, true, true), (false, 0, 0));
        exported = cat.export_state_bytes().expect("export");

        cat.on_spans_ingested(&[make_project_span(100, 2, true, None)])
            .expect("tombstone empty project");
        assert_eq!(
            probe_project_mv(&cat, mv_name, 20, None, true, true),
            (true, 4, 4),
            "once the \"\" group is gone the MV answers project_id queries again"
        );
    }

    // The tombstone's group removal replays from the WAL.
    {
        let cat = MaterializedViewCatalog::open(&dir.0).expect("reopen after tombstone");
        assert_eq!(probe_project_mv(&cat, mv_name, 20, None, true, true), (true, 4, 4));
    }

    let dir2 = TempDirGuard::new("tdb_empty_project_import");
    let cat2 = MaterializedViewCatalog::open(&dir2.0).expect("open cat2");
    cat2.import_state_bytes(&exported).expect("import");
    assert_eq!(probe_project_mv(&cat2, mv_name, 21, None, true, true), (false, 0, 0));
    assert_eq!(probe_project_mv(&cat2, mv_name, 21, None, true, false), (true, 5, 5));
}

/// Through `db.query`: a query filtering on project_id over an MV with a live `""` project group
/// falls back without copying any MV group, while a query on another MV key still uses the MV.
#[test]
fn db_query_project_id_on_empty_project_mv_copies_no_groups() {
    let dir = TempDirGuard::new("tdb_db_empty_project");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");
    db.mv_catalog()
        .create_mv(
            MaterializedViewDef::new(
                "per_project_model",
                MvSourceTable::Spans,
                None,
                vec![
                    MvGroupKey::Column("project_id".into()),
                    MvGroupKey::Column("model".into()),
                ],
                None,
                vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "")],
            ),
            false,
        )
        .expect("create mv");
    let spans: Vec<Span> = (1..=40u64)
        .map(|i| make_project_span(i, 0, false, Some(&format!("p-{}", i % 4))))
        .collect();
    db.ingest_spans(spans).expect("ingest 40 spans");

    let copied = || db.mv_catalog().work_stats().span_rewrite_rows_copied;
    let q_project = "SELECT model, count() AS c FROM spans WHERE project_id = 'p-1' GROUP BY model";
    let q_model = "SELECT model, count() AS c FROM spans GROUP BY model";

    // Positive control before any empty project: the MV answers and copies its 4 groups.
    let before = copied();
    let qr = db.query(q_project).expect("project query");
    assert_eq!(
        mv_rewrite_of(&qr.extra_json),
        Some(JsonValue::String("per_project_model".into()))
    );
    assert_eq!(copied() - before, 4);
    assert_eq!(qr.rows.len(), 1);
    assert_eq!(qr.rows[0][1].as_i64(), Some(10));

    db.ingest_spans(vec![make_project_span(41, 0, false, None)])
        .expect("ingest span with no project_id");

    // The MV is still eligible (coverage and totals match) for a query on `model`.
    let before = copied();
    let qr_model = db.query(q_model).expect("model query");
    assert_eq!(
        mv_rewrite_of(&qr_model.extra_json),
        Some(JsonValue::String("per_project_model".into()))
    );
    assert_eq!(copied() - before, 5);
    assert_eq!(qr_model.rows.len(), 1);
    assert_eq!(qr_model.rows[0][1].as_i64(), Some(41));

    // The project_id query falls back and copies no MV group.
    let before = copied();
    let qr_after = db.query(q_project).expect("project query after empty project");
    assert_eq!(mv_rewrite_of(&qr_after.extra_json), None);
    assert_eq!(
        copied(),
        before,
        "the refused rewrite must not copy any MV group"
    );
    assert_eq!(qr_after.rows.len(), 1);
    assert_eq!(qr_after.rows[0][1].as_i64(), Some(10));
}

/// Through `db.query_as_role`: the only caller that could copy an MV's groups before the exact
/// empty-project check is a non-admin caller with a tenant scope. SQL sets a tenant scope only for
/// a non-superuser role with a matching policy, which also fills its RLS policies, and the rewrite
/// returns before any MV lookup for such a caller. So a role with a `spans` RLS policy gets no
/// `mv_rewrite`, copies no MV group and gets the raw-path rows, while an admin query on the same
/// view still uses it.
#[test]
fn rls_role_never_reaches_mv_group_copy() {
    let dir = TempDirGuard::new("tdb_rls_role");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");
    db.mv_catalog()
        .create_mv(
            MaterializedViewDef::new(
                "per_project_model",
                MvSourceTable::Spans,
                None,
                vec![
                    MvGroupKey::Column("project_id".into()),
                    MvGroupKey::Column("model".into()),
                ],
                None,
                vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "")],
            ),
            false,
        )
        .expect("create mv");
    let spans: Vec<Span> = (1..=40u64)
        .map(|i| make_project_span(i, 0, false, Some(&format!("p-{}", i % 4))))
        .collect();
    db.ingest_spans(spans).expect("ingest 40 spans");
    db.ingest_spans(vec![make_project_span(41, 0, false, None)])
        .expect("ingest span with no project_id");

    db.query("CREATE ROLE tenant_p1 WRITE API_KEY 'k_p1'")
        .expect("create tenant_p1");
    db.query("GRANT WRITE ON * TO tenant_p1")
        .expect("grant tenant_p1");
    db.query("CREATE POLICY pol_p1 ON spans FOR tenant_p1 USING project_id = 'p-1'")
        .expect("create spans policy for tenant_p1");

    let copied = || db.mv_catalog().work_stats().span_rewrite_rows_copied;
    let q_model = "SELECT model, count() AS c FROM spans GROUP BY model";
    let q_project = "SELECT model, count() AS c FROM spans WHERE project_id = 'p-1' GROUP BY model";

    // Positive control: the view is eligible, and an admin query on it copies its 5 groups.
    let before = copied();
    let qr_admin = db.query(q_model).expect("admin model query");
    assert_eq!(
        mv_rewrite_of(&qr_admin.extra_json),
        Some(JsonValue::String("per_project_model".into()))
    );
    assert_eq!(copied() - before, 5);

    // The raw-path rows the RLS caller must see: project p-1 only.
    let expected = db.query(q_project).expect("admin project query");
    assert_eq!(expected.rows.len(), 1);
    assert_eq!(expected.rows[0][1].as_i64(), Some(10));

    for q in [q_model, q_project] {
        let before = copied();
        let qr = db
            .query_as_role(q, Some("tenant_p1"))
            .expect("rls role query");
        assert_eq!(mv_rewrite_of(&qr.extra_json), None, "query: {q}");
        assert_eq!(
            copied(),
            before,
            "an RLS role must never reach the MV group copy (query: {q})"
        );
        assert_eq!(qr.rows, expected.rows, "query: {q}");
    }
}

/// Through `db.query`: a MAX query on an MV with a retraction falls back without copying any MV
/// group, which tests the executor wiring of the retraction flag into the atomic check. The
/// retraction is fed straight into the MV catalog so the raw spans carry no LWW attributes and
/// read-time LWW dedup stays off (with it on, the executor never tries the rewrite).
#[test]
fn db_query_max_on_retracted_mv_copies_no_groups() {
    let dir = TempDirGuard::new("tdb_db_retracted");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");
    let mv_name = "per_session_max";
    db.mv_catalog()
        .create_mv(
            MaterializedViewDef::new(
                mv_name,
                MvSourceTable::Spans,
                None,
                vec![MvGroupKey::Column("session_id".into())],
                None,
                vec![
                    MvAggregateSpec::new("c", MvAggregateFunc::Count, ""),
                    MvAggregateSpec::new("max_cost", MvAggregateFunc::Max, "cost"),
                ],
            ),
            false,
        )
        .expect("create mv");
    let spans: Vec<Span> = (1..=30u64)
        .map(|i| make_span(i, 0, false, &format!("s-{i:04}")))
        .collect();
    db.ingest_spans(spans).expect("ingest 30 spans");

    let copied = || db.mv_catalog().work_stats().span_rewrite_rows_copied;
    let q_max = "SELECT session_id, max(cost) AS mx FROM spans GROUP BY session_id";
    let q_count = "SELECT session_id, count() AS c FROM spans GROUP BY session_id";

    // Positive control before any retraction: MAX uses the MV and copies its 30 groups.
    let before = copied();
    let qr = db.query(q_max).expect("max query");
    assert_eq!(
        mv_rewrite_of(&qr.extra_json),
        Some(JsonValue::String(mv_name.into()))
    );
    assert_eq!(copied() - before, 30);

    // Retract one contribution inside the MV only: same span, same session, higher version.
    // The MV total stays 30, equal to the raw live count.
    db.mv_catalog()
        .on_spans_ingested(&[make_span(1, 2, false, "s-0001")])
        .expect("versioned re-ingest into the MV");
    let cands = db
        .mv_catalog()
        .list_span_rewrite_candidates()
        .expect("list candidates");
    let cand = cands
        .iter()
        .find(|c| c.def.name == mv_name)
        .expect("candidate listed");
    assert!(cand.has_retraction);
    assert_eq!(cand.total_count_rows, 30);

    // COUNT still uses the retracted MV: LWW dedup is off and the totals match.
    let before = copied();
    let qr_count = db.query(q_count).expect("count query");
    assert_eq!(
        mv_rewrite_of(&qr_count.extra_json),
        Some(JsonValue::String(mv_name.into()))
    );
    assert_eq!(copied() - before, 30);

    // MAX on the retracted MV falls back and copies no MV group.
    let before = copied();
    let qr_max = db.query(q_max).expect("max query after retraction");
    assert_eq!(mv_rewrite_of(&qr_max.extra_json), None);
    assert_eq!(
        copied(),
        before,
        "a MAX query on a retracted MV must be refused before any group is copied"
    );
    assert_eq!(qr_max.rows.len(), 30);
    for r in &qr_max.rows {
        assert_eq!(r[1].as_f64(), Some(1.0));
    }
}

/// High-cardinality span MV (`per_session`) under concurrent trace-detail query load must NOT
/// stall ingest batches on synchronous O(groups) full `.bin` rewrites every 64 batches, nor
/// suffer `mvs` lock contention from built-in table resolution (`get_mv("spans")` / `has_mv`).
#[test]
fn mv_high_cardinality_loaded_ingest_tail_no_checkpoint_stall_and_exact_reopen() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let dir = TempDirGuard::new("tdb_mv_loaded_tail");
    let initial_groups = 12_000u64;
    let extra_batches = 96u64; // > DEFAULT_MV_CHECKPOINT_EVERY (64)
    let spans_per_batch = 8u64;
    let expected_total = initial_groups + extra_batches * spans_per_batch;

    {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.enable_query_cache = false;
        let db = Arc::new(TrajectDb::open(cfg).expect("open db"));

        db.query(
            "CREATE MATERIALIZED VIEW per_session ENGINE = AggregatingMergeTree() ORDER BY session_id \
             AS SELECT session_id, countState() AS c, sumState(cost) AS sc, avgState(cost) AS ac \
             FROM spans GROUP BY session_id",
        )
        .expect("create per_session");

        // Seed 12,000 distinct session groups and flush once.
        let mut seed = Vec::with_capacity(initial_groups as usize);
        for i in 0..initial_groups {
            seed.push(make_span(i, 0, false, &format!("s-{i:06}")));
        }
        db.ingest_spans(seed).expect("seed 12k spans");
        db.mv_catalog().flush().expect("initial mv flush");

        // Verify built-in table lookups never resolve as MVs and stay lock-free.
        assert!(!db.mv_catalog().has_mv("spans"));
        assert!(db.mv_catalog().get_mv("spans").unwrap().is_none());
        assert!(db.mv_catalog().has_mv("per_session"));

        let bin_path = dir.0.join("mv_states").join("per_session.bin");
        let bin_mtime_before = fs::metadata(&bin_path)
            .expect("per_session.bin exists after initial flush")
            .modified()
            .ok();

        // Spawn 8 concurrent trace-detail query workers while ingesting 96 batches (> 64).
        let stop = Arc::new(AtomicBool::new(false));
        let mut workers = Vec::new();
        for w in 0..8usize {
            let db_w = Arc::clone(&db);
            let stop_w = Arc::clone(&stop);
            let tid_hex = make_span(w as u64, 0, false, "s-0").trace_id.to_hex();
            let q = format!("SELECT count() FROM spans WHERE trace_id = '{tid_hex}'");
            workers.push(std::thread::spawn(move || {
                while !stop_w.load(Ordering::Relaxed) {
                    let res = db_w.query(&q).expect("concurrent trace count query");
                    assert_eq!(res.rows.len(), 1);
                }
            }));
        }

        let mut latencies_ms = Vec::with_capacity(extra_batches as usize);
        let mut next_idx = initial_groups;
        for _ in 0..extra_batches {
            let batch: Vec<Span> = (0..spans_per_batch)
                .map(|_| {
                    let idx = next_idx;
                    next_idx += 1;
                    make_span(idx, 0, false, &format!("s-{idx:06}"))
                })
                .collect();
            let t0 = Instant::now();
            db.ingest_spans(batch).expect("ingest loaded batch");
            latencies_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
        }

        stop.store(true, Ordering::Relaxed);
        for w in workers {
            w.join().expect("query worker joined");
        }

        // Because 96 * 8 = 768 touched groups << 12,000 / 2, no full `.bin` rewrite should have
        // stalled the ingest hot path; deltas remain in `.wal` until explicit flush or sufficient
        // amortization.
        let bin_mtime_after = fs::metadata(&bin_path).expect("bin metadata").modified().ok();
        assert_eq!(
            bin_mtime_before, bin_mtime_after,
            "high-cardinality MV must not synchronously rewrite full .bin after 96 tiny batches"
        );

        latencies_ms.sort_by(|a, b| a.total_cmp(b));
        let p99 = latencies_ms[((latencies_ms.len() as f64 * 0.99).ceil() as usize)
            .saturating_sub(1)
            .min(latencies_ms.len() - 1)];
        assert!(
            p99 < 1_000.0,
            "loaded ingest p99 must stay bounded without checkpoint stall, got {p99:.2} ms"
        );

        // Positive control: transparent rewrite still answers accurately before flush.
        let qr = db
            .query("SELECT session_id, count() AS c FROM spans GROUP BY session_id ORDER BY session_id LIMIT 3")
            .expect("mv rewrite query before flush");
        assert_eq!(
            mv_rewrite_of(&qr.extra_json),
            Some(JsonValue::String("per_session".into()))
        );
        assert_eq!(qr.rows.len(), 3);
        db.mv_catalog().flush().expect("explicit mv flush");
    }

    // Reopen from streamed `.bin` checkpoint and verify exact totals and aggregates.
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen db");
        let cands = db
            .mv_catalog()
            .list_span_rewrite_candidates()
            .expect("list candidates after reopen");
        let cand = cands
            .iter()
            .find(|c| c.def.name == "per_session")
            .expect("per_session candidate after reopen");
        assert_eq!(cand.total_count_rows, expected_total);
        let rows = db
            .mv_catalog()
            .query_mv_rows("per_session")
            .expect("query mv rows after reopen");
        assert_eq!(rows.len() as u64, expected_total);
        assert_eq!(rows[0].values["c"].as_u64(), Some(1));
        assert_eq!(rows[0].values["sc"].as_f64(), Some(1.0));
        assert_eq!(rows[0].values["ac"].as_f64(), Some(1.0));
    }
}

#[test]
fn mv_rewrite_skips_dotted_attr_paths_and_preserves_controls() {
    let dir = TempDirGuard::new("tdb_mv_dotted_attrs");
    let mut cfg = DbConfig::new(&dir.0);
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).expect("open db");

    db.query(
        "CREATE MATERIALIZED VIEW by_status ENGINE = AggregatingMergeTree() ORDER BY status \
         AS SELECT status, countState() AS c, sumState(cost_usd) AS s FROM spans GROUP BY status",
    )
    .expect("create by_status");

    db.query(
        "CREATE MATERIALIZED VIEW by_attr_status ENGINE = AggregatingMergeTree() ORDER BY st \
         AS SELECT attributes['status'] AS st, countState() AS c FROM spans GROUP BY attributes['status']",
    )
    .expect("create by_attr_status");

    let mut spans = Vec::with_capacity(2);
    for i in 0..2u64 {
        let mut sp = make_span(i + 1, 0, false, &format!("s-{i}"));
        sp.status = SpanStatus::Ok;
        sp.cost_usd = 0.01;
        sp.attributes
            .insert("status".into(), JsonValue::String("gold".into()));
        sp.attributes.insert("cost".into(), JsonValue::Int(5));
        spans.push(sp);
    }
    db.ingest_spans(spans).expect("ingest two spans");

    for flush in [false, true] {
        if flush {
            db.flush().expect("flush spans");
        }

        // Controls: built-in status columns still rewrite through `by_status`.
        for sql in [
            "SELECT status, count() FROM spans GROUP BY status",
            "SELECT spans.status, count() FROM spans GROUP BY spans.status",
        ] {
            let qr = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            assert_eq!(
                qr.rows,
                vec![vec![JsonValue::String("OK".into()), JsonValue::Int(2)]],
                "{sql} (flushed={flush})"
            );
            assert_eq!(
                mv_rewrite_of(&qr.extra_json),
                Some(JsonValue::String("by_status".into())),
                "{sql} must still use by_status (flushed={flush})"
            );
        }

        // Control: plain `attributes.status` still rewrites through the attribute-keyed view.
        let qr_attr_mv = db
            .query("SELECT attributes.status, count() FROM spans GROUP BY attributes.status")
            .expect("attributes.status query");
        assert_eq!(
            qr_attr_mv.rows,
            vec![vec![JsonValue::String("gold".into()), JsonValue::Int(2)]],
            "attributes.status rows (flushed={flush})"
        );
        assert_eq!(
            mv_rewrite_of(&qr_attr_mv.extra_json),
            Some(JsonValue::String("by_attr_status".into())),
            "attributes.status must still use by_attr_status (flushed={flush})"
        );

        // Dotted attribute paths must scan spans and never rewrite through built-in views.
        let mut failures = Vec::new();

        let q1 = "SELECT attrs_string.status, count() FROM spans GROUP BY attrs_string.status";
        let r1 = db.query(q1).expect("q1");
        if r1.rows != vec![vec![JsonValue::String("gold".into()), JsonValue::Int(2)]]
            || mv_rewrite_of(&r1.extra_json).is_some()
        {
            failures.push(format!(
                "Q1 ({q1}) flushed={flush}: rows={:?}, mv_rewrite={:?}",
                r1.rows,
                mv_rewrite_of(&r1.extra_json)
            ));
        }

        let q2 = "SELECT count() FROM spans WHERE attrs_string.status = 'gold'";
        let r2 = db.query(q2).expect("q2");
        if r2.rows != vec![vec![JsonValue::Int(2)]] || mv_rewrite_of(&r2.extra_json).is_some() {
            failures.push(format!(
                "Q2 ({q2}) flushed={flush}: rows={:?}, mv_rewrite={:?}",
                r2.rows,
                mv_rewrite_of(&r2.extra_json)
            ));
        }

        let q3 = "SELECT sum(attrs_number.cost) FROM spans";
        let r3 = db.query(q3).expect("q3");
        let r3_ok = r3.rows.len() == 1
            && r3.rows[0].len() == 1
            && r3.rows[0][0]
                .as_f64()
                .is_some_and(|v| (v - 10.0).abs() < 1e-9);
        if !r3_ok || mv_rewrite_of(&r3.extra_json).is_some() {
            failures.push(format!(
                "Q3 ({q3}) flushed={flush}: rows={:?}, mv_rewrite={:?}",
                r3.rows,
                mv_rewrite_of(&r3.extra_json)
            ));
        }

        let q4 = "SELECT spans.attributes.status, count() FROM spans GROUP BY spans.attributes.status";
        let r4 = db.query(q4).expect("q4");
        if r4.rows != vec![vec![JsonValue::String("gold".into()), JsonValue::Int(2)]]
            || mv_rewrite_of(&r4.extra_json).is_some()
        {
            failures.push(format!(
                "Q4 ({q4}) flushed={flush}: rows={:?}, mv_rewrite={:?}",
                r4.rows,
                mv_rewrite_of(&r4.extra_json)
            ));
        }

        assert!(
            failures.is_empty(),
            "dotted attribute MV rewrite failures (flushed={flush}):\n{}",
            failures.join("\n")
        );
    }
}

/// A store with views and a store without any, fed with the same statements and spans.
struct ViewsAndPlain {
    views: TrajectDb,
    plain: TrajectDb,
    _dirs: [TempDirGuard; 2],
}

impl ViewsAndPlain {
    fn new(tag: &str) -> Self {
        let dirs = [
            TempDirGuard::new(&format!("tdb_{tag}_views")),
            TempDirGuard::new(&format!("tdb_{tag}_plain")),
        ];
        let [views, plain] = dirs.each_ref().map(|dir| {
            let mut cfg = DbConfig::new(&dir.0);
            cfg.enable_query_cache = false;
            TrajectDb::open(cfg).expect("open db")
        });
        Self {
            views,
            plain,
            _dirs: dirs,
        }
    }

    fn both(&self, sql: &str) {
        for db in [&self.views, &self.plain] {
            db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
        }
    }

    fn view(&self, name: &str, select: &str) {
        let sql = format!("CREATE MATERIALIZED VIEW {name} ENGINE = AggregatingMergeTree() AS SELECT {select}");
        self.views.query(&sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
    }

    fn ingest(&self, spans: &[Span]) {
        for db in [&self.views, &self.plain] {
            db.ingest_spans(spans.to_vec()).expect("ingest spans");
        }
    }

    /// Run `sql` on both stores, before and after a flush, and require the same rows. Returns
    /// the rows and the view that answered, if one did.
    fn same_rows(&self, sql: &str) -> (Vec<Vec<JsonValue>>, Option<String>) {
        let run = |db: &TrajectDb| {
            let res = db.query(sql).unwrap_or_else(|e| panic!("{sql}: {e}"));
            let mut rows = res.rows.clone();
            rows.sort_by_key(|r| format!("{r:?}"));
            let view = mv_rewrite_of(&res.extra_json).and_then(|v| v.as_str().map(str::to_string));
            (rows, view)
        };
        let (rows, view) = run(&self.views);
        assert_eq!(rows, run(&self.plain).0, "{sql}: answered by {view:?}");
        for db in [&self.views, &self.plain] {
            db.flush().expect("flush");
        }
        assert_eq!(run(&self.views), (rows.clone(), view.clone()), "{sql}: after a flush");
        (rows, view)
    }

    /// [`Self::same_rows`] for a query that must read the spans.
    fn reads_spans(&self, sql: &str) -> Vec<Vec<JsonValue>> {
        let (rows, view) = self.same_rows(sql);
        assert_eq!(view, None, "{sql}: {rows:?}");
        rows
    }
}

fn str_val(s: &str) -> JsonValue {
    JsonValue::String(s.into())
}

fn user_span(idx: u64, user: &str) -> Span {
    let mut span = make_span(idx, 0, false, "s");
    span.user_id = user.into();
    span
}

#[test]
fn direct_query_skips_view_on_end_user_id() {
    let db = ViewsAndPlain::new("end_user");
    db.view("v", "end_user_id, count() AS c, uniqState(end_user_id) AS u FROM spans GROUP BY end_user_id");
    db.ingest(&[user_span(1, "u1"), user_span(2, "u1")]);
    for column in ["end_user_id", "user_id"] {
        assert_eq!(
            db.reads_spans(&format!("SELECT {column}, count() FROM spans GROUP BY {column}")),
            [[str_val("u1"), JsonValue::Int(2)]]
        );
        assert_eq!(
            db.reads_spans(&format!("SELECT count() FROM spans WHERE {column} = 'u1'")),
            [[JsonValue::Int(2)]]
        );
        db.reads_spans(&format!("SELECT uniq({column}) FROM spans"));
    }
    // The count of all spans does not depend on the name.
    assert_eq!(db.same_rows("SELECT count() FROM spans").1.as_deref(), Some("v"));
}

#[test]
fn direct_query_skips_view_on_added_column_with_default() {
    let db = ViewsAndPlain::new("default");
    // `environment` is one of the names that a query on spans has a fast path for.
    let columns = ["tier", "environment"];
    for column in columns {
        db.both(&format!("ALTER TABLE spans ADD COLUMN {column} String DEFAULT 'free'"));
        db.view(
            &format!("v_{column}"),
            &format!("{column}, count() AS c, uniqState({column}) AS u FROM spans GROUP BY {column}"),
        );
    }
    let mut paid = user_span(2, "u2");
    for column in columns {
        paid.attributes.insert(column.into(), str_val("paid"));
    }
    db.ingest(&[user_span(1, "u1"), paid]);
    for column in columns {
        assert_eq!(
            db.reads_spans(&format!("SELECT {column}, count() FROM spans GROUP BY {column}")),
            [
                [str_val("free"), JsonValue::Int(1)],
                [str_val("paid"), JsonValue::Int(1)]
            ]
        );
        assert_eq!(
            db.reads_spans(&format!("SELECT count() FROM spans WHERE {column} = 'free'")),
            [[JsonValue::Int(1)]]
        );
        db.reads_spans(&format!("SELECT uniq({column}) FROM spans"));
    }
}

#[test]
fn direct_query_skips_view_on_id_parent_id_and_output_text() {
    let db = ViewsAndPlain::new("names");
    for name in ["id", "parent_id", "output_text"] {
        db.view(
            &format!("v_{name}"),
            &format!("{name}, count() AS c, uniqState(id) AS u FROM spans GROUP BY {name}"),
        );
    }
    let mut child = user_span(2, "u1");
    child.parent_span_id = Some(user_span(1, "u1").span_id);
    child.output_text = "answer".into();
    db.ingest(&[user_span(1, "u1"), child]);
    for name in ["id", "parent_id", "output_text"] {
        db.reads_spans(&format!("SELECT {name}, count() FROM spans GROUP BY {name}"));
    }
    assert_eq!(db.reads_spans("SELECT uniq(id) FROM spans"), [[JsonValue::Int(2)]]);
}

#[test]
fn direct_query_skips_view_on_renamed_or_cleared_column() {
    let db = ViewsAndPlain::new("renamed");
    db.both("ALTER TABLE spans ADD COLUMN team String");
    db.both("ALTER TABLE spans ADD COLUMN service_name String");
    db.both("ALTER TABLE spans RENAME COLUMN team TO squad");
    db.view("v_squad", "squad, count() AS c FROM spans GROUP BY squad");
    db.view("v_service", "service_name, count() AS c FROM spans GROUP BY service_name");
    let mut span = user_span(1, "u1");
    span.attributes.insert("team".into(), str_val("red"));
    span.attributes.insert("service_name".into(), str_val("api"));
    db.ingest(&[span]);
    let by_squad = "SELECT squad, count() FROM spans GROUP BY squad";
    let by_service = "SELECT service_name, count() FROM spans GROUP BY service_name";
    assert_eq!(db.reads_spans(by_squad), [[str_val("red"), JsonValue::Int(1)]]);
    assert_eq!(db.same_rows(by_service).1.as_deref(), Some("v_service"));
    db.both("ALTER TABLE spans CLEAR COLUMN service_name");
    let rows = db.reads_spans(by_service);
    assert_ne!(rows[0][0], str_val("api"), "{rows:?}");
}

/// Inside an entry every replica must match views as the previous release does, also where the
/// view stored `NULL`.
#[test]
fn entries_keep_the_old_view_matching_at_levels_1_to_3() {
    use trajectdb::cluster::apply_level::ApplyLevelScope;

    let stores = ViewsAndPlain::new("entries");
    let db = &stores.views;
    for name in ["end_user_id", "id"] {
        db.query(&format!(
            "CREATE MATERIALIZED VIEW v_{name} ENGINE = AggregatingMergeTree() AS SELECT {name}, count() AS c FROM spans GROUP BY {name}"
        ))
        .unwrap();
    }
    db.ingest_spans(vec![user_span(1, "u1")]).unwrap();
    // Without an engine this statement stores the rows of the query.
    let copy = |name: &str| {
        db.query(&format!(
            "CREATE MATERIALIZED VIEW stored AS SELECT {name} AS k, count() AS c FROM spans GROUP BY {name}"
        ))
        .unwrap();
        let rows = db.query("SELECT k, c FROM stored").unwrap().rows;
        db.query("DROP MATERIALIZED VIEW stored").unwrap();
        assert_eq!(rows.len(), 1, "{name}");
        assert_eq!(rows[0][1], JsonValue::Int(1), "{name}");
        rows[0][0].clone()
    };
    for level in 1..=3 {
        let _level = ApplyLevelScope::enter(level);
        for name in ["end_user_id", "id"] {
            assert_eq!(copy(name), JsonValue::Null, "level {level}, {name}");
            let res = db
                .query(&format!("SELECT {name}, count() FROM spans GROUP BY {name}"))
                .unwrap();
            assert_eq!(
                mv_rewrite_of(&res.extra_json),
                Some(str_val(&format!("v_{name}"))),
                "level {level}, {name}"
            );
        }
    }
    assert_eq!(copy("end_user_id"), str_val("u1"));
    assert_ne!(copy("id"), JsonValue::Null);
}

#[test]
fn views_on_core_names_and_plain_added_columns_are_still_used() {
    let db = ViewsAndPlain::new("used");
    db.both("ALTER TABLE spans ADD COLUMN environment String");
    db.view("v_user", "user_id, count() AS c FROM spans GROUP BY user_id");
    db.view("v_env", "environment, count() AS c FROM spans GROUP BY environment");
    db.view("v_org", "org_id, count() AS c FROM spans GROUP BY org_id");
    db.view(
        "v_hour",
        "toStartOfHour(start_time) AS hour, count() AS c, sum(cost_usd) AS cost, \
         sum(total_tokens) AS tokens, max(latency_ms) AS slow, uniqState(trace_id) AS traces \
         FROM spans GROUP BY toStartOfHour(start_time)",
    );
    let mut span = user_span(1, "u1");
    span.attributes.insert("environment".into(), str_val("prod"));
    span.attributes.insert("org_id".into(), str_val("acme"));
    db.ingest(&[span, user_span(2, "u2")]);
    for (view, sql) in [
        ("v_user", "SELECT user_id, count() FROM spans GROUP BY user_id"),
        ("v_user", "SELECT end_user_id, count() FROM spans GROUP BY end_user_id"),
        ("v_user", "SELECT count() FROM spans WHERE user_id = 'u1'"),
        ("v_env", "SELECT environment, count() FROM spans GROUP BY environment"),
        ("v_org", "SELECT org_id, count() FROM spans GROUP BY org_id"),
        ("v_hour", "SELECT toStartOfHour(start_ns), count() FROM spans GROUP BY toStartOfHour(start_ns)"),
        ("v_hour", "SELECT toStartOfDay(start_time), sum(cost) FROM spans GROUP BY toStartOfDay(start_time)"),
        ("v_hour", "SELECT avg(cost_usd), max(duration_ms), sum(total_tokens) FROM spans"),
    ] {
        assert_eq!(db.same_rows(sql).1.as_deref(), Some(view), "{sql}");
    }
}

/// A view keeps an attribute by its flat key. A query also finds `user.name` inside the object
/// `user`, so for a name with a dot only the spans have the whole answer.
#[test]
fn direct_query_on_a_dotted_attribute_reads_the_spans() {
    let db = ViewsAndPlain::new("dotted");
    db.view("v_name", "attributes['user.name'] AS n, count() AS c FROM spans GROUP BY attributes['user.name']");
    db.view("v_region", "attributes['region'] AS r, count() AS c FROM spans GROUP BY attributes['region']");
    db.view("v_cost", "model, count() AS c, sum(attributes['gen_ai.usage.cost']) AS s FROM spans GROUP BY model");
    let mut flat = user_span(1, "u1");
    flat.attributes.insert("user.name".into(), str_val("ann"));
    flat.attributes.insert("region".into(), str_val("eu"));
    flat.attributes.insert("gen_ai.usage.cost".into(), JsonValue::Float(99.0));
    let mut nested = user_span(2, "u2");
    let user = BTreeMap::from([("name".to_string(), str_val("bob"))]);
    nested.attributes.insert("user".into(), JsonValue::Object(user));
    nested.attributes.insert("region".into(), str_val("us"));
    db.ingest(&[flat, nested]);

    let read = "attributes['user.name']";
    assert_eq!(
        db.reads_spans(&format!("SELECT {read}, count() FROM spans GROUP BY {read}")),
        [
            [str_val("ann"), JsonValue::Int(1)],
            [str_val("bob"), JsonValue::Int(1)]
        ]
    );
    assert_eq!(
        db.reads_spans(&format!("SELECT count() FROM spans WHERE {read} = 'bob'")),
        [[JsonValue::Int(1)]]
    );
    // Each span costs 1. The attribute whose name ends in `.cost` is another number.
    assert_eq!(
        db.reads_spans("SELECT sum(cost_usd) FROM spans"),
        [[JsonValue::Float(2.0)]]
    );
    let by_region = "SELECT attributes['region'], count() FROM spans GROUP BY attributes['region']";
    assert_eq!(db.same_rows(by_region).1.as_deref(), Some("v_region"));
}

#[test]
fn view_parent_span_id_stays_null_for_a_root_span() {
    let db = ViewsAndPlain::new("parent");
    db.view("v", "parent_span_id, count() AS c FROM spans GROUP BY parent_span_id");
    let mut root = user_span(1, "u1");
    root.attributes.insert("parent_span_id".into(), str_val("not-a-parent"));
    db.ingest(&[root]);
    let stored = db.views.query("SELECT parent_span_id, c FROM v").unwrap().rows;
    assert_eq!(stored, [[JsonValue::Null, JsonValue::Int(1)]]);
}

#[test]
fn nested_rewrites_do_not_use_views() {
    let dir_views = TempDirGuard::new("tdb_nested_mv_views");
    let dir_plain = TempDirGuard::new("tdb_nested_mv_plain");

    let mut cfg_views = DbConfig::new(&dir_views.0);
    cfg_views.enable_query_cache = false;
    let db_views = TrajectDb::open(cfg_views).expect("open db_views");

    let mut cfg_plain = DbConfig::new(&dir_plain.0);
    cfg_plain.enable_query_cache = false;
    let db_plain = TrajectDb::open(cfg_plain).expect("open db_plain");

    // Views first on db_views so all three cover all ingested spans.
    db_views
        .query(
            "CREATE MATERIALIZED VIEW by_region ENGINE = AggregatingMergeTree() ORDER BY r \
             AS SELECT attributes['region'] AS r, countState() AS c FROM spans GROUP BY attributes['region']",
        )
        .expect("create by_region");
    db_views
        .query(
            "CREATE MATERIALIZED VIEW by_n ENGINE = AggregatingMergeTree() ORDER BY n \
             AS SELECT attributes['n'] AS n, countState() AS c FROM spans GROUP BY attributes['n']",
        )
        .expect("create by_n");
    db_views
        .query(
            "CREATE MATERIALIZED VIEW by_model ENGINE = AggregatingMergeTree() ORDER BY model \
             AS SELECT model, countState() AS c, sumState(cost_usd) AS sc FROM spans GROUP BY model",
        )
        .expect("create by_model");

    // Stored view of Query 1 created before ingest on both stores.
    let q1_as_written =
        "SELECT s.attributes.region, count() AS c FROM (SELECT attributes FROM spans) AS s GROUP BY s.attributes.region";
    let create_v = format!("CREATE MATERIALIZED VIEW v AS {q1_as_written}");
    db_views
        .query(&create_v)
        .expect("create stored view v on db_views");
    db_plain
        .query(&create_v)
        .expect("create stored view v on db_plain");

    // Three spans: region eu, eu, us; n = 5, 5, 7 (numbers); model a, a, b; cost_usd 1 each.
    let make_case_spans = || {
        let specs = [
            (1u64, "eu", 5i64, "a"),
            (2u64, "eu", 5i64, "a"),
            (3u64, "us", 7i64, "b"),
        ];
        specs
            .into_iter()
            .map(|(idx, region, n, model)| {
                let mut sp = make_span(idx, 0, false, &format!("s-{idx}"));
                sp.model = model.into();
                sp.cost_usd = 1.0;
                sp.attributes
                    .insert("region".into(), JsonValue::String(region.into()));
                sp.attributes.insert("n".into(), JsonValue::Int(n));
                sp
            })
            .collect::<Vec<_>>()
    };
    db_views
        .ingest_spans(make_case_spans())
        .expect("ingest spans into db_views");
    db_plain
        .ingest_spans(make_case_spans())
        .expect("ingest spans into db_plain");

    let sort_rows = |rows: &[Vec<JsonValue>]| -> Vec<Vec<JsonValue>> {
        let mut out = rows.to_vec();
        out.sort_by_key(|r| format!("{r:?}"));
        out
    };

    for flushed in [false, true] {
        if flushed {
            db_views.flush().expect("flush db_views");
            db_plain.flush().expect("flush db_plain");
        }
        assert!(
            db_views.mv_catalog().is_span_coverage_valid(),
            "db_views span coverage must stay valid (flushed={flushed})"
        );

        // Control 1: direct attributes.region still uses by_region (COUNT_1).
        let ctrl1 = "SELECT attributes.region, count() FROM spans GROUP BY attributes.region";
        let r_ctrl1 = db_views.query(ctrl1).expect("ctrl1");
        assert_eq!(
            mv_rewrite_of(&r_ctrl1.extra_json),
            Some(JsonValue::String("by_region".into())),
            "ctrl1 must use by_region (flushed={flushed})"
        );
        assert_eq!(
            r_ctrl1.columns,
            vec!["attributes.region", "COUNT_1"],
            "ctrl1 columns (flushed={flushed})"
        );
        let r_ctrl1_plain = db_plain.query(ctrl1).expect("ctrl1 plain");
        assert_eq!(
            sort_rows(&r_ctrl1.rows),
            sort_rows(&r_ctrl1_plain.rows),
            "ctrl1 rows must match plain store (flushed={flushed})"
        );

        // Control 2: nested s.attributes['region'] still uses by_region.
        let ctrl2 = "SELECT s.attributes['region'] AS r, count() AS c FROM (SELECT attributes FROM spans) AS s GROUP BY s.attributes['region']";
        let r_ctrl2 = db_views.query(ctrl2).expect("ctrl2");
        let r_ctrl2_plain = db_plain.query(ctrl2).expect("ctrl2 plain");
        assert_eq!(
            mv_rewrite_of(&r_ctrl2.extra_json),
            Some(JsonValue::String("by_region".into())),
            "ctrl2 must use by_region (flushed={flushed})"
        );
        assert_eq!(r_ctrl2.columns, r_ctrl2_plain.columns);
        assert_eq!(sort_rows(&r_ctrl2.rows), sort_rows(&r_ctrl2_plain.rows));

        // 1. Query 1 with unaliased count(): region, COUNT(), no mv_rewrite.
        let q1_unaliased =
            "SELECT s.attributes.region, count() FROM (SELECT attributes FROM spans) AS s GROUP BY s.attributes.region";
        let r_q1 = db_views.query(q1_unaliased).expect("q1_unaliased");
        let r_q1_plain = db_plain.query(q1_unaliased).expect("q1_unaliased plain");
        assert_eq!(
            mv_rewrite_of(&r_q1.extra_json),
            None,
            "q1_unaliased must not use mv_rewrite (flushed={flushed})"
        );
        assert_eq!(
            r_q1.columns,
            vec!["region", "COUNT()"],
            "q1_unaliased columns (flushed={flushed})"
        );
        assert_eq!(r_q1.columns, r_q1_plain.columns);
        assert_eq!(sort_rows(&r_q1.rows), sort_rows(&r_q1_plain.rows));
        assert_eq!(
            sort_rows(&r_q1.rows),
            sort_rows(&[
                vec![JsonValue::String("eu".into()), JsonValue::Int(2)],
                vec![JsonValue::String("us".into()), JsonValue::Int(1)],
            ])
        );

        // 2. Query 2: outer reads t.region, t.c -> eu 2, us 1 (not NULL).
        let q2 = format!("SELECT t.region, t.c FROM ({q1_as_written}) AS t");
        let r_q2 = db_views.query(&q2).expect("q2");
        let r_q2_plain = db_plain.query(&q2).expect("q2 plain");
        assert_eq!(
            mv_rewrite_of(&r_q2.extra_json),
            None,
            "q2 must not use mv_rewrite (flushed={flushed})"
        );
        assert_eq!(r_q2.columns, r_q2_plain.columns);
        assert_eq!(sort_rows(&r_q2.rows), sort_rows(&r_q2_plain.rows));
        assert_eq!(
            sort_rows(&r_q2.rows),
            sort_rows(&[
                vec![JsonValue::String("eu".into()), JsonValue::Int(2)],
                vec![JsonValue::String("us".into()), JsonValue::Int(1)],
            ])
        );

        // 3. Text filter on numeric attribute: s.attributes.n = '5' -> 2 (not 0).
        let q_num_text =
            "SELECT count() AS c FROM (SELECT attributes FROM spans) AS s WHERE s.attributes.n = '5'";
        let r_num = db_views.query(q_num_text).expect("q_num_text");
        let r_num_plain = db_plain.query(q_num_text).expect("q_num_text plain");
        assert_eq!(
            mv_rewrite_of(&r_num.extra_json),
            None,
            "q_num_text must not use mv_rewrite (flushed={flushed})"
        );
        assert_eq!(r_num.columns, r_num_plain.columns);
        assert_eq!(r_num.rows, r_num_plain.rows);
        assert_eq!(r_num.rows, vec![vec![JsonValue::Int(2)]]);

        // 4. Nested attrs_string lookup: s.attrs_string['region'] -> COUNT(), no mv_rewrite.
        let q_attrs_str = "SELECT s.attrs_string['region'] AS r, count() FROM (SELECT attrs_string FROM spans) AS s GROUP BY s.attrs_string['region']";
        let r_as = db_views.query(q_attrs_str).expect("q_attrs_str");
        let r_as_plain = db_plain.query(q_attrs_str).expect("q_attrs_str plain");
        assert_eq!(
            mv_rewrite_of(&r_as.extra_json),
            None,
            "q_attrs_str must not use mv_rewrite (flushed={flushed})"
        );
        assert_eq!(
            r_as.columns,
            vec!["r", "COUNT()"],
            "q_attrs_str columns (flushed={flushed})"
        );
        assert_eq!(r_as.columns, r_as_plain.columns);
        assert_eq!(sort_rows(&r_as.rows), sort_rows(&r_as_plain.rows));

        // 5. Renamed alias clash: sum(s.cost_usd) AS model -> COUNT(), no mv_rewrite.
        let q_clash = "SELECT sum(s.cost_usd) AS model, count() FROM (SELECT model, cost_usd FROM spans) AS s GROUP BY s.model";
        let r_cl = db_views.query(q_clash).expect("q_clash");
        let r_cl_plain = db_plain.query(q_clash).expect("q_clash plain");
        assert_eq!(
            mv_rewrite_of(&r_cl.extra_json),
            None,
            "q_clash must not use mv_rewrite (flushed={flushed})"
        );
        assert_eq!(
            r_cl.columns,
            vec!["model", "COUNT()"],
            "q_clash columns (flushed={flushed})"
        );
        assert_eq!(r_cl.columns, r_cl_plain.columns);
        assert_eq!(sort_rows(&r_cl.rows), sort_rows(&r_cl_plain.rows));

        // 6. Stored view REFRESH + SELECT region -> eu, us (not NULL).
        db_views
            .query("REFRESH MATERIALIZED VIEW v")
            .expect("refresh v on db_views");
        db_plain
            .query("REFRESH MATERIALIZED VIEW v")
            .expect("refresh v on db_plain");
        let r_v = db_views.query("SELECT region FROM v").expect("select v");
        let r_v_plain = db_plain
            .query("SELECT region FROM v")
            .expect("select v plain");
        assert_eq!(r_v.columns, vec!["region"]);
        assert_eq!(r_v.columns, r_v_plain.columns);
        assert_eq!(sort_rows(&r_v.rows), sort_rows(&r_v_plain.rows));
        assert_eq!(
            sort_rows(&r_v.rows),
            sort_rows(&[
                vec![JsonValue::String("eu".into())],
                vec![JsonValue::String("us".into())],
            ])
        );
    }
}
