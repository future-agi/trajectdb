//! Bounded-memory, exact scalar `COUNT()` over mixed LWW + plain/OTLP segments.
//!
//! Verifies that once a plain (non-`_version`) write turns read-time LWW deduplication on
//! (`lww_unreconciled`), `SELECT count() FROM spans` and `SELECT count() FROM spans WHERE ...`
//! stay well under tight `max_query_memory_bytes` budgets (including across restart without
//! `OPTIMIZE TABLE spans FINAL`), while preserving exact duplicate suppression, tombstone hiding,
//! higher-version predicate hiding, cross-tenant RLS isolation, raw `span_id` disambiguation,
//! PeerDB alias precedence, memtable precedence, and honest budget rejection at 1 byte.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{ATTR_RAW_SPAN_ID, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::{DbConfig, TrajectDb};

const BASE_NS: u64 = 1_780_500_000_000_000_000;

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nonce = SpanId::new_random().to_hex();
        let dir = std::env::temp_dir().join(format!("trajectdb_lww_mixed_count_{tag}_{nonce}"));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn base_cfg(dir: &Path, max_query_memory_bytes: usize) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    cfg.max_query_memory_bytes = max_query_memory_bytes;
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    cfg
}

fn make_span(
    tid: TraceId,
    sid: SpanId,
    model: &str,
    project_id: Option<&str>,
    version: Option<JsonValue>,
    deleted: Option<JsonValue>,
    ts_offset: u64,
) -> Span {
    let mut attrs = BTreeMap::new();
    if let Some(pid) = project_id {
        attrs.insert("project_id".into(), JsonValue::String(pid.into()));
    }
    if let Some(v) = version {
        attrs.insert("_version".into(), v);
    }
    if let Some(d) = deleted {
        attrs.insert("is_deleted".into(), d);
    }
    Span {
        trace_id: tid,
        span_id: sid,
        name: "llm".into(),
        kind: SpanKind::Llm,
        model: model.into(),
        start_ns: BASE_NS + ts_offset,
        end_ns: BASE_NS + ts_offset + 1_000,
        status: SpanStatus::Ok,
        attributes: attrs,
        ..Span::default()
    }
}

fn scalar_count(db: &TrajectDb, sql: &str, role: Option<&str>) -> i64 {
    let res = db.query_as_role(sql, role).unwrap();
    assert_eq!(res.rows.len(), 1, "expected 1 row for {sql}");
    assert_eq!(res.rows[0].len(), 1, "expected 1 col for {sql}");
    match &res.rows[0][0] {
        JsonValue::Int(i) => *i,
        other => panic!("expected int count for {sql}, got {other:?}"),
    }
}

/// 2,000 LWW spans cost `2,000 * 512 = 1,024,000 B` on the full-span fallback, which fails
/// under a `256 KiB` budget before this fix. Mixing in one plain span turns `lww_unreconciled`
/// on, and both unfiltered and `WHERE model = ...` counts must succeed before and after restart.
#[test]
fn mixed_lww_and_plain_count_stays_under_tight_budget_and_survives_restart() {
    let tmp = TempDir::new("restart");
    // 256 KiB: strictly smaller than 2,000 * 512 B (1 MiB) so the old full-span fallback fails.
    let tight_budget = 256 * 1024;

    let mut keys: Vec<(TraceId, SpanId)> = Vec::new();
    let mut expected_total = 0i64;
    let mut expected_gpt41 = 0i64;
    let mut expected_other = 0i64;

    {
        let db = TrajectDb::open(base_cfg(tmp.path(), tight_budget)).unwrap();
        let mut lww_batch = Vec::with_capacity(2_000);
        for i in 0..2_000usize {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            keys.push((tid, sid));
            let model = if i < 1_500 { "gpt-4.1" } else { "other" };
            lww_batch.push(make_span(
                tid,
                sid,
                model,
                Some("proj_a"),
                Some(JsonValue::Int(1)),
                None,
                i as u64,
            ));
        }
        expected_total += 2_000;
        expected_gpt41 += 1_500;
        expected_other += 500;
        db.ingest_spans_lww(lww_batch).unwrap();
        db.flush().unwrap();

        // Mix in:
        // 1) 1 brand-new plain span (no `_version`), mirroring OTLP `/v1/traces` ingest.
        // 2) 1 stale plain duplicate of key[0] (`model='gpt-4.1'`, must NOT double-count or hide v1).
        // 3) 1 higher-version tombstone of key[1] (`model='gpt-4.1'`, must disappear from all counts).
        // 4) 1 higher-version update of key[2] changing `model` from `'gpt-4.1'` to `'other'`.
        let plain_new = make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "gpt-4.1",
            Some("proj_a"),
            None,
            None,
            10_000,
        );
        expected_total += 1;
        expected_gpt41 += 1;

        let stale_dup = make_span(
            keys[0].0,
            keys[0].1,
            "other",
            Some("proj_a"),
            None,
            None,
            10_001,
        );
        let tombstone_v2 = make_span(
            keys[1].0,
            keys[1].1,
            "gpt-4.1",
            Some("proj_a"),
            Some(JsonValue::Int(2)),
            Some(JsonValue::Bool(true)),
            10_002,
        );
        expected_total -= 1;
        expected_gpt41 -= 1;

        let model_change_v2 = make_span(
            keys[2].0,
            keys[2].1,
            "other",
            Some("proj_a"),
            Some(JsonValue::Int(2)),
            None,
            10_003,
        );
        expected_gpt41 -= 1;
        expected_other += 1;

        db.ingest_spans(vec![plain_new, stale_dup, tombstone_v2, model_change_v2])
            .unwrap();
        assert!(
            tmp.path().join("lww_unreconciled").exists(),
            "plain write into store with LWW rows must persist lww_unreconciled"
        );
        db.flush().unwrap();

        assert_eq!(scalar_count(&db, "SELECT count() FROM spans", None), expected_total);
        assert_eq!(scalar_count(&db, "SELECT count(*) FROM spans", None), expected_total);
        assert_eq!(scalar_count(&db, "SELECT count(1) FROM spans", None), expected_total);
        assert_eq!(
            scalar_count(&db, "SELECT count() FROM spans WHERE model = 'gpt-4.1'", None),
            expected_gpt41
        );
        assert_eq!(
            scalar_count(&db, "SELECT count() FROM spans WHERE model = 'other'", None),
            expected_other
        );
        assert_eq!(
            scalar_count(&db, "SELECT count() FROM spans WHERE model = 'nonexistent'", None),
            0
        );

        // Also verify memtable + flushed segment mixed precedence without flushing.
        let mem_new = make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "gpt-4.1",
            Some("proj_a"),
            None,
            None,
            20_000,
        );
        let mem_tombstone = make_span(
            keys[3].0,
            keys[3].1,
            "gpt-4.1",
            Some("proj_a"),
            Some(JsonValue::Int(3)),
            Some(JsonValue::Bool(true)),
            20_001,
        );
        let mem_dup = make_span(
            keys[4].0,
            keys[4].1,
            "gpt-4.1",
            Some("proj_a"),
            None,
            None,
            20_002,
        );
        db.ingest_spans(vec![mem_new, mem_tombstone, mem_dup])
            .unwrap();
        assert_eq!(scalar_count(&db, "SELECT count() FROM spans", None), expected_total);
        assert_eq!(
            scalar_count(&db, "SELECT count() FROM spans WHERE model = 'gpt-4.1'", None),
            expected_gpt41
        );
        db.flush().unwrap();
    }

    // Reopen under the same tight budget WITHOUT running `OPTIMIZE TABLE spans FINAL`.
    let db = TrajectDb::open(base_cfg(tmp.path(), tight_budget)).unwrap();
    assert!(
        tmp.path().join("lww_unreconciled").exists(),
        "lww_unreconciled must survive restart"
    );
    assert_eq!(scalar_count(&db, "SELECT count() FROM spans", None), expected_total);
    assert_eq!(
        scalar_count(&db, "SELECT count() FROM spans WHERE model = 'gpt-4.1'", None),
        expected_gpt41
    );
    assert_eq!(
        scalar_count(&db, "SELECT count() FROM spans WHERE model = 'other'", None),
        expected_other
    );
}

/// Forces multi-pass radix splitting under an ultra-tight `32 KiB` query budget over 1,500
/// distinct keys (`1,500 * 96 B = 144 KiB` >> `16 KiB` per-partition cap).
#[test]
fn mixed_lww_count_splits_partitions_when_keyset_exceeds_budget() {
    let tmp = TempDir::new("split");
    let db = TrajectDb::open(base_cfg(tmp.path(), 32 * 1024)).unwrap();

    let mut lww_batch = Vec::with_capacity(1_500);
    let mut first_key = None;
    for i in 0..1_500usize {
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        if i == 0 {
            first_key = Some((tid, sid));
        }
        lww_batch.push(make_span(
            tid,
            sid,
            if i % 3 == 0 { "gpt-4.1" } else { "mini" },
            Some("proj_s"),
            Some(JsonValue::Int(1)),
            None,
            i as u64,
        ));
    }
    db.ingest_spans_lww(lww_batch).unwrap();
    db.flush().unwrap();

    let (tid0, sid0) = first_key.unwrap();
    let plain_dup = make_span(tid0, sid0, "mini", Some("proj_s"), None, None, 9_000);
    let plain_new = make_span(
        TraceId::new_random(),
        SpanId::new_random(),
        "gpt-4.1",
        Some("proj_s"),
        None,
        None,
        9_001,
    );
    db.ingest_spans(vec![plain_dup, plain_new]).unwrap();
    db.flush().unwrap();

    assert_eq!(scalar_count(&db, "SELECT count() FROM spans", None), 1_501);
    assert_eq!(
        scalar_count(&db, "SELECT count() FROM spans WHERE model = 'gpt-4.1'", None),
        501
    );
    assert_eq!(
        scalar_count(&db, "SELECT count() FROM spans WHERE model = 'mini'", None),
        1_000
    );
}

/// Checks tenant RLS isolation, cross-tenant same `(trace_id, span_id)` independence,
/// non-canonical `raw_span_id` disambiguation, and PeerDB alias precedence (`_version` malformed
/// string must override `_peerdb_version`).
#[test]
fn mixed_lww_count_preserves_rls_raw_ids_and_peerdb_precedence() {
    let tmp = TempDir::new("correctness");
    let db = TrajectDb::open(base_cfg(tmp.path(), 128 * 1024)).unwrap();

    db.query("CREATE ROLE role_alpha API_KEY 'key_alpha_lwwcnt'")
        .unwrap();
    db.query("GRANT SELECT ON spans TO role_alpha").unwrap();
    db.query("CREATE POLICY pol_alpha ON spans FOR role_alpha USING project_id = 'alpha'")
        .unwrap();

    let shared_tid = TraceId::new_random();
    let shared_sid = SpanId::new_random();

    // Alpha v1 live; Beta v2 tombstone on the exact same (trace_id, span_id).
    let alpha_live = make_span(
        shared_tid,
        shared_sid,
        "gpt-4.1",
        Some("alpha"),
        Some(JsonValue::Int(1)),
        None,
        1,
    );
    let beta_tomb = make_span(
        shared_tid,
        shared_sid,
        "gpt-4.1",
        Some("beta"),
        Some(JsonValue::Int(2)),
        Some(JsonValue::Bool(true)),
        2,
    );

    // Two spans sharing identical compact `(trace_id, span_id)` bytes but distinct raw span IDs.
    let raw_tid = TraceId::new_random();
    let raw_sid = SpanId::new_random();
    let mut raw_a = make_span(
        raw_tid,
        raw_sid,
        "gpt-4.1",
        Some("alpha"),
        Some(JsonValue::Int(1)),
        None,
        3,
    );
    raw_a
        .attributes
        .insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String("ext-span-A".into()));
    let mut raw_b = make_span(
        raw_tid,
        raw_sid,
        "gpt-4.1",
        Some("alpha"),
        Some(JsonValue::Int(1)),
        None,
        4,
    );
    raw_b
        .attributes
        .insert(ATTR_RAW_SPAN_ID.into(), JsonValue::String("ext-span-B".into()));

    // Native malformed `_version: "bad"` overrides `_peerdb_version: 5` -> effective version 0.
    let peer_tid = TraceId::new_random();
    let peer_sid = SpanId::new_random();
    let mut peer_overridden = make_span(
        peer_tid,
        peer_sid,
        "old-model",
        Some("alpha"),
        Some(JsonValue::String("bad".into())),
        None,
        5,
    );
    peer_overridden
        .attributes
        .insert("_peerdb_version".into(), JsonValue::Int(5));

    db.ingest_spans_lww(vec![alpha_live, beta_tomb, raw_a, raw_b, peer_overridden])
        .unwrap();
    db.flush().unwrap();

    // Unreconciled plain write turns `lww_unreconciled` on.
    // A version-1 live span for `peer_tid/peer_sid` must beat `peer_overridden` (effective v0).
    let peer_winner = make_span(
        peer_tid,
        peer_sid,
        "new-model",
        Some("alpha"),
        Some(JsonValue::Int(1)),
        None,
        6,
    );
    let beta_plain = make_span(
        TraceId::new_random(),
        SpanId::new_random(),
        "gpt-4.1",
        Some("beta"),
        None,
        None,
        7,
    );
    db.ingest_spans(vec![peer_winner, beta_plain]).unwrap();
    db.flush().unwrap();

    // Total live: alpha_live (1) + raw_a (1) + raw_b (1) + peer_winner (1) + beta_plain (1) = 5.
    assert_eq!(scalar_count(&db, "SELECT count() FROM spans", None), 5);
    // Alpha-visible live: alpha_live + raw_a + raw_b + peer_winner = 4.
    assert_eq!(
        scalar_count(&db, "SELECT count() FROM spans", Some("role_alpha")),
        4
    );
    assert_eq!(
        scalar_count(
            &db,
            "SELECT count() FROM spans WHERE model = 'gpt-4.1'",
            Some("role_alpha"),
        ),
        3
    );
    assert_eq!(
        scalar_count(
            &db,
            "SELECT count() FROM spans WHERE model = 'old-model'",
            Some("role_alpha"),
        ),
        0
    );
    assert_eq!(
        scalar_count(
            &db,
            "SELECT count() FROM spans WHERE model = 'new-model'",
            Some("role_alpha"),
        ),
        1
    );
}

/// Ensures an impossibly small `max_query_memory_bytes = 1` cap is still strictly enforced.
#[test]
fn mixed_lww_count_still_enforces_one_byte_budget() {
    let tmp = TempDir::new("one_byte");
    {
        let db = TrajectDb::open(base_cfg(tmp.path(), 256 * 1024)).unwrap();
        let tid = TraceId::new_random();
        let sid = SpanId::new_random();
        db.ingest_spans_lww(vec![make_span(
            tid,
            sid,
            "gpt-4.1",
            Some("proj"),
            Some(JsonValue::Int(1)),
            None,
            1,
        )])
        .unwrap();
        db.flush().unwrap();
        db.ingest_spans(vec![make_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "gpt-4.1",
            Some("proj"),
            None,
            None,
            2,
        )])
        .unwrap();
        db.flush().unwrap();
    }

    let db = TrajectDb::open(base_cfg(tmp.path(), 1)).unwrap();
    let err = db
        .query("SELECT count() FROM spans")
        .expect_err("1-byte budget must still fail");
    assert!(
        err.to_string().contains("max_query_memory_bytes"),
        "unexpected error: {err}"
    );
}

#[allow(clippy::too_many_arguments)]
fn make_rich_span(
    tid: TraceId,
    sid: SpanId,
    model: &str,
    status: SpanStatus,
    cost_usd: f64,
    input_tokens: u64,
    output_tokens: u64,
    project_id: Option<&str>,
    version: Option<JsonValue>,
    deleted: Option<JsonValue>,
    ts_offset: u64,
) -> Span {
    let mut sp = make_span(tid, sid, model, project_id, version, deleted, ts_offset);
    sp.status = status;
    sp.cost_usd = cost_usd;
    sp.input_tokens = input_tokens;
    sp.output_tokens = output_tokens;
    sp
}

fn as_f64(v: &JsonValue) -> f64 {
    match v {
        JsonValue::Float(f) => *f,
        JsonValue::Int(i) => *i as f64,
        other => panic!("expected numeric JsonValue, got {other:?}"),
    }
}

fn assert_rows_close(actual: &[Vec<JsonValue>], expected: &[Vec<JsonValue>], ctx: &str) {
    assert_eq!(actual.len(), expected.len(), "row count mismatch for {ctx}");
    for (ri, (a_row, e_row)) in actual.iter().zip(expected.iter()).enumerate() {
        assert_eq!(a_row.len(), e_row.len(), "col count mismatch row {ri} ({ctx})");
        for (ci, (a, e)) in a_row.iter().zip(e_row.iter()).enumerate() {
            match (a, e) {
                (JsonValue::Float(af), JsonValue::Float(ef)) => {
                    assert!(
                        (af - ef).abs() <= 1e-6 * af.abs().max(ef.abs()).max(1.0),
                        "float mismatch at ({ri},{ci}) for {ctx}: actual={af}, expected={ef}"
                    );
                }
                _ => assert_eq!(a, e, "cell mismatch at ({ri},{ci}) for {ctx}"),
            }
        }
    }
}

/// Verifies that every shadow-diff verification query (`COUNT(*)`, `COUNT(*) WHERE status = 'ERROR'`,
/// `COUNT(DISTINCT trace_id)`, `GROUP BY model` with `COUNT(*)/SUM(cost_usd)/SUM(input_tokens)/
/// SUM(output_tokens) ORDER BY model ASC`, and point lookups `WHERE span_id = '...'`) succeeds
/// under a tight `256 KiB` budget on a mixed LWW + plain store, survives restart without
/// `OPTIMIZE TABLE spans FINAL`, and matches the full-span LWW reference path exactly.
#[test]
fn mixed_lww_shadow_diff_queries_stay_under_tight_budget_and_match_full_path() {
    let tmp = TempDir::new("shadow_diff");
    let tight_budget = 256 * 1024;

    let mut trace_ids: Vec<TraceId> = (0..500).map(|_| TraceId::new_random()).collect();
    let mut keys: Vec<(TraceId, SpanId)> = Vec::with_capacity(2_000);

    // Track expected winning span properties for point lookups.
    let updated_key: (TraceId, SpanId);
    let tombstoned_single_span_tid = TraceId::new_random();
    let tombstoned_single_span_sid = SpanId::new_random();

    {
        let db = TrajectDb::open(base_cfg(tmp.path(), tight_budget)).unwrap();
        let mut lww_batch = Vec::with_capacity(2_001);
        for i in 0..2_000usize {
            let tid = trace_ids[i % 500];
            let sid = SpanId::new_random();
            keys.push((tid, sid));
            let model = match i % 3 {
                0 => "gpt-4.1",
                1 => "claude-3-5-sonnet",
                _ => "mini",
            };
            let status = if i % 10 == 0 {
                SpanStatus::Error
            } else {
                SpanStatus::Ok
            };
            lww_batch.push(make_rich_span(
                tid,
                sid,
                model,
                status,
                0.01 * ((i % 7) + 1) as f64,
                100 + (i as u64 % 50),
                200 + (i as u64 % 40),
                Some("proj_sd"),
                Some(JsonValue::Int(1)),
                None,
                i as u64,
            ));
        }
        // Single-span trace that will be completely tombstoned -> must disappear from distinct traces.
        lww_batch.push(make_rich_span(
            tombstoned_single_span_tid,
            tombstoned_single_span_sid,
            "gpt-4.1",
            SpanStatus::Error,
            1.25,
            999,
            888,
            Some("proj_sd"),
            Some(JsonValue::Int(1)),
            None,
            5_000,
        ));
        db.ingest_spans_lww(lww_batch).unwrap();
        db.flush().unwrap();

        updated_key = keys[0];

        // Plain/mixed batch that turns `lww_unreconciled` on:
        // 1) New plain span on a brand-new trace.
        let new_plain_tid = TraceId::new_random();
        trace_ids.push(new_plain_tid);
        let new_plain = make_rich_span(
            new_plain_tid,
            SpanId::new_random(),
            "mini",
            SpanStatus::Error,
            0.5,
            300,
            400,
            Some("proj_sd"),
            None,
            None,
            10_000,
        );
        // 2) Stale plain duplicate of keys[1] with wildly different cost/tokens/model (must lose to v1).
        let stale_dup = make_rich_span(
            keys[1].0,
            keys[1].1,
            "stale-model",
            SpanStatus::Error,
            9999.0,
            999_999,
            999_999,
            Some("proj_sd"),
            None,
            None,
            10_001,
        );
        // 3) Higher-version v2 update on keys[0]: switches model from "gpt-4.1" to "mini",
        //    status Ok->Error, and changes cost/tokens.
        let update_v2 = make_rich_span(
            updated_key.0,
            updated_key.1,
            "mini",
            SpanStatus::Error,
            2.5,
            500,
            600,
            Some("proj_sd"),
            Some(JsonValue::Int(2)),
            None,
            10_002,
        );
        // 4) Higher-version v2 tombstone removing the single-span trace completely.
        let tomb_v2 = make_rich_span(
            tombstoned_single_span_tid,
            tombstoned_single_span_sid,
            "gpt-4.1",
            SpanStatus::Error,
            1.25,
            999,
            888,
            Some("proj_sd"),
            Some(JsonValue::Int(2)),
            Some(JsonValue::Bool(true)),
            10_003,
        );

        db.ingest_spans(vec![new_plain, stale_dup, update_v2, tomb_v2])
            .unwrap();
        assert!(tmp.path().join("lww_unreconciled").exists());

        // Also test un-flushed memtable update + tombstone before flush.
        let mem_update = make_rich_span(
            keys[2].0,
            keys[2].1,
            "gpt-4.1",
            SpanStatus::Ok,
            3.25,
            700,
            800,
            Some("proj_sd"),
            Some(JsonValue::Int(2)),
            None,
            10_004,
        );
        db.ingest_spans(vec![mem_update]).unwrap();
        // Run shadow-diff queries with live memtable before flushing.
        assert_eq!(
            scalar_count(&db, "SELECT COUNT(*) AS total_rows FROM spans", None),
            2_001
        );
        assert_eq!(
            scalar_count(
                &db,
                "SELECT COUNT(DISTINCT trace_id) AS distinct_traces FROM spans",
                None
            ),
            501
        );
        db.flush().unwrap();
    }

    let shadow_queries = [
        "SELECT COUNT(*) AS total_rows FROM spans",
        "SELECT COUNT(*) AS error_count FROM spans WHERE status = 'ERROR'",
        "SELECT COUNT(DISTINCT trace_id) AS distinct_traces FROM spans",
        "SELECT COUNT(DISTINCT trace_id) AS err_traces FROM spans WHERE status = 'ERROR'",
        "SELECT model, COUNT(*) AS cnt, SUM(cost_usd) AS total_cost, \
         SUM(input_tokens) AS total_input_tokens, SUM(output_tokens) AS total_output_tokens \
         FROM spans GROUP BY model ORDER BY model ASC",
        "SELECT model, COUNT(*) AS cnt, COUNT(DISTINCT trace_id) AS traces, \
         SUM(cost_usd) AS total_cost, AVG(cost_usd) AS avg_cost, \
         MIN(input_tokens) AS min_in, MAX(output_tokens) AS max_out \
         FROM spans GROUP BY model ORDER BY model DESC",
        "SELECT COUNT(*) AS cnt, COUNT(DISTINCT trace_id) AS traces, \
         SUM(cost_usd) AS total_cost, SUM(input_tokens) AS total_in \
         FROM spans WHERE model = 'nonexistent'",
        "SELECT model, COUNT(*) AS cnt FROM spans WHERE model = 'nonexistent' GROUP BY model",
    ];

    let updated_sid_hex = updated_key.1.to_hex();
    let tomb_sid_hex = tombstoned_single_span_sid.to_hex();
    let point_live_sql = format!(
        "SELECT span_id, trace_id, model, status, cost_usd, input_tokens, output_tokens \
         FROM spans WHERE span_id = '{updated_sid_hex}'"
    );
    let point_tomb_sql = format!(
        "SELECT span_id, trace_id, model, status, cost_usd, input_tokens, output_tokens \
         FROM spans WHERE span_id = '{tomb_sid_hex}'"
    );

    // Reopen under tight 256 KiB budget WITHOUT OPTIMIZE TABLE spans FINAL.
    let tight_results: Vec<Vec<Vec<JsonValue>>>;
    {
        let db = TrajectDb::open(base_cfg(tmp.path(), tight_budget)).unwrap();
        assert!(tmp.path().join("lww_unreconciled").exists());

        let mut results = Vec::with_capacity(shadow_queries.len());
        for sql in &shadow_queries {
            let res = db
                .query(sql)
                .unwrap_or_else(|e| panic!("tight-budget query failed for `{sql}`: {e}"));
            results.push(res.rows);
        }
        tight_results = results;

        // Point lookups under tight budget must also succeed and reflect LWW winners/tombstones.
        let live_res = db
            .query(&point_live_sql)
            .expect("point lookup for live updated span must succeed under tight budget");
        assert_eq!(live_res.rows.len(), 1);
        assert_eq!(live_res.rows[0][0], JsonValue::String(updated_sid_hex.clone()));
        assert_eq!(live_res.rows[0][2], JsonValue::String("mini".into()));
        assert_eq!(live_res.rows[0][3], JsonValue::String("ERROR".into()));
        assert!((as_f64(&live_res.rows[0][4]) - 2.5).abs() < 1e-9);
        assert_eq!(live_res.rows[0][5], JsonValue::Int(500));
        assert_eq!(live_res.rows[0][6], JsonValue::Int(600));

        let tomb_res = db
            .query(&point_tomb_sql)
            .expect("point lookup for tombstoned span must succeed under tight budget");
        assert!(tomb_res.rows.is_empty(), "tombstoned span must not be returned");
    }

    // Compare every result against the reference full-span LWW path (via replicated apply with
    // a generous 64 MiB budget so it exercises the base unfiltered LWW evaluator).
    {
        let db = TrajectDb::open(base_cfg(tmp.path(), 64 * 1024 * 1024)).unwrap();
        for (sql, tight_rows) in shadow_queries.iter().zip(tight_results.iter()) {
            let ref_res = db
                .query_as_role_replicated_apply(sql, None)
                .unwrap_or_else(|e| panic!("reference query failed for `{sql}`: {e}"));
            assert_rows_close(tight_rows, &ref_res.rows, sql);
        }
    }
}

/// Forces multi-pass radix splitting under an ultra-tight `32 KiB` query budget for both
/// `COUNT(DISTINCT trace_id)` and `GROUP BY model` with `COUNT(*)/SUM(...)`.
#[test]
fn mixed_lww_shadow_diff_splits_partitions_under_ultra_tight_budget() {
    let tmp = TempDir::new("shadow_diff_split");
    let tight_budget = 32 * 1024;
    let trace_ids: Vec<TraceId> = (0..300).map(|_| TraceId::new_random()).collect();

    {
        let db = TrajectDb::open(base_cfg(tmp.path(), 64 * 1024 * 1024)).unwrap();
        let mut lww_batch = Vec::with_capacity(1_500);
        let mut first_key = None;
        for i in 0..1_500usize {
            let tid = trace_ids[i % 300];
            let sid = SpanId::new_random();
            if i == 0 {
                first_key = Some((tid, sid));
            }
            let model = if i % 3 == 0 { "gpt-4.1" } else { "mini" };
            lww_batch.push(make_rich_span(
                tid,
                sid,
                model,
                SpanStatus::Ok,
                0.25,
                10,
                20,
                Some("proj_sp"),
                Some(JsonValue::Int(1)),
                None,
                i as u64,
            ));
        }
        db.ingest_spans_lww(lww_batch).unwrap();
        db.flush().unwrap();

        let (tid0, sid0) = first_key.unwrap();
        // Stale plain duplicate + brand-new plain span on a new trace.
        let dup = make_rich_span(
            tid0,
            sid0,
            "mini",
            SpanStatus::Error,
            999.0,
            999,
            999,
            Some("proj_sp"),
            None,
            None,
            5_000,
        );
        let fresh = make_rich_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "gpt-4.1",
            SpanStatus::Ok,
            1.0,
            100,
            200,
            Some("proj_sp"),
            None,
            None,
            5_001,
        );
        db.ingest_spans(vec![dup, fresh]).unwrap();
        db.flush().unwrap();
    }

    let db = TrajectDb::open(base_cfg(tmp.path(), tight_budget)).unwrap();
    assert_eq!(
        scalar_count(
            &db,
            "SELECT COUNT(DISTINCT trace_id) AS distinct_traces FROM spans",
            None
        ),
        301
    );

    let grouped = db
        .query(
            "SELECT model, COUNT(*) AS cnt, COUNT(DISTINCT trace_id) AS traces, \
             SUM(cost_usd) AS total_cost, SUM(input_tokens) AS total_in, \
             SUM(output_tokens) AS total_out \
             FROM spans GROUP BY model ORDER BY model ASC",
        )
        .expect("grouped shadow-diff query must split cleanly under 32 KiB budget");
    assert_eq!(grouped.rows.len(), 2);
    // "gpt-4.1": 500 LWW + 1 fresh = 501 rows across 100 + 1 = 101 traces.
    assert_eq!(grouped.rows[0][0], JsonValue::String("gpt-4.1".into()));
    assert_eq!(grouped.rows[0][1], JsonValue::Int(501));
    assert_eq!(grouped.rows[0][2], JsonValue::Int(101));
    assert!((as_f64(&grouped.rows[0][3]) - (500.0 * 0.25 + 1.0)).abs() < 1e-6);
    assert_eq!(grouped.rows[0][4], JsonValue::Int(500 * 10 + 100));
    assert_eq!(grouped.rows[0][5], JsonValue::Int(500 * 20 + 200));

    // "mini": 1,000 LWW rows across 200 traces (i%3 != 0 mod 300).
    assert_eq!(grouped.rows[1][0], JsonValue::String("mini".into()));
    assert_eq!(grouped.rows[1][1], JsonValue::Int(1_000));
    assert_eq!(grouped.rows[1][2], JsonValue::Int(200));
    assert!((as_f64(&grouped.rows[1][3]) - (1_000.0 * 0.25)).abs() < 1e-6);
    assert_eq!(grouped.rows[1][4], JsonValue::Int(1_000 * 10));
    assert_eq!(grouped.rows[1][5], JsonValue::Int(1_000 * 20));
}

/// Ensures replicated apply (`query_as_role_replicated_apply`) stays on the base full-span LWW
/// path so memory charges and `ResourceExhausted` outcomes remain identical across voters during
/// rolling upgrades, while normal queries use the bounded-memory columnar path.
#[test]
fn mixed_lww_fast_agg_bypasses_during_replicated_apply() {
    let tmp = TempDir::new("replicated_apply_gate");
    let tight_budget = 256 * 1024;
    let mut sample_sid_hex = String::new();

    {
        let db = TrajectDb::open(base_cfg(tmp.path(), tight_budget)).unwrap();
        let mut lww_batch = Vec::with_capacity(2_000);
        for i in 0..2_000usize {
            let tid = TraceId::new_random();
            let sid = SpanId::new_random();
            if i == 0 {
                sample_sid_hex = sid.to_hex();
            }
            lww_batch.push(make_rich_span(
                tid,
                sid,
                if i % 2 == 0 { "gpt-4.1" } else { "mini" },
                SpanStatus::Ok,
                0.1,
                10,
                20,
                Some("proj_ra"),
                Some(JsonValue::Int(1)),
                None,
                i as u64,
            ));
        }
        db.ingest_spans_lww(lww_batch).unwrap();
        db.flush().unwrap();

        let plain = make_rich_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "gpt-4.1",
            SpanStatus::Ok,
            0.1,
            10,
            20,
            Some("proj_ra"),
            None,
            None,
            10_000,
        );
        db.ingest_spans(vec![plain]).unwrap();
        db.flush().unwrap();

        let gated_queries = [
            "SELECT count() FROM spans".to_string(),
            "SELECT COUNT(DISTINCT trace_id) FROM spans".to_string(),
            "SELECT model, COUNT(*), SUM(cost_usd), SUM(input_tokens), SUM(output_tokens) \
             FROM spans GROUP BY model ORDER BY model ASC"
                .to_string(),
            format!("SELECT span_id, model FROM spans WHERE span_id = '{sample_sid_hex}'"),
        ];

        for sql in &gated_queries {
            // Direct query succeeds via bounded-memory path under tight budget.
            db.query(sql)
                .unwrap_or_else(|e| panic!("direct query must succeed for `{sql}`: {e}"));

            // Replicated apply must stay on base unfiltered full-span LWW path and fail at 256 KiB.
            let err = db
                .query_as_role_replicated_apply(sql, None)
                .expect_err(&format!(
                    "replicated apply must stay on base LWW path and hit budget for `{sql}`"
                ));
            assert!(
                err.to_string().contains("max_query_memory_bytes"),
                "unexpected error under replicated apply for `{sql}`: {err}"
            );
        }
    }

    // Under a generous budget, replicated apply and direct queries return identical results.
    let db = TrajectDb::open(base_cfg(tmp.path(), 64 * 1024 * 1024)).unwrap();
    let grouped_sql = "SELECT model, COUNT(*), SUM(cost_usd), SUM(input_tokens), SUM(output_tokens) \
                       FROM spans GROUP BY model ORDER BY model ASC";
    let direct = db.query(grouped_sql).unwrap();
    let applied = db.query_as_role_replicated_apply(grouped_sql, None).unwrap();
    assert_rows_close(&direct.rows, &applied.rows, "direct vs replicated apply");
}
