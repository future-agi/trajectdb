//! End-to-end SQL and PGwire hardening tests:
//! 1. Unversioned span rewrites (same `(trace_id, span_id)` re-sent without `_version`) reconcile
//!    consistently across point lookup, scan, aggregate, filter, LIKE, MATCHES/SEARCH_TEXT, and BM25.
//! 2. PGwire `Describe('P')` never executes bound DML, DDL, `DROP INDEX`, `PURGE TRACE`, or
//!    `DELETE USER` without an explicit `Execute` message.
//! 3. Malformed timestamp, date, and interval strings are rejected in SQL casts, PGwire typed
//!    parameter binds, and `INSERT` into temporal columns so malformed text is never returned
//!    under temporal OIDs or stored to break typed reads.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::Duration;

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgWireConfig};
use trajectdb::{DbConfig, TrajectDb};

const BASE_NS: u64 = 1_781_500_000_000_000_000;

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_sql_pgwire_hardening_{tag}_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn test_cfg(dir: &Path) -> DbConfig {
    let mut cfg = DbConfig::new(dir);
    cfg.auto_sketch_embeddings = false;
    cfg.auto_cost_estimation = false;
    cfg.async_secondary_indexing = false;
    cfg.enable_query_cache = false;
    cfg
}

// ============================================================================
// Minimal PGwire v3 wire helpers
// ============================================================================

fn pg_write_msg(stream: &mut TcpStream, tag: u8, body: &[u8]) {
    let len = (body.len() + 4) as u32;
    let mut buf = Vec::with_capacity(5 + body.len());
    buf.push(tag);
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(body);
    stream.write_all(&buf).unwrap();
}

fn pg_read_msg(stream: &mut TcpStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 5];
    stream.read_exact(&mut hdr).unwrap();
    let tag = hdr[0];
    let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
    let mut body = vec![0u8; len.saturating_sub(4)];
    if !body.is_empty() {
        stream.read_exact(&mut body).unwrap();
    }
    (tag, body)
}

fn pg_connect(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut payload = Vec::new();
    payload.extend_from_slice(&196_608u32.to_be_bytes()); // v3.0
    for (k, v) in [("user", "trajectdb"), ("database", "trajectdb")] {
        payload.extend_from_slice(k.as_bytes());
        payload.push(0);
        payload.extend_from_slice(v.as_bytes());
        payload.push(0);
    }
    payload.push(0);
    let len = (payload.len() + 4) as u32;
    let mut pkt = Vec::with_capacity(4 + payload.len());
    pkt.extend_from_slice(&len.to_be_bytes());
    pkt.extend_from_slice(&payload);
    s.write_all(&pkt).unwrap();
    s.flush().unwrap();
    loop {
        let (tag, body) = pg_read_msg(&mut s);
        match tag {
            b'Z' => break,
            b'E' => panic!("PG startup error: {}", String::from_utf8_lossy(&body)),
            _ => {}
        }
    }
    s
}

struct PgResp {
    saw_row_desc: bool,
    saw_no_data: bool,
    col_names: Vec<String>,
    rows: Vec<Vec<Option<Vec<u8>>>>,
    error_code: Option<String>,
    error_msg: Option<String>,
    ready_status: u8,
}

fn pg_parse_row_desc_names(body: &[u8]) -> Vec<String> {
    if body.len() < 2 {
        return Vec::new();
    }
    let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let Some(z) = body[pos..].iter().position(|&b| b == 0) else {
            break;
        };
        out.push(String::from_utf8_lossy(&body[pos..pos + z]).to_string());
        pos += z + 1 + 18;
        if pos > body.len() {
            break;
        }
    }
    out
}

fn pg_parse_data_row(body: &[u8]) -> Vec<Option<Vec<u8>>> {
    let n = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
    let mut pos = 2usize;
    let mut out = Vec::with_capacity(n);
    for _ in 0..n {
        let len = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if len < 0 {
            out.push(None);
        } else {
            let u = len as usize;
            out.push(Some(body[pos..pos + u].to_vec()));
            pos += u;
        }
    }
    out
}

fn pg_parse_err(body: &[u8]) -> (String, String) {
    let mut code = String::new();
    let mut msg = String::new();
    let mut pos = 0usize;
    while pos < body.len() && body[pos] != 0 {
        let field = body[pos];
        pos += 1;
        let z = body[pos..]
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(body.len() - pos);
        let val = String::from_utf8_lossy(&body[pos..pos + z]).to_string();
        pos += z + 1;
        if field == b'C' {
            code = val;
        } else if field == b'M' {
            msg = val;
        }
    }
    (code, msg)
}

fn pg_read_until_ready(stream: &mut TcpStream) -> PgResp {
    let mut resp = PgResp {
        saw_row_desc: false,
        saw_no_data: false,
        col_names: Vec::new(),
        rows: Vec::new(),
        error_code: None,
        error_msg: None,
        ready_status: b'I',
    };
    loop {
        let (tag, body) = pg_read_msg(stream);
        match tag {
            b'T' => {
                resp.saw_row_desc = true;
                resp.col_names = pg_parse_row_desc_names(&body);
            }
            b'n' => resp.saw_no_data = true,
            b'D' => resp.rows.push(pg_parse_data_row(&body)),
            b'E' => {
                let (c, m) = pg_parse_err(&body);
                resp.error_code = Some(c);
                resp.error_msg = Some(m);
            }
            b'Z' => {
                resp.ready_status = body[0];
                break;
            }
            _ => {}
        }
    }
    resp
}

fn pg_simple(stream: &mut TcpStream, sql: &str) -> PgResp {
    let mut body = sql.as_bytes().to_vec();
    body.push(0);
    pg_write_msg(stream, b'Q', &body);
    stream.flush().unwrap();
    pg_read_until_ready(stream)
}

fn pg_parse_bind_describe_portal(
    stream: &mut TcpStream,
    sql: &str,
    param_oids: &[u32],
    param_vals: &[Option<&[u8]>],
    result_fmts: &[i16],
    send_execute: bool,
) -> PgResp {
    // Parse (unnamed)
    let mut parse = Vec::new();
    parse.push(0);
    parse.extend_from_slice(sql.as_bytes());
    parse.push(0);
    parse.extend_from_slice(&(param_oids.len() as u16).to_be_bytes());
    for &oid in param_oids {
        parse.extend_from_slice(&oid.to_be_bytes());
    }
    pg_write_msg(stream, b'P', &parse);

    // Bind (unnamed) with text parameter format (0)
    let mut bind = Vec::new();
    bind.push(0); // portal
    bind.push(0); // stmt
    bind.extend_from_slice(&(param_vals.len() as u16).to_be_bytes());
    for _ in param_vals {
        bind.extend_from_slice(&0i16.to_be_bytes());
    }
    bind.extend_from_slice(&(param_vals.len() as u16).to_be_bytes());
    for val in param_vals {
        match val {
            None => bind.extend_from_slice(&(-1i32).to_be_bytes()),
            Some(bytes) => {
                bind.extend_from_slice(&(bytes.len() as i32).to_be_bytes());
                bind.extend_from_slice(bytes);
            }
        }
    }
    bind.extend_from_slice(&(result_fmts.len() as u16).to_be_bytes());
    for &fmt in result_fmts {
        bind.extend_from_slice(&fmt.to_be_bytes());
    }
    pg_write_msg(stream, b'B', &bind);

    // Describe('P', "")
    pg_write_msg(stream, b'D', &[b'P', 0]);

    if send_execute {
        let mut exec = Vec::new();
        exec.push(0);
        exec.extend_from_slice(&0u32.to_be_bytes());
        pg_write_msg(stream, b'E', &exec);
    }

    // Sync
    pg_write_msg(stream, b'S', &[]);
    stream.flush().unwrap();
    pg_read_until_ready(stream)
}

/// 4. Unversioned span rewrites (same `(trace_id, span_id)` without `_version`) must reconcile
///    consistently across point lookup, scan, aggregate, filter, LIKE, MATCHES, and BM25.
#[test]
fn test_unversioned_span_rewrites_reconcile_consistently_across_all_query_shapes() {
    let dir = make_temp_dir("unversioned_rewrite");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();

    let assert_all_shapes_see_only_v2 = |db: &TrajectDb, stage: &str| {
        // Point lookup
        let pt = db
            .query(&format!(
                "SELECT model, output_text FROM spans WHERE trace_id = '{tid_hex}' AND span_id = '{sid_hex}'"
            ))
            .unwrap();
        assert_eq!(pt.rows.len(), 1, "{stage}: point lookup row count");
        assert_eq!(pt.rows[0][0], JsonValue::String("model_v2".into()), "{stage}: point lookup model");
        assert_eq!(
            pt.rows[0][1],
            JsonValue::String("betanewmarker".into()),
            "{stage}: point lookup text"
        );

        // Full scan
        let scan = db
            .query("SELECT span_id, model, output_text FROM spans")
            .unwrap();
        assert_eq!(scan.rows.len(), 1, "{stage}: full scan must see 1 reconciled row");
        assert_eq!(scan.rows[0][1], JsonValue::String("model_v2".into()), "{stage}: scan model");
        assert_eq!(
            scan.rows[0][2],
            JsonValue::String("betanewmarker".into()),
            "{stage}: scan text"
        );

        // Aggregate
        let agg = db
            .query("SELECT COUNT(*), SUM(input_tokens) FROM spans")
            .unwrap();
        assert_eq!(agg.rows.len(), 1, "{stage}: agg row count");
        assert_eq!(agg.rows[0][0], JsonValue::Int(1), "{stage}: COUNT(*) must be 1");
        assert_eq!(agg.rows[0][1], JsonValue::Int(25), "{stage}: SUM(input_tokens) must be 25");

        // Column equality filter on old value vs new value
        let old_filter = db
            .query("SELECT span_id FROM spans WHERE model = 'model_v1'")
            .unwrap();
        assert!(
            old_filter.rows.is_empty(),
            "{stage}: filter on superseded model_v1 must return 0 rows"
        );
        let new_filter = db
            .query("SELECT span_id FROM spans WHERE model = 'model_v2'")
            .unwrap();
        assert_eq!(new_filter.rows.len(), 1, "{stage}: filter on model_v2 must return 1 row");

        // LIKE on old text vs new text
        let like_old = db
            .query("SELECT span_id FROM spans WHERE output_text LIKE '%alphaoldmarker%'")
            .unwrap();
        assert!(
            like_old.rows.is_empty(),
            "{stage}: LIKE on superseded text must return 0 rows"
        );
        let like_new = db
            .query("SELECT span_id FROM spans WHERE output_text LIKE '%betanewmarker%'")
            .unwrap();
        assert_eq!(like_new.rows.len(), 1, "{stage}: LIKE on current text must return 1 row");

        // MATCHES / fulltext on old text vs new text
        let ft_old = db
            .query("SELECT span_id FROM spans WHERE MATCHES 'alphaoldmarker'")
            .unwrap();
        assert!(
            ft_old.rows.is_empty(),
            "{stage}: MATCHES on superseded text must return 0 rows"
        );
        let ft_new = db
            .query("SELECT span_id FROM spans WHERE MATCHES 'betanewmarker'")
            .unwrap();
        assert_eq!(ft_new.rows.len(), 1, "{stage}: MATCHES on current text must return 1 row");

        // BM25 on old text vs new text
        let bm25_old = db
            .query("SELECT span_id, BM25('alphaoldmarker') AS s FROM spans WHERE MATCHES 'alphaoldmarker'")
            .unwrap();
        assert!(
            bm25_old.rows.is_empty(),
            "{stage}: BM25 on superseded text must return 0 rows"
        );
        let bm25_new = db
            .query("SELECT span_id, BM25('betanewmarker') AS s FROM spans WHERE MATCHES 'betanewmarker'")
            .unwrap();
        assert_eq!(bm25_new.rows.len(), 1, "{stage}: BM25 on current text must return 1 row");
    };

    {
        let db = TrajectDb::open(test_cfg(&dir)).unwrap();
        let v1 = Span {
            trace_id: tid,
            span_id: sid,
            name: "step".into(),
            kind: SpanKind::Llm,
            start_ns: BASE_NS,
            end_ns: BASE_NS + 1_000,
            status: SpanStatus::Ok,
            model: "model_v1".into(),
            input_tokens: 10,
            output_text: "alphaoldmarker".into(),
            attributes: BTreeMap::new(),
            ..Span::default()
        };
        db.ingest_span(v1).unwrap();
        db.flush().unwrap();

        // Re-send same (trace_id, span_id) WITHOUT `_version`.
        let v2 = Span {
            trace_id: tid,
            span_id: sid,
            name: "step".into(),
            kind: SpanKind::Llm,
            start_ns: BASE_NS + 2_000,
            end_ns: BASE_NS + 3_000,
            status: SpanStatus::Ok,
            model: "model_v2".into(),
            input_tokens: 25,
            output_text: "betanewmarker".into(),
            attributes: BTreeMap::new(),
            ..Span::default()
        };
        db.ingest_span(v2).unwrap();

        // Stage 1: v1 in segment 1, v2 in memtable.
        assert_all_shapes_see_only_v2(&db, "segment+memtable");

        // Stage 2: v1 in segment 1, v2 flushed to segment 2.
        db.flush().unwrap();
        assert_all_shapes_see_only_v2(&db, "segment1+segment2");
    }

    // Stage 3: after cold restart.
    let db = TrajectDb::open(test_cfg(&dir)).unwrap();
    assert_all_shapes_see_only_v2(&db, "after_restart");
    drop(db);

    // Stage 4: simulate a v1.12.0 store with flushed unversioned duplicates and NO dedup marker.
    let _ = fs::remove_file(dir.join("lww_unreconciled"));
    let _ = fs::remove_file(dir.join("lww_reconciled"));
    let _ = fs::remove_file(dir.join("unversioned_dup_checked"));
    let db = TrajectDb::open(test_cfg(&dir)).unwrap();
    assert_all_shapes_see_only_v2(&db, "backfill_after_marker_removed");
    drop(db);

    // Stage 5: read_only open without unversioned_dup_checked must NOT scan segment rows and
    // must still deduplicate reads safely.
    let _ = fs::remove_file(dir.join("lww_unreconciled"));
    let _ = fs::remove_file(dir.join("lww_reconciled"));
    let _ = fs::remove_file(dir.join("unversioned_dup_checked"));
    let mut ro_cfg = test_cfg(&dir);
    ro_cfg.read_only = true;
    let db_ro = TrajectDb::open(ro_cfg).unwrap();
    assert_eq!(
        db_ro.open_dup_scan_rows_for_test(),
        0,
        "read_only open must never scan segment rows for unversioned duplicates"
    );
    assert_all_shapes_see_only_v2(&db_ro, "read_only_no_scan");
    drop(db_ro);

    // Stage 6: large store exceeding open-time row scan cap must decode 0 rows at open, persist
    // both markers (avoiding any startup crash loop), deduplicate on read, and do 0 scans on
    // subsequent reopens.
    struct CapGuard(PathBuf);
    impl Drop for CapGuard {
        fn drop(&mut self) {
            trajectdb::engine::set_open_dup_scan_cap_for_test(&self.0, None);
        }
    }
    trajectdb::engine::set_open_dup_scan_cap_for_test(&dir, Some(1));
    let _cap_guard = CapGuard(dir.clone());
    let db_capped = TrajectDb::open(test_cfg(&dir)).unwrap();
    assert_eq!(
        db_capped.open_dup_scan_rows_for_test(),
        0,
        "open above row scan cap must skip decoding rows"
    );
    assert!(dir.join("lww_unreconciled").exists());
    assert!(dir.join("unversioned_dup_checked").exists());
    assert_all_shapes_see_only_v2(&db_capped, "over_cap_conservative_dedup");
    drop(db_capped);
    drop(_cap_guard);

    // Reopen after marker persistence performs 0 scans.
    let db_reopen = TrajectDb::open(test_cfg(&dir)).unwrap();
    assert_eq!(db_reopen.open_dup_scan_rows_for_test(), 0);
    assert_all_shapes_see_only_v2(&db_reopen, "reopen_after_checked_marker");

    drop(db_reopen);

    // Stage 7: Object-store-primary clean manifests keep vectorized columnar queries on the L1
    // decoded-column buffer pool for fresh stateless pods, while publishing an unversioned rewrite
    // flips `span_dedup_needed` so both live-refreshed and fresh readers reconcile consistently.
    let s3_store_dir = dir.join("obj_store");
    let s3_writer_dir = dir.join("obj_writer");
    let s3_reader_live_dir = dir.join("obj_reader_live");
    let s3_reader_fresh_dir = dir.join("obj_reader_fresh");
    fs::create_dir_all(&s3_store_dir).unwrap();
    let obj_store: std::sync::Arc<dyn trajectdb::storage::object_store::ObjectStore> =
        std::sync::Arc::new(
            trajectdb::storage::object_store::LocalFsObjectStore::new(&s3_store_dir).unwrap(),
        );
    let prefix = "unversioned_s3_prefix";
    let mut w_cfg = test_cfg(&s3_writer_dir);
    w_cfg.cold_store = Some(std::sync::Arc::clone(&obj_store));
    w_cfg.object_store_primary = true;
    w_cfg.object_store_prefix = prefix.into();
    let writer = TrajectDb::open(w_cfg).unwrap();

    let s3_tid = TraceId::new_random();
    let s3_sid = SpanId::new_random();
    for seg_i in 0..3u64 {
        let mut batch = Vec::with_capacity(2);
        for j in 0..2u64 {
            let (t, s) = if seg_i == 0 && j == 0 {
                (s3_tid, s3_sid)
            } else {
                (TraceId::new_random(), SpanId::new_random())
            };
            batch.push(Span {
                trace_id: t,
                span_id: s,
                name: format!("clean_{seg_i}_{j}"),
                kind: SpanKind::Llm,
                start_ns: BASE_NS + (seg_i * 2 + j) * 1_000,
                end_ns: BASE_NS + (seg_i * 2 + j) * 1_000 + 500,
                status: SpanStatus::Ok,
                model: if j == 0 {
                    "clean_model_a".into()
                } else {
                    "clean_model_b".into()
                },
                input_tokens: if j == 0 { 10 } else { 20 },
                output_text: format!("clean_text_{seg_i}_{j}"),
                ..Span::default()
            });
        }
        writer.ingest_spans(batch).unwrap();
        writer.flush().unwrap();
    }
    let catalog = trajectdb::storage::compactor::ManifestCatalog::new(
        std::sync::Arc::clone(&obj_store),
        prefix,
    );
    let clean_manifest = catalog.load_latest().unwrap().unwrap();
    assert_eq!(
        clean_manifest.span_dedup_needed,
        Some(false),
        "clean object-store-primary flushes must record span_dedup_needed = Some(false)"
    );

    let mut r_live_cfg = test_cfg(&s3_reader_live_dir);
    r_live_cfg.cold_store = Some(std::sync::Arc::clone(&obj_store));
    r_live_cfg.object_store_primary = true;
    r_live_cfg.object_store_prefix = prefix.into();
    r_live_cfg.read_only = true;
    let reader_live = TrajectDb::open(r_live_cfg).unwrap();

    let agg_sql =
        "SELECT model, COUNT(*), SUM(input_tokens) FROM spans GROUP BY model ORDER BY model";
    let r1 = reader_live.query(agg_sql).unwrap();
    assert_eq!(r1.rows.len(), 2);
    assert_eq!(r1.rows[0][0], JsonValue::String("clean_model_a".into()));
    assert_eq!(r1.rows[0][1], JsonValue::Int(3));
    assert_eq!(r1.rows[0][2].as_f64(), Some(30.0));
    assert_eq!(r1.rows[1][0], JsonValue::String("clean_model_b".into()));
    assert_eq!(r1.rows[1][1], JsonValue::Int(3));
    assert_eq!(r1.rows[1][2].as_f64(), Some(60.0));
    let (col_hits_before, _, _) = trajectdb::storage::columnar_seg::column_cache_stats();
    let r2 = reader_live.query(agg_sql).unwrap();
    assert_eq!(r2.rows, r1.rows);
    let (col_hits_after, _, _) = trajectdb::storage::columnar_seg::column_cache_stats();
    assert!(
        col_hits_after > col_hits_before,
        "clean stateless reader must serve repeated vectorized queries from the L1 column cache"
    );

    // Publish an unversioned rewrite of (s3_tid, s3_sid) and flush to object storage.
    writer
        .ingest_span(Span {
            trace_id: s3_tid,
            span_id: s3_sid,
            name: "rewritten_0".into(),
            kind: SpanKind::Llm,
            start_ns: BASE_NS + 10_000,
            end_ns: BASE_NS + 10_500,
            status: SpanStatus::Ok,
            model: "rewritten_model".into(),
            input_tokens: 40,
            output_text: "rewritten_text_0".into(),
            ..Span::default()
        })
        .unwrap();
    writer.flush().unwrap();
    let dirty_manifest = catalog.load_latest().unwrap().unwrap();
    assert_eq!(
        dirty_manifest.span_dedup_needed,
        Some(true),
        "unversioned rewrite flush must record span_dedup_needed = Some(true)"
    );

    // Live-refreshed reader reconciles the unversioned rewrite (6 total spans, 30-10+40+60 = 120 tokens).
    let _ = reader_live.refresh_object_store_manifest().unwrap();
    let live_agg = reader_live
        .query("SELECT COUNT(*), SUM(input_tokens) FROM spans")
        .unwrap();
    assert_eq!(live_agg.rows[0][0], JsonValue::Int(6));
    assert_eq!(live_agg.rows[0][1].as_f64(), Some(120.0));

    // Brand-new reader booting from the updated manifest also reconciles consistently.
    let mut r_fresh_cfg = test_cfg(&s3_reader_fresh_dir);
    r_fresh_cfg.cold_store = Some(std::sync::Arc::clone(&obj_store));
    r_fresh_cfg.object_store_primary = true;
    r_fresh_cfg.object_store_prefix = prefix.into();
    let reader_fresh = TrajectDb::open(r_fresh_cfg).unwrap();
    let fresh_agg = reader_fresh
        .query("SELECT COUNT(*), SUM(input_tokens) FROM spans")
        .unwrap();
    assert_eq!(fresh_agg.rows[0][0], JsonValue::Int(6));
    assert_eq!(fresh_agg.rows[0][1].as_f64(), Some(120.0));

    drop(reader_fresh);
    drop(reader_live);
    drop(writer);
    let _ = fs::remove_dir_all(&dir);
}

/// 6. PGwire `Describe('P')` must NEVER execute bound DML, DDL, `DROP INDEX`, `PURGE TRACE`,
///    or `DELETE USER` statements when no `Execute` message is sent.
#[test]
fn test_pgwire_describe_portal_never_executes_dml_ddl_or_purge_without_execute() {
    let dir = make_temp_dir("pgwire_describe_p");
    let db = TrajectDb::open(test_cfg(&dir)).unwrap();
    let keep_tid = TraceId::new_random();
    let keep_sid = SpanId::new_random();

    db.query("CREATE TABLE t_desc (id Int64, label String) ENGINE = MergeTree ORDER BY id")
        .unwrap();
    db.query("INSERT INTO t_desc VALUES (1, 'keep')").unwrap();
    db.query("CREATE TABLE u_idx (id INT PRIMARY KEY, v TEXT)")
        .unwrap();
    db.query("CREATE INDEX idx_u_v ON u_idx (v)").unwrap();
    db.ingest_span(Span {
        trace_id: keep_tid,
        span_id: keep_sid,
        name: "keep_span".into(),
        kind: SpanKind::Llm,
        start_ns: BASE_NS,
        end_ns: BASE_NS + 1_000,
        status: SpanStatus::Ok,
        user_id: "u_keep_user".into(),
        output_text: "must survive Describe('P')".into(),
        ..Span::default()
    })
    .unwrap();
    db.flush().unwrap();

    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&pg.addr);

    // Every mutating statement sent with Parse + Bind + Describe('P') + Sync (NO Execute!)
    // must return NoData ('n') without modifying any database state.
    type DescribeCase = (String, Vec<u32>, Vec<Option<Vec<u8>>>);
    let cases: Vec<DescribeCase> = vec![
        (
            "INSERT INTO t_desc VALUES ($1, $2)".into(),
            vec![20, 25],
            vec![Some(b"2".to_vec()), Some(b"ghost".to_vec())],
        ),
        (
            "DELETE FROM t_desc WHERE id = $1".into(),
            vec![20],
            vec![Some(b"1".to_vec())],
        ),
        ("DROP TABLE t_desc".into(), vec![], vec![]),
        ("DROP INDEX idx_u_v".into(), vec![], vec![]),
        (
            format!("PURGE TRACE '{}'", keep_tid.to_hex()),
            vec![],
            vec![],
        ),
        ("DELETE USER 'u_keep_user'".into(), vec![], vec![]),
    ];

    for (sql, oids, vals) in &cases {
        let val_refs: Vec<Option<&[u8]>> = vals.iter().map(|o| o.as_deref()).collect();
        let resp = pg_parse_bind_describe_portal(&mut s, sql, oids, &val_refs, &[], false);
        assert_eq!(
            resp.error_code, None,
            "Describe('P') on '{sql}' should not error, got: {:?}",
            resp.error_msg
        );
        assert!(
            !resp.saw_row_desc,
            "Describe('P') on non-row statement '{sql}' must not return RowDescription ('T')"
        );
        assert!(
            resp.saw_no_data,
            "Describe('P') on non-row statement '{sql}' must return NoData ('n')"
        );
        assert_eq!(resp.ready_status, b'I');
    }

    // Verify NOTHING mutated!
    let rows = db.query("SELECT id, label FROM t_desc ORDER BY id").unwrap();
    assert_eq!(
        rows.rows.len(),
        1,
        "t_desc must still have only original row (1, 'keep'), got: {:?}",
        rows.rows
    );
    assert_eq!(rows.rows[0][0], JsonValue::Int(1));
    assert_eq!(rows.rows[0][1], JsonValue::String("keep".into()));

    let spans = db.get_trace_spans_hydrated(&keep_tid).unwrap();
    assert_eq!(
        spans.len(),
        1,
        "span must NOT have been purged by Describe('P') on PURGE TRACE / DELETE USER"
    );

    // Now verify that sending Execute AFTER Describe('P') DOES execute the bound INSERT once!
    let exec_resp = pg_parse_bind_describe_portal(
        &mut s,
        "INSERT INTO t_desc VALUES ($1, $2)",
        &[20, 25],
        &[Some(b"2"), Some(b"real")],
        &[],
        true,
    );
    assert_eq!(exec_resp.error_code, None, "Execute after Describe('P') must succeed");
    let rows_after = db.query("SELECT id, label FROM t_desc ORDER BY id").unwrap();
    assert_eq!(rows_after.rows.len(), 2);
    assert_eq!(rows_after.rows[1][1], JsonValue::String("real".into()));

    drop(s);
    pg.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// 7. Malformed timestamp, date, and interval strings must be rejected in SQL casts, PGwire
///    parameter binds, and `INSERT` into temporal columns (both MergeTree and relational tables).
#[test]
fn test_malformed_temporal_strings_rejected_in_casts_pgwire_binds_and_inserts() {
    let dir = make_temp_dir("temporal_validation");
    let db = TrajectDb::open(test_cfg(&dir)).unwrap();
    let pg = spawn_pgwire_server_with_config(db.clone(), PgWireConfig::new("127.0.0.1:0")).unwrap();
    let mut s = pg_connect(&pg.addr);

    // Part A: Tableless SQL casts (direct SQL + PGwire Simple Query)
    let bad_casts = [
        "SELECT 'not-a-timestamp'::TIMESTAMPTZ",
        "SELECT 'not-a-timestamp'::TIMESTAMP",
        "SELECT 'not-an-interval'::INTERVAL",
        "SELECT '2024-99-99'::DATE",
        "SELECT '2024-02-30'::DATE",
        "SELECT CAST('not-a-timestamp' AS TIMESTAMPTZ)",
        "SELECT CAST('2024-99-99' AS DATE)",
        "SELECT CAST('not-an-interval' AS INTERVAL)",
        "SELECT DATE '2024-99-99'",
        "SELECT TIMESTAMP 'not-a-timestamp'",
    ];
    for sql in bad_casts {
        assert!(
            db.query(sql).is_err(),
            "direct SQL must reject malformed temporal cast: {sql}"
        );
        let pg_resp = pg_simple(&mut s, sql);
        assert!(
            pg_resp.error_code.is_some(),
            "PGwire must reject malformed temporal cast '{sql}', but returned rows: {:?}",
            pg_resp.rows
        );
    }

    // Valid casts must continue to succeed cleanly.
    for sql in [
        "SELECT '2024-02-29T12:34:56Z'::TIMESTAMPTZ",
        "SELECT '2024-02-29'::DATE",
        "SELECT '1 day 2 hours'::INTERVAL",
        "SELECT CAST('2024-02-29' AS DATE)",
    ] {
        assert!(db.query(sql).is_ok(), "valid temporal cast must succeed: {sql}");
        let pg_resp = pg_simple(&mut s, sql);
        assert_eq!(
            pg_resp.error_code, None,
            "PGwire valid temporal cast '{sql}' failed: {:?}",
            pg_resp.error_msg
        );
        assert_eq!(pg_resp.rows.len(), 1);
    }

    // Part B: PGwire typed parameter binds (OID 1184 TIMESTAMPTZ, 1082 DATE, 1186 INTERVAL)
    for (oid, bad_val, label) in [
        (1184u32, b"not-a-timestamp".as_slice(), "TIMESTAMPTZ"),
        (1082u32, b"2024-99-99".as_slice(), "DATE"),
        (1186u32, b"not-an-interval".as_slice(), "INTERVAL"),
    ] {
        let resp = pg_parse_bind_describe_portal(
            &mut s,
            "SELECT $1",
            &[oid],
            &[Some(bad_val)],
            &[],
            true,
        );
        assert!(
            resp.error_code.is_some(),
            "PGwire Bind must reject malformed {label} parameter, got rows: {:?}",
            resp.rows
        );
    }

    // Valid PGwire typed binds succeed
    for (oid, ok_val, label) in [
        (1184u32, b"2024-02-29T12:34:56Z".as_slice(), "TIMESTAMPTZ"),
        (1082u32, b"2024-02-29".as_slice(), "DATE"),
        (1186u32, b"2 hours".as_slice(), "INTERVAL"),
    ] {
        let resp = pg_parse_bind_describe_portal(
            &mut s,
            "SELECT $1",
            &[oid],
            &[Some(ok_val)],
            &[],
            true,
        );
        assert_eq!(
            resp.error_code, None,
            "PGwire Bind must accept valid {label} parameter, got: {:?}",
            resp.error_msg
        );
    }

    // Part C: INSERT into custom MergeTree temporal columns & binary typed read
    db.query(
        "CREATE TABLE mt_temp (id Int64, d Date, ts DateTime64(6)) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    assert!(
        db.query("INSERT INTO mt_temp VALUES (1, '2024-99-99', '2024-01-15T10:00:00Z')")
            .is_err(),
        "INSERT must reject malformed DATE string into MergeTree Date column"
    );
    assert!(
        db.query("INSERT INTO mt_temp VALUES (2, '2024-01-15', 'not-a-timestamp')")
            .is_err(),
        "INSERT must reject malformed TIMESTAMP string into MergeTree DateTime64 column"
    );
    db.query("INSERT INTO mt_temp VALUES (3, '2024-01-15', '2024-01-15T10:00:00Z')")
        .unwrap();
    let bin_read = pg_parse_bind_describe_portal(
        &mut s,
        "SELECT id, d, ts FROM mt_temp ORDER BY id",
        &[],
        &[],
        &[1, 1, 1],
        true,
    );
    assert_eq!(
        bin_read.error_code, None,
        "typed binary read after valid INSERT must succeed: {:?}",
        bin_read.error_msg
    );
    assert_eq!(bin_read.rows.len(), 1);

    // Part D: INSERT into PG-style relational UserTable temporal columns
    db.create_table_in(
        "default",
        "pg_temp",
        vec![
            trajectdb::storage::relations::ColumnDef {
                name: "id".into(),
                col_type: "INT".into(),
                primary_key: true,
                not_null: true,
            },
            trajectdb::storage::relations::ColumnDef {
                name: "d".into(),
                col_type: "DATE".into(),
                primary_key: false,
                not_null: false,
            },
            trajectdb::storage::relations::ColumnDef {
                name: "ts".into(),
                col_type: "TIMESTAMPTZ".into(),
                primary_key: false,
                not_null: false,
            },
            trajectdb::storage::relations::ColumnDef {
                name: "iv".into(),
                col_type: "INTERVAL".into(),
                primary_key: false,
                not_null: false,
            },
        ],
    )
    .unwrap();
    assert!(
        db.query("INSERT INTO pg_temp VALUES (1, '2024-99-99', '2024-01-15T10:00:00Z', '1 day')")
            .is_err(),
        "INSERT must reject malformed DATE string into relational table"
    );
    assert!(
        db.query("INSERT INTO pg_temp VALUES (2, '2024-01-15', 'not-a-timestamp', '1 day')")
            .is_err(),
        "INSERT must reject malformed TIMESTAMPTZ string into relational table"
    );
    assert!(
        db.query(
            "INSERT INTO pg_temp VALUES (3, '2024-01-15', '2024-01-15T10:00:00Z', 'not-an-interval')"
        )
        .is_err(),
        "INSERT must reject malformed INTERVAL string into relational table"
    );
    db.query("INSERT INTO pg_temp VALUES (4, '2024-01-15', '2024-01-15T10:00:00Z', '1 day')")
        .unwrap();
    let pg_rows = db.query("SELECT id FROM pg_temp").unwrap();
    assert_eq!(pg_rows.rows.len(), 1);
    assert_eq!(pg_rows.rows[0][0], JsonValue::Int(4));

    // Check SQLSTATE 22008 for out-of-range fields and 22007 for WHERE malformed literal.
    for sql in [
        "SELECT '2024-99-99'::DATE",
        "SELECT '2024-01-15 25:00:00'::TIMESTAMPTZ",
    ] {
        let pg_resp = pg_simple(&mut s, sql);
        assert_eq!(
            pg_resp.error_code.as_deref(),
            Some("22008"),
            "expected SQLSTATE 22008 for '{sql}', got: {:?} {:?}",
            pg_resp.error_code,
            pg_resp.error_msg
        );
    }

    // Valid PG/CH wide-range, shorthand, special-value, and ClickHouse unix-epoch inputs.
    for sql in [
        "SELECT '0001-01-01'::DATE",
        "SELECT '1500-01-01'::DATE",
        "SELECT '2300-01-01'::DATE",
        "SELECT '9999-12-31'::DATE",
        "SELECT '2300-01-01 00:00:00+00'::TIMESTAMPTZ",
        "SELECT '2024-01-15 10:00'::TIMESTAMPTZ",
        "SELECT 'infinity'::TIMESTAMPTZ",
        "SELECT 'epoch'::TIMESTAMPTZ",
        "SELECT 'now'::TIMESTAMPTZ",
        "SELECT 'today'::DATE",
        "SELECT 'tomorrow'::DATE",
        "SELECT 'yesterday'::DATE",
        "SELECT 'allballs'::TIMESTAMPTZ",
        "SELECT DATE 'today'",
        "SELECT '20240115'::DATE",
        "SELECT '2024-01-15 10:00:00 Europe/Paris'::TIMESTAMPTZ",
        "SELECT '1700000000'::DateTime",
    ] {
        let pg_resp = pg_simple(&mut s, sql);
        assert_eq!(
            pg_resp.error_code, None,
            "expected valid temporal SQL '{sql}' to succeed, got: {:?} {:?}",
            pg_resp.error_code, pg_resp.error_msg
        );
    }

    // Midnight 24:00 rolls over to the next calendar day when cast to DATE (matches PostgreSQL).
    assert_eq!(
        db.query("SELECT '2024-01-15 24:00'::DATE").unwrap().rows[0][0],
        JsonValue::String("2024-01-16".into())
    );
    assert_eq!(
        db.query("SELECT DATE '2024-01-15 24:00'").unwrap().rows[0][0],
        JsonValue::String("2024-01-16".into())
    );

    // ClickHouse unix-epoch strings work consistently across CAST, INSERT, and WHERE.
    assert_eq!(
        db.query("SELECT CAST('1700000000' AS DateTime)").unwrap().rows[0][0],
        JsonValue::Int(1_700_000_000)
    );
    db.query("INSERT INTO mt_temp VALUES (10, '2024-01-15', '1700000000')")
        .unwrap();
    assert!(
        db.query("SELECT count() FROM mt_temp WHERE ts >= '1700000000'")
            .is_ok()
    );

    // Exact TZif-backed named timezones: non-UTC IANA zones, historical DST, EU switch hours,
    // PG Default IST (+02:00), post-2038 POSIX TZ footer, case-insensitive lookup, and rejection
    // of unknown zones like `Europe/Nowhere`.
    let tz_exact_cases: &[(&str, &str)] = &[
        (
            "2024-01-15 10:00:00 Asia/Dubai",
            "2024-01-15T06:00:00Z",
        ),
        (
            "2024-01-15 10:00:00 asia/dubai",
            "2024-01-15T06:00:00Z",
        ),
        (
            "2024-01-15 10:00:00 America/Sao_Paulo",
            "2024-01-15T13:00:00Z",
        ),
        (
            "2024-01-15 10:00:00 Asia/Kolkata",
            "2024-01-15T04:30:00Z",
        ),
        // PostgreSQL Default abbreviation IST = Israel Standard Time (+02:00).
        (
            "2024-01-15 10:00:00 IST",
            "2024-01-15T08:00:00Z",
        ),
        // Pre-2007 US DST started in April, so March 20, 2005 was EST (-05:00), while March 20,
        // 2024 was EDT (-04:00).
        (
            "2005-03-20 10:00:00 America/New_York",
            "2005-03-20T15:00:00Z",
        ),
        (
            "2024-03-20 10:00:00 America/New_York",
            "2024-03-20T14:00:00Z",
        ),
        // Athens switches at 03:00 local (01:00Z), so 02:30 local on 2024-03-31 is still EET (+02:00).
        (
            "2024-03-31 02:30:00 Europe/Athens",
            "2024-03-31T00:30:00Z",
        ),
        // London ends DST at 01:00Z; ambiguous 01:30 local resolves to GMT (+00:00).
        (
            "2024-10-27 01:30:00 Europe/London",
            "2024-10-27T01:30:00Z",
        ),
        // Post-2038 POSIX TZ footer: Paris is in CEST (+02:00) in July 2050.
        (
            "2050-07-15 10:00:00 Europe/Paris",
            "2050-07-15T08:00:00Z",
        ),
    ];
    for &(input, expected_utc) in tz_exact_cases {
        let got = db
            .query(&format!("SELECT '{input}'::TIMESTAMPTZ"))
            .unwrap()
            .rows[0][0]
            .clone();
        let want = db
            .query(&format!("SELECT '{expected_utc}'::TIMESTAMPTZ"))
            .unwrap()
            .rows[0][0]
            .clone();
        assert_eq!(
            got, want,
            "named timezone instant mismatch for '{input}' (expected '{expected_utc}')"
        );
    }
    // Verify binary PGwire readback for `Asia/Dubai` matches `06:00:00Z` exactly.
    let dubai_bin = pg_parse_bind_describe_portal(
        &mut s,
        "SELECT $1",
        &[1184u32],
        &[Some(b"2024-01-15 10:00:00 Asia/Dubai")],
        &[1],
        true,
    );
    let utc_bin = pg_parse_bind_describe_portal(
        &mut s,
        "SELECT $1",
        &[1184u32],
        &[Some(b"2024-01-15T06:00:00Z")],
        &[1],
        true,
    );
    assert_eq!(dubai_bin.error_code, None, "{:?}", dubai_bin.error_msg);
    assert_eq!(dubai_bin.rows, utc_bin.rows, "binary Asia/Dubai must equal 06:00:00Z");

    // Unknown IANA zone must be rejected with SQLSTATE 22007 (never silently treated as UTC).
    let bad_tz = pg_simple(&mut s, "SELECT '2024-01-15 10:00:00 Europe/Nowhere'::TIMESTAMPTZ");
    assert_eq!(
        bad_tz.error_code.as_deref(),
        Some("22007"),
        "unknown IANA timezone must fail with 22007, got: {:?} {:?}",
        bad_tz.error_code,
        bad_tz.error_msg
    );
    assert!(
        db.query("INSERT INTO mt_temp VALUES (11, '2024-01-15', '2024-01-15 10:00:00 Europe/Nowhere')")
            .is_err(),
        "INSERT must reject unknown IANA timezone"
    );

    // Wide-range dates/timestamps & relational DATE offset preservation on INSERT + binary readback.
    db.query(
        "INSERT INTO pg_temp VALUES \
         (5, '2024-01-15T23:30:00-05:00', '2300-01-01 00:00:00+00', '1 day'), \
         (6, '0001-01-01', '1500-01-01 00:00:00+00', '2 hours'), \
         (7, '9999-12-31', '2300-01-01 00:00:00+00', '3 days')",
    )
    .unwrap();
    let rel_bin = pg_parse_bind_describe_portal(
        &mut s,
        "SELECT d, ts FROM pg_temp WHERE id IN (5, 6, 7) ORDER BY id",
        &[],
        &[],
        &[1, 1],
        true,
    );
    assert_eq!(rel_bin.error_code, None, "{:?}", rel_bin.error_msg);
    assert_eq!(rel_bin.rows.len(), 3);
    let rel_pg_days = i32::from_be_bytes(
        rel_bin.rows[0][0].as_ref().unwrap().as_slice().try_into().unwrap(),
    );
    assert_eq!(
        rel_pg_days, 8780,
        "relational DATE column binary readback must preserve local date 2024-01-15"
    );

    // Legacy level-1 stored row (with trailing non-ISO text) still encodes cleanly in binary format.
    {
        let _l1 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(1);
        db.query(
            "INSERT INTO pg_temp VALUES \
             (8, '2024-01-15 legacy-suffix', '2024-01-15 10:00:00 legacy-suffix', '1 day')",
        )
        .unwrap();
    }
    let legacy_bin = pg_parse_bind_describe_portal(
        &mut s,
        "SELECT d, ts FROM pg_temp WHERE id = 8",
        &[],
        &[],
        &[1, 1],
        true,
    );
    assert_eq!(
        legacy_bin.error_code, None,
        "binary readback of legacy level-1 stored row must succeed: {:?}",
        legacy_bin.error_msg
    );
    let legacy_days = i32::from_be_bytes(
        legacy_bin.rows[0][0].as_ref().unwrap().as_slice().try_into().unwrap(),
    );
    assert_eq!(legacy_days, 8780);

    // Binary DATE bind must preserve local calendar day without UTC shift.
    let date_tz = pg_parse_bind_describe_portal(
        &mut s,
        "SELECT $1",
        &[1082u32],
        &[Some(b"2024-01-15T23:30:00-05:00")],
        &[1],
        true,
    );
    assert_eq!(date_tz.error_code, None, "{:?}", date_tz.error_msg);
    let pg_days = i32::from_be_bytes(
        date_tz.rows[0][0].as_ref().unwrap().as_slice().try_into().unwrap(),
    );
    // Days from 2000-01-01 to 2024-01-15 = 8780
    assert_eq!(pg_days, 8780, "binary DATE must preserve local date 2024-01-15");

    // WHERE ts >= 'not-a-timestamp' must error with SQLSTATE 22007.
    let bad_where = pg_simple(&mut s, "SELECT count() FROM mt_temp WHERE ts >= 'not-a-timestamp'");
    assert_eq!(
        bad_where.error_code.as_deref(),
        Some("22007"),
        "expected SQLSTATE 22007 for malformed WHERE timestamp, got: {:?} {:?}",
        bad_where.error_code,
        bad_where.error_msg
    );

    // EXECUTE portal Describe('P') must return exact prepared columns for read-only SELECT
    // and still never execute a prepared INSERT without Execute.
    let prep = pg_simple(&mut s, "PREPARE q_desc AS SELECT 1 AS a, 2 AS b");
    assert_eq!(prep.error_code, None, "{:?}", prep.error_msg);
    let exec_desc = pg_parse_bind_describe_portal(&mut s, "EXECUTE q_desc", &[], &[], &[], true);
    assert_eq!(exec_desc.error_code, None, "{:?}", exec_desc.error_msg);
    assert_eq!(exec_desc.col_names, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(exec_desc.rows.len(), 1);

    let prep_w = pg_simple(&mut s, "PREPARE q_ins AS INSERT INTO pg_temp VALUES (99, '2024-01-15', '2024-01-15T10:00:00Z', '1 day')");
    assert_eq!(prep_w.error_code, None, "{:?}", prep_w.error_msg);
    let exec_w_desc = pg_parse_bind_describe_portal(&mut s, "EXECUTE q_ins", &[], &[], &[], false);
    assert_eq!(exec_w_desc.error_code, None, "{:?}", exec_w_desc.error_msg);
    assert_eq!(
        db.query("SELECT id FROM pg_temp WHERE id = 99").unwrap().rows.len(),
        0,
        "Describe('P') of prepared INSERT must not execute without Execute"
    );

    // Direct 'now'/'today' writes resolve ONCE at write time into concrete ISO date/timestamp
    // values (never stored as literal 'now' and never advancing with the read-time clock on
    // repeated binary PGwire reads).
    db.query("INSERT INTO mt_temp VALUES (20, 'today', 'now')").unwrap();
    db.query("INSERT INTO pg_temp VALUES (20, 'today', 'now', '1 day')").unwrap();
    let mt_now_txt = db.query("SELECT d, ts FROM mt_temp WHERE id = 20").unwrap();
    let stored_d = mt_now_txt.rows[0][0].as_str().expect("stored Date string");
    let stored_ts = mt_now_txt.rows[0][1].as_str().expect("stored DateTime64 string");
    assert_ne!(stored_d, "today", "direct Date insert must resolve 'today' at write time");
    assert_ne!(stored_ts, "now", "direct DateTime64 insert must resolve 'now' at write time");
    assert!(stored_d.len() == 10 && stored_d.as_bytes()[4] == b'-', "unexpected stored date: {stored_d}");
    assert!(stored_ts.ends_with('Z') && stored_ts.contains('T'), "unexpected stored ts: {stored_ts}");

    let pg_now_txt = db.query("SELECT d, ts FROM pg_temp WHERE id = 20").unwrap();
    assert_ne!(pg_now_txt.rows[0][0].as_str(), Some("today"));
    assert_ne!(pg_now_txt.rows[0][1].as_str(), Some("now"));

    // PGwire typed TIMESTAMP/TIMESTAMPTZ/DATE binds for 'now'/'today' also resolve at write time.
    let bind_now_ins = pg_parse_bind_describe_portal(
        &mut s,
        "INSERT INTO mt_temp VALUES (21, $1, $2)",
        &[1082u32, 1184u32],
        &[Some(b"today"), Some(b"now")],
        &[],
        true,
    );
    assert_eq!(bind_now_ins.error_code, None, "{:?}", bind_now_ins.error_msg);
    let bind_now_txt = db.query("SELECT d, ts FROM mt_temp WHERE id = 21").unwrap();
    assert_ne!(bind_now_txt.rows[0][1].as_str(), Some("now"));

    // Repeated binary PGwire reads separated by 25ms must return the EXACT same microsecond value
    // (proving read-time wall clock is never fabricated).
    let read_now_bin = |conn: &mut TcpStream| -> (i32, i64) {
        let r = pg_parse_bind_describe_portal(
            conn,
            "SELECT d, ts FROM mt_temp WHERE id = 20",
            &[],
            &[],
            &[1, 1],
            true,
        );
        assert_eq!(r.error_code, None, "{:?}", r.error_msg);
        let d_days = i32::from_be_bytes(r.rows[0][0].as_ref().unwrap().as_slice().try_into().unwrap());
        let ts_us = i64::from_be_bytes(r.rows[0][1].as_ref().unwrap().as_slice().try_into().unwrap());
        (d_days, ts_us)
    };
    let first_read = read_now_bin(&mut s);
    std::thread::sleep(std::time::Duration::from_millis(25));
    let second_read = read_now_bin(&mut s);
    assert_eq!(
        first_read, second_read,
        "repeated binary PGwire reads of a row inserted with 'now'/'today' must never drift"
    );

    // Multi-row direct INSERT (custom + relational), multi-row custom UPDATE, and multi-param
    // PGwire Bind all resolve 'now' using ONE single statement-level UTC timestamp.
    db.query("INSERT INTO mt_temp VALUES (25, 'today', 'now'), (26, 'today', 'now')")
        .unwrap();
    let multi_now = db
        .query("SELECT id, d, ts FROM mt_temp WHERE id IN (25, 26) ORDER BY id")
        .unwrap();
    assert_eq!(multi_now.rows.len(), 2);
    assert_eq!(
        multi_now.rows[0][2], multi_now.rows[1][2],
        "multi-row custom INSERT must materialize 'now' to one statement-level timestamp"
    );
    db.query("UPDATE mt_temp SET ts = 'now' WHERE id IN (25, 26)")
        .unwrap();
    let multi_upd = db
        .query("SELECT id, ts FROM mt_temp WHERE id IN (25, 26) ORDER BY id")
        .unwrap();
    assert_eq!(multi_upd.rows.len(), 2);
    assert_eq!(
        multi_upd.rows[0][1], multi_upd.rows[1][1],
        "multi-row custom UPDATE must materialize 'now' to one statement-level timestamp"
    );
    db.query("INSERT INTO pg_temp VALUES (25, 'today', 'now', '1 day'), (26, 'today', 'now', '1 day')")
        .unwrap();
    let rel_multi_now = db
        .query("SELECT id, ts FROM pg_temp WHERE id IN (25, 26) ORDER BY id")
        .unwrap();
    assert_eq!(rel_multi_now.rows.len(), 2);
    assert_eq!(
        rel_multi_now.rows[0][1], rel_multi_now.rows[1][1],
        "multi-row relational INSERT must materialize 'now' to one statement-level timestamp"
    );
    let bind_two_now = pg_parse_bind_describe_portal(
        &mut s,
        "SELECT $1 AS t1, $2 AS t2",
        &[1184u32, 1184u32],
        &[Some(b"now"), Some(b"now")],
        &[],
        true,
    );
    assert_eq!(bind_two_now.error_code, None, "{:?}", bind_two_now.error_msg);
    assert_eq!(
        bind_two_now.rows[0][0], bind_two_now.rows[0][1],
        "multi-param PGwire Bind must materialize 'now' to one Bind-level timestamp"
    );

    // A legacy level-1 row storing raw literal 'today'/'now' must NOT fabricate the read-time
    // clock on binary PGwire read for either column individually.
    {
        let _l1 = trajectdb::cluster::apply_level::ApplyLevelScope::enter(1);
        db.query("INSERT INTO pg_temp VALUES (22, 'today', 'now', '1 day')").unwrap();
    }
    let legacy_d_bin = pg_parse_bind_describe_portal(
        &mut s,
        "SELECT d FROM pg_temp WHERE id = 22",
        &[],
        &[],
        &[1],
        true,
    );
    assert!(
        legacy_d_bin.error_code.is_some()
            || legacy_d_bin.rows.is_empty()
            || legacy_d_bin.rows[0][0].as_ref().map(Vec::len) != Some(4),
        "binary PGwire read must never fabricate read-time clock for legacy stored literal 'today': {:?} {:?} {:?}",
        legacy_d_bin.error_code,
        legacy_d_bin.error_msg,
        legacy_d_bin.rows
    );
    let legacy_ts_bin = pg_parse_bind_describe_portal(
        &mut s,
        "SELECT ts FROM pg_temp WHERE id = 22",
        &[],
        &[],
        &[1],
        true,
    );
    assert!(
        legacy_ts_bin.error_code.is_some()
            || legacy_ts_bin.rows.is_empty()
            || legacy_ts_bin.rows[0][0].as_ref().map(Vec::len) != Some(8),
        "binary PGwire read must never fabricate read-time clock for legacy stored literal 'now': {:?} {:?} {:?}",
        legacy_ts_bin.error_code,
        legacy_ts_bin.error_msg,
        legacy_ts_bin.rows
    );

    // Basic-ISO '20240115' INSERT into a Date column must round-trip as '2024-01-15' (PG days
    // 8780, never epoch-day Int(20240115)) across BOTH PGwire (literal + OID_DATE bind) and
    // ClickHouse HTTP (JSONEachRow + TabSeparated).
    let pg_iso_ins = pg_simple(
        &mut s,
        "INSERT INTO mt_temp VALUES (30, '20240115', '2024-01-15T10:00:00Z')",
    );
    assert_eq!(pg_iso_ins.error_code, None, "{:?}", pg_iso_ins.error_msg);
    let pg_iso_bind = pg_parse_bind_describe_portal(
        &mut s,
        "INSERT INTO mt_temp VALUES (31, $1, '2024-01-15T10:00:00Z')",
        &[1082u32],
        &[Some(b"20240115")],
        &[],
        true,
    );
    assert_eq!(pg_iso_bind.error_code, None, "{:?}", pg_iso_bind.error_msg);

    let ch_ins = trajectdb::server::routes::handle_request(
        &db,
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/".into(),
            query: "query=INSERT%20INTO%20mt_temp%20FORMAT%20JSONEachRow".into(),
            headers: std::collections::HashMap::new(),
            body: b"{\"id\":32,\"d\":\"20240115\",\"ts\":\"2024-01-15T10:00:00Z\"}\n".to_vec(),
        },
    );
    assert_eq!(
        ch_ins.status,
        200,
        "ClickHouse HTTP JSONEachRow basic-ISO Date INSERT failed: {}",
        String::from_utf8_lossy(&ch_ins.body)
    );
    let ch_sel = trajectdb::server::routes::handle_request(
        &db,
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: "/".into(),
            query: "query=SELECT%20d%20FROM%20mt_temp%20WHERE%20id%20IN%20(30,%2031,%2032)%20ORDER%20BY%20id%20FORMAT%20TabSeparated".into(),
            headers: std::collections::HashMap::new(),
            body: Vec::new(),
        },
    );
    assert_eq!(ch_sel.status, 200, "{}", String::from_utf8_lossy(&ch_sel.body));
    assert_eq!(
        String::from_utf8_lossy(&ch_sel.body).trim(),
        "2024-01-15\n2024-01-15\n2024-01-15",
        "ClickHouse HTTP SELECT must round-trip basic-ISO '20240115' as '2024-01-15'"
    );
    let pg_iso_txt = pg_simple(&mut s, "SELECT d FROM mt_temp WHERE id IN (30, 31, 32) ORDER BY id");
    assert_eq!(pg_iso_txt.error_code, None, "{:?}", pg_iso_txt.error_msg);
    assert_eq!(
        pg_iso_txt.rows,
        vec![
            vec![Some(b"2024-01-15".to_vec())],
            vec![Some(b"2024-01-15".to_vec())],
            vec![Some(b"2024-01-15".to_vec())],
        ]
    );
    let pg_iso_bin = pg_parse_bind_describe_portal(
        &mut s,
        "SELECT d FROM mt_temp WHERE id IN (30, 31, 32) ORDER BY id",
        &[],
        &[],
        &[1],
        true,
    );
    assert_eq!(pg_iso_bin.error_code, None, "{:?}", pg_iso_bin.error_msg);
    assert_eq!(pg_iso_bin.rows.len(), 3);
    for row in &pg_iso_bin.rows {
        let days = i32::from_be_bytes(row[0].as_ref().unwrap().as_slice().try_into().unwrap());
        assert_eq!(days, 8780, "binary PGwire DATE for '20240115' must equal 2024-01-15 (8780 PG days)");
    }

    drop(s);
    pg.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

fn post_http_json(db: &TrajectDb, path: &str, body: &str) -> trajectdb::server::http::HttpResponse {
    let mut headers = std::collections::HashMap::new();
    headers.insert("content-type".to_string(), "application/json".to_string());
    trajectdb::server::routes::handle_request(
        db,
        &trajectdb::server::http::HttpRequest {
            method: "POST".into(),
            path: path.into(),
            query: String::new(),
            headers,
            body: body.as_bytes().to_vec(),
        },
    )
}

fn get_http(db: &TrajectDb, path: &str) -> trajectdb::server::http::HttpResponse {
    trajectdb::server::routes::handle_request(
        db,
        &trajectdb::server::http::HttpRequest {
            method: "GET".into(),
            path: path.into(),
            query: String::new(),
            headers: std::collections::HashMap::new(),
            body: Vec::new(),
        },
    )
}

fn list_tseg_names(dir: &Path) -> Vec<String> {
    let seg_dir = dir.join("segments");
    let mut names: Vec<String> = fs::read_dir(&seg_dir)
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let p = e.path();
            (p.extension().and_then(|x| x.to_str()) == Some("tseg"))
                .then(|| e.file_name().to_string_lossy().into_owned())
        })
        .collect();
    names.sort();
    names
}

/// Test 1: Flushing two copies of the same span where the later copy carries an earlier
/// `start_ns` preserves write order across SELECT, trace read, GROUP BY, reopen, single-file
/// rewrite (delete a neighbour + VACUUM), and OTLP ingest.
#[test]
fn flush_keeps_later_copy() {
    let dir = make_temp_dir("flush_keeps_later_copy");
    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let neighbor_sid = SpanId::new_random();
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();
    let neighbor_sid_hex = neighbor_sid.to_hex();

    let p1 = format!(
        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"chat","status":"ERROR","start_ns":1700000009000000000}}"#
    );
    let p2 = format!(
        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","output":"4","status":"OK","start_ns":1700000001000000000}}"#
    );
    let neighbor = format!(
        r#"{{"trace_id":"{tid_hex}","span_id":"{neighbor_sid_hex}","name":"neighbor","status":"OK","start_ns":1700000005000000000}}"#
    );

    let assert_ok_everywhere = |db: &TrajectDb, q_tid: TraceId, q_sid: SpanId, stage: &str| {
        let qt = q_tid.to_hex();
        let qs = q_sid.to_hex();

        let sel = db
            .query(&format!(
                "SELECT name, output_text, status FROM spans WHERE trace_id = '{qt}' AND span_id = '{qs}'"
            ))
            .unwrap();
        assert_eq!(sel.rows.len(), 1, "{stage}: SELECT row count");
        assert_eq!(sel.rows[0][0], JsonValue::String("chat".into()), "{stage}: SELECT name");
        assert_eq!(sel.rows[0][1], JsonValue::String("4".into()), "{stage}: SELECT output_text");
        assert_eq!(sel.rows[0][2], JsonValue::String("OK".into()), "{stage}: SELECT status");

        let trace_spans = db.get_trace_spans_hydrated(&q_tid).unwrap();
        let matched: Vec<&Span> = trace_spans.iter().filter(|s| s.span_id == q_sid).collect();
        assert_eq!(matched.len(), 1, "{stage}: get_trace_spans reconciled count");
        assert_eq!(matched[0].name, "chat", "{stage}: get_trace_spans name");
        assert_eq!(matched[0].output_text, "4", "{stage}: get_trace_spans output_text");
        assert_eq!(matched[0].status, SpanStatus::Ok, "{stage}: get_trace_spans status");

        let http_trace = get_http(db, &format!("/api/v1/traces/{qt}"));
        assert_eq!(
            http_trace.status,
            200,
            "{stage}: GET /api/v1/traces failed: {}",
            String::from_utf8_lossy(&http_trace.body)
        );
        let trace_json =
            trajectdb::codec::json::parse(&String::from_utf8_lossy(&http_trace.body)).unwrap();
        let http_spans = trace_json
            .get("spans")
            .and_then(|v| v.as_array())
            .expect("trace response must contain spans array");
        let http_matched: Vec<&JsonValue> = http_spans
            .iter()
            .filter(|sp| sp.get("span_id").and_then(|v| v.as_str()) == Some(qs.as_str()))
            .collect();
        assert_eq!(http_matched.len(), 1, "{stage}: HTTP trace span count");
        assert_eq!(
            http_matched[0].get("name").and_then(|v| v.as_str()),
            Some("chat"),
            "{stage}: HTTP trace name"
        );
        assert_eq!(
            http_matched[0].get("output_text").and_then(|v| v.as_str()),
            Some("4"),
            "{stage}: HTTP trace output_text"
        );
        assert_eq!(
            http_matched[0].get("status").and_then(|v| v.as_str()),
            Some("OK"),
            "{stage}: HTTP trace status"
        );

        let grp = db
            .query(&format!(
                "SELECT status, COUNT(*) FROM spans WHERE trace_id = '{qt}' AND span_id = '{qs}' GROUP BY status ORDER BY status"
            ))
            .unwrap();
        assert_eq!(
            grp.rows,
            vec![vec![JsonValue::String("OK".into()), JsonValue::Int(1)]],
            "{stage}: GROUP BY status"
        );
    };

    {
        let mut cfg = test_cfg(&dir);
        cfg.span_memtable_flush_rows = 10_000_000;
        let db = TrajectDb::open(cfg).unwrap();

        for (label, payload) in [("P1", &p1), ("P2", &p2), ("neighbor", &neighbor)] {
            let resp = post_http_json(&db, "/api/v1/spans", payload);
            assert!(
                resp.status == 200 || resp.status == 201,
                "{label} ingest failed ({}): {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }

        assert_ok_everywhere(&db, tid, sid, "before flush");
        db.flush().unwrap();
        assert_eq!(list_tseg_names(&dir).len(), 1, "P1, P2, and neighbor share one segment");
        assert_ok_everywhere(&db, tid, sid, "after flush");
    }

    // Reopen, then exercise one-file rewrite (delete neighbour + VACUUM), then OTLP.
    {
        let mut cfg = test_cfg(&dir);
        cfg.span_memtable_flush_rows = 10_000_000;
        let db = TrajectDb::open(cfg).unwrap();
        assert_ok_everywhere(&db, tid, sid, "after reopen");

        let before_segs = list_tseg_names(&dir);
        assert_eq!(before_segs.len(), 1);
        db.query(&format!(
            "DELETE FROM spans WHERE trace_id = '{tid_hex}' AND span_id = '{neighbor_sid_hex}'"
        ))
        .unwrap();
        db.query("VACUUM").unwrap();
        let after_segs = list_tseg_names(&dir);
        assert_eq!(after_segs.len(), 1, "one-file rewrite keeps one segment");
        assert_ne!(after_segs, before_segs, "VACUUM must rewrite the segment file");
        assert_ok_everywhere(&db, tid, sid, "after one-file rewrite VACUUM");

        let grp_all = db
            .query("SELECT status, COUNT(*) FROM spans GROUP BY status ORDER BY status")
            .unwrap();
        assert_eq!(
            grp_all.rows,
            vec![vec![JsonValue::String("OK".into()), JsonValue::Int(1)]],
            "unfiltered GROUP BY after neighbour delete + VACUUM"
        );

        // OTLP path: P1 (ERROR, later start_ns) then P2 (OK, output "4", earlier start_ns).
        let otlp_tid = TraceId::new_random();
        let otlp_sid = SpanId::new_random();
        let otlp_tid_hex = otlp_tid.to_hex();
        let otlp_sid_hex = otlp_sid.to_hex();
        let otlp_p1 = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{otlp_tid_hex}","spanId":"{otlp_sid_hex}","name":"chat","startTimeUnixNano":"1700000009000000000","endTimeUnixNano":"1700000009001000000","status":{{"code":2}}}}]}}]}}]}}"#
        );
        let otlp_p2 = format!(
            r#"{{"resourceSpans":[{{"scopeSpans":[{{"spans":[{{"traceId":"{otlp_tid_hex}","spanId":"{otlp_sid_hex}","name":"chat","startTimeUnixNano":"1700000001000000000","endTimeUnixNano":"1700000001001000000","status":{{"code":1}},"attributes":[{{"key":"output.value","value":{{"stringValue":"4"}}}}]}}]}}]}}]}}"#
        );
        for (label, body) in [("OTLP P1", &otlp_p1), ("OTLP P2", &otlp_p2)] {
            let resp = post_http_json(&db, "/v1/traces", body);
            assert!(
                resp.status == 200 || resp.status == 201,
                "{label} ingest failed ({}): {}",
                resp.status,
                String::from_utf8_lossy(&resp.body)
            );
        }
        db.flush().unwrap();
        assert_ok_everywhere(&db, otlp_tid, otlp_sid, "OTLP after flush");
    }

    let _ = fs::remove_dir_all(&dir);
}

/// Test 2: Flushing P1 and P2 keeps both raw rows in write order without joining them, so
/// `DELETE FROM spans WHERE status = 'OK'` removes the span on the flushed leader and ships
/// exact row hashes that also remove both copies on a WAL follower that never flushed.
#[test]
fn delete_reaches_unflushed_follower() {
    let base = make_temp_dir("delete_reaches_unflushed_follower");
    let leader_dir = base.join("leader");
    let follower_dir = base.join("follower");
    fs::create_dir_all(&leader_dir).unwrap();
    fs::create_dir_all(&follower_dir).unwrap();

    let mut l_cfg = test_cfg(&leader_dir);
    l_cfg.span_memtable_flush_rows = 10_000_000;
    let mut f_cfg = test_cfg(&follower_dir);
    f_cfg.span_memtable_flush_rows = 10_000_000;

    let leader = TrajectDb::open(l_cfg).unwrap();
    let follower = TrajectDb::open(f_cfg).unwrap();

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();

    let p1 = format!(
        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"chat","status":"ERROR","start_ns":1700000009000000000}}"#
    );
    let p2 = format!(
        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","output":"4","status":"OK","start_ns":1700000001000000000}}"#
    );
    for (label, payload) in [("P1", &p1), ("P2", &p2)] {
        let resp = post_http_json(&leader, "/api/v1/spans", payload);
        assert!(
            resp.status == 200 || resp.status == 201,
            "{label} ingest failed ({}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }

    // Replicate the pre-flush span writes to the follower and keep the follower unflushed.
    let initial_entries = leader.wal_entries_since(0, 10_000).unwrap();
    let cursor = initial_entries.last().expect("leader WAL entries").lsn;
    follower.apply_replicated_wal_entries(initial_entries).unwrap();
    assert!(
        list_tseg_names(&follower_dir).is_empty(),
        "WAL follower must remain unflushed"
    );

    // Flush only the leader, then delete by the winning status 'OK'.
    leader.flush().unwrap();
    leader
        .query("DELETE FROM spans WHERE status = 'OK'")
        .unwrap();

    // Ship the delete WAL entry to the unflushed follower.
    let delete_entries = leader.wal_entries_since(cursor, 10_000).unwrap();
    assert!(
        !delete_entries.is_empty(),
        "leader DELETE must produce at least one WAL entry after flush"
    );
    follower.apply_replicated_wal_entries(delete_entries).unwrap();
    assert!(
        list_tseg_names(&follower_dir).is_empty(),
        "WAL follower must still have never flushed"
    );

    for (label, db) in [("leader", &leader), ("unflushed WAL follower", &follower)] {
        let rows = db.query("SELECT name, output_text, status FROM spans").unwrap();
        assert!(
            rows.rows.is_empty(),
            "{label}: expected no remaining rows after DELETE, got {:?}",
            rows.rows
        );
        let cnt = db.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(cnt.rows, vec![vec![JsonValue::Int(0)]], "{label}: COUNT(*)");
        assert!(
            db.get_trace_spans(&tid).unwrap().is_empty(),
            "{label}: trace read must be empty"
        );
    }

    drop(follower);
    drop(leader);
    let _ = fs::remove_dir_all(&base);
}

/// Test 3: Two spans in the same trace that share `(trace_id, span_id)` across different projects
/// have distinct `Span::lww_key()` values, leave read-time dedup off (`lww_unreconciled` absent),
/// and must keep pure `start_ns` order so hourly `uniq(trace_id)` matches before and after flush.
#[test]
fn shared_ids_keep_start_order() {
    let dir = make_temp_dir("shared_ids_keep_start_order");
    let mut cfg = test_cfg(&dir);
    cfg.span_memtable_flush_rows = 10_000_000;
    let db = TrajectDb::open(cfg).unwrap();

    const HOUR_NS: u64 = 3_600_000_000_000;
    const MIN_NS: u64 = 60_000_000_000;
    let day_base: u64 = 1_700_006_400_000_000_000; // aligned to a whole hour
    assert_eq!(day_base % HOUR_NS, 0);
    let h08 = day_base + 8 * HOUR_NS;
    let h09_30 = day_base + 9 * HOUR_NS + 30 * MIN_NS;
    let h09_45 = day_base + 9 * HOUR_NS + 45 * MIN_NS;
    let h10_30 = day_base + 10 * HOUR_NS + 30 * MIN_NS;

    let tid = TraceId::new_random();
    let shared_sid = SpanId::new_random();

    let make_proj_span = |trace_id: TraceId, span_id: SpanId, proj: &str, start_ns: u64| {
        let mut attrs = BTreeMap::new();
        attrs.insert("project_id".to_string(), JsonValue::String(proj.to_string()));
        Span {
            trace_id,
            span_id,
            name: format!("sp_{proj}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            start_ns,
            end_ns: start_ns + 1_000,
            attributes: attrs,
            ..Span::default()
        }
    };

    let mut batch = Vec::with_capacity(303);
    // A (p1, 10:30), B (p2, same IDs, 09:30), C (09:45), plus 300 other spans in hour 08:00.
    batch.push(make_proj_span(tid, shared_sid, "p1", h10_30));
    batch.push(make_proj_span(tid, shared_sid, "p2", h09_30));
    batch.push(make_proj_span(tid, SpanId::new_random(), "p1", h09_45));
    for i in 0u64..300 {
        batch.push(make_proj_span(
            TraceId::new_random(),
            SpanId::new_random(),
            "p_other",
            h08 + i * 1_000_000,
        ));
    }

    db.ingest_spans_dedup(batch).unwrap();
    assert!(
        !dir.join("lww_unreconciled").exists(),
        "distinct-project shared IDs must not create lww_unreconciled before flush"
    );

    let hourly_sql =
        "SELECT toStartOfHour(start_time) AS hr, uniq(trace_id) AS traces FROM spans GROUP BY hr ORDER BY hr ASC";
    let before = db.query(hourly_sql).unwrap();
    assert_eq!(before.rows.len(), 3, "expected hours 08:00, 09:00, 10:00 before flush: {:?}", before.rows);
    assert_eq!(before.rows[2][1], JsonValue::Int(1), "hour 10:00 must count trace A before flush");

    db.flush().unwrap();
    assert!(
        !dir.join("lww_unreconciled").exists(),
        "distinct-project shared IDs must not create lww_unreconciled after flush"
    );

    let after = db.query(hourly_sql).unwrap();
    assert_eq!(
        after.rows, before.rows,
        "hourly uniq(trace_id) must match before and after flush"
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

/// Standalone verification of Step 4: when `stores_in_write_order()` is true and a multi-tenant
/// affinity split triggers (1,024 spans, 32 projects, 2,048 attribute keys), two copies sharing
/// one write-RLS policy stamp with different `project_id`s land in the first copy's bucket so the
/// later copy wins after flush.
#[test]
fn affinity_split_keeps_later_copy_in_first_bucket() {
    let dir = make_temp_dir("affinity_split_keeps_later_copy");
    let mut cfg = test_cfg(&dir);
    cfg.span_memtable_flush_rows = 10_000_000;
    cfg.span_memtable_flush_bytes = usize::MAX;
    let db = TrajectDb::open(cfg).unwrap();

    db.query("CREATE ROLE af_writer API_KEY 'k_af_writer'").unwrap();
    db.query("GRANT WRITE ON spans TO af_writer").unwrap();
    db.query("CREATE POLICY p_af_writer ON spans FOR af_writer USING (org_id = 'org_af')")
        .unwrap();

    let bucket_of = |pid: &str| -> usize {
        let h = trajectdb::crypto::blake3::hash(pid.as_bytes());
        (u32::from_le_bytes([h[0], h[1], h[2], h[3]]) as usize) % 2
    };
    let projects: Vec<String> = (0..32).map(|i| format!("proj_{i:02}")).collect();
    let pid_b1 = projects.iter().find(|p| bucket_of(p) == 1).unwrap().clone();
    let pid_b0 = projects.iter().find(|p| bucket_of(p) == 0).unwrap().clone();

    let tid = TraceId::new_random();
    let sid = SpanId::new_random();
    let tid_hex = tid.to_hex();
    let sid_hex = sid.to_hex();

    let mut items: Vec<String> = Vec::with_capacity(1_024);
    // Copy 1 maps to bucket 1 (higher segment ID), Copy 2 maps to bucket 0 (lower segment ID).
    items.push(format!(
        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","name":"chat","status":"ERROR","start_ns":1700000009000000000,"attributes":{{"org_id":"org_af","project_id":"{pid_b1}"}}}}"#
    ));
    items.push(format!(
        r#"{{"trace_id":"{tid_hex}","span_id":"{sid_hex}","output":"4","status":"OK","start_ns":1700000001000000000,"attributes":{{"org_id":"org_af","project_id":"{pid_b0}"}}}}"#
    ));
    for i in 0..1_022usize {
        let pid = &projects[i % 32];
        let k0 = format!("ak_{i}_0");
        let k1 = format!("ak_{i}_1");
        let k2 = format!("ak_{i}_2");
        items.push(format!(
            r#"{{"trace_id":"{}","span_id":"{}","name":"fill_{i}","status":"OK","start_ns":{},"attributes":{{"org_id":"org_af","project_id":"{pid}","{k0}":"v","{k1}":"v","{k2}":"v"}}}}"#,
            TraceId::new_random().to_hex(),
            SpanId::new_random().to_hex(),
            1_700_000_010_000_000_000u64 + i as u64,
        ));
    }
    assert_eq!(items.len(), 1_024);

    for chunk in items.chunks(256) {
        let mut headers = std::collections::HashMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        headers.insert("authorization".to_string(), "Bearer k_af_writer".to_string());
        let body = format!("[{}]", chunk.join(","));
        let resp = trajectdb::server::routes::handle_request(
            &db,
            &trajectdb::server::http::HttpRequest {
                method: "POST".into(),
                path: "/api/v1/spans".into(),
                query: String::new(),
                headers,
                body: body.into_bytes(),
            },
        );
        assert!(
            resp.status == 200 || resp.status == 201,
            "affinity ingest chunk failed ({}): {}",
            resp.status,
            String::from_utf8_lossy(&resp.body)
        );
    }

    db.flush().unwrap();
    let seg_names = list_tseg_names(&dir);
    assert_eq!(seg_names.len(), 2, "affinity split must emit 2 bucket segments: {seg_names:?}");

    // Verify both copies landed in bucket 1's segment (seg_00000002.tseg) and Copy 2 wins.
    let seg_dir = dir.join("segments");
    let seg0 = trajectdb::storage::columnar_seg::ColumnarSegment::open(seg_dir.join(&seg_names[0]))
    .unwrap();
    let seg1 = trajectdb::storage::columnar_seg::ColumnarSegment::open(seg_dir.join(&seg_names[1]))
    .unwrap();
    let s0_matches: Vec<Span> = seg0
        .read_all_spans()
        .unwrap()
        .into_iter()
        .filter(|s| s.trace_id == tid && s.span_id == sid)
        .collect();
    let s1_matches: Vec<Span> = seg1
        .read_all_spans()
        .unwrap()
        .into_iter()
        .filter(|s| s.trace_id == tid && s.span_id == sid)
        .collect();
    assert!(s0_matches.is_empty(), "bucket 0 must not receive Copy 2 when Copy 1 went to bucket 1");
    assert_eq!(s1_matches.len(), 2, "bucket 1 must hold both copies in write order");
    assert_eq!(s1_matches[0].status, SpanStatus::Error);
    assert_eq!(s1_matches[1].status, SpanStatus::Ok);

    let sel = db
        .query(&format!(
            "SELECT name, output_text, status FROM spans WHERE trace_id = '{tid_hex}' AND span_id = '{sid_hex}'"
        ))
        .unwrap();
    assert_eq!(
        sel.rows,
        vec![vec![
            JsonValue::String("chat".into()),
            JsonValue::String("4".into()),
            JsonValue::String("OK".into()),
        ]]
    );

    drop(db);
    let _ = fs::remove_dir_all(&dir);
}

