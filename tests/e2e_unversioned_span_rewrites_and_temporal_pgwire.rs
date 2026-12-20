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

    // Valid PG/CH wide-range and shorthand temporal inputs must succeed.
    for sql in [
        "SELECT '0001-01-01'::DATE",
        "SELECT '1500-01-01'::DATE",
        "SELECT '2300-01-01'::DATE",
        "SELECT '9999-12-31'::DATE",
        "SELECT '2300-01-01 00:00:00+00'::TIMESTAMPTZ",
        "SELECT '2024-01-15 10:00'::TIMESTAMPTZ",
        "SELECT 'infinity'::TIMESTAMPTZ",
        "SELECT 'epoch'::TIMESTAMPTZ",
        "SELECT '20240115'::DATE",
        "SELECT '2024-01-15 10:00:00 Europe/Paris'::TIMESTAMPTZ",
    ] {
        let pg_resp = pg_simple(&mut s, sql);
        assert_eq!(
            pg_resp.error_code, None,
            "expected valid temporal SQL '{sql}' to succeed, got: {:?} {:?}",
            pg_resp.error_code, pg_resp.error_msg
        );
    }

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

    drop(s);
    pg.stop();
    drop(db);
    let _ = fs::remove_dir_all(&dir);
}
