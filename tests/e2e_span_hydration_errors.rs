//! Regression tests ensuring payload hydration errors fail closed during span
//! `DELETE ... WHERE` and entity clustering (`cluster_entities_with_filter` / `CLUSTER`),
//! sanitize storage details across protocols, and gate hydration on WHERE expressions.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::blake3::Blake3Hasher;
use trajectdb::model::ids::{Hash256, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::query::ast::{Expr, Statement};
use trajectdb::query::parser::parse_query;
use trajectdb::server::clickhouse_tcp::{CH_ERR_UNKNOWN_EXCEPTION, spawn_clickhouse_tcp_server};
use trajectdb::server::http::HttpRequest;
use trajectdb::server::pgwire::spawn_pgwire_server;
use trajectdb::server::routes::handle_request;
use trajectdb::{DbConfig, DbError, TrajectDb};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "tdb_span_hydr_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_payload_span(
    user_id: &str,
    name: &str,
    marker: &str,
    status: SpanStatus,
    start_ns: u64,
) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: user_id.to_string(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        status,
        start_ns,
        end_ns: start_ns + 100,
        // >4 KiB triggers external Merkle blob interning (`output_blob_ref`).
        output_text: format!("{}{marker}", "alpha ".repeat(1500)),
        ..Span::default()
    }
}

fn make_dotted_payload_span(start_ns: u64) -> Span {
    let mut meta_obj = BTreeMap::new();
    meta_obj.insert("user_id".to_string(), JsonValue::String("alice".to_string()));
    meta_obj.insert("pad".to_string(), JsonValue::String("z".repeat(4096)));

    let mut svc_obj = BTreeMap::new();
    svc_obj.insert("user_id".to_string(), JsonValue::String("alice".to_string()));
    svc_obj.insert("pad".to_string(), JsonValue::String("w".repeat(4096)));

    let mut attributes = BTreeMap::new();
    // >2 KiB JSON objects trigger FastCDC external attribute interning.
    attributes.insert("payload_meta".to_string(), JsonValue::Object(meta_obj));
    attributes.insert("service_name".to_string(), JsonValue::Object(svc_obj));

    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: "owner_not_alice".to_string(),
        name: "dotted_span".to_string(),
        kind: SpanKind::Llm,
        status: SpanStatus::Error,
        start_ns,
        end_ns: start_ns + 100,
        output_text: format!(r#"{{"status":"ok","pad":"{}"}}"#, "y".repeat(4096)),
        tool_args: format!(r#"{{"user_id":"alice","pad":"{}"}}"#, "x".repeat(4096)),
        tool_result: format!(r#"{{"name":"calc","pad":"{}"}}"#, "r".repeat(4096)),
        attributes,
        ..Span::default()
    }
}

fn count_tseg_files(db_dir: &Path) -> usize {
    let segs_dir = db_dir.join("segments");
    if !segs_dir.exists() {
        return 0;
    }
    fs::read_dir(segs_dir)
        .unwrap()
        .flatten()
        .filter(|e| e.path().extension().and_then(|s| s.to_str()) == Some("tseg"))
        .count()
}

fn remove_chunk_files(db_dir: &Path) {
    let chunks_dir = db_dir.join("chunks");
    assert!(
        chunks_dir.exists(),
        "expected chunks dir at {}",
        chunks_dir.display()
    );
    let mut removed_any = false;
    for entry in fs::read_dir(chunks_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() {
            fs::remove_file(p).unwrap();
            removed_any = true;
        }
    }
    assert!(removed_any, "expected at least one chunk file to remove");
}

fn corrupt_pak_files(db_dir: &Path) {
    let chunks_dir = db_dir.join("chunks");
    assert!(
        chunks_dir.exists(),
        "expected chunks dir at {}",
        chunks_dir.display()
    );
    let mut corrupted_any = false;
    for entry in fs::read_dir(chunks_dir).unwrap() {
        let p = entry.unwrap().path();
        if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("pak") {
            let mut bytes = fs::read(&p).unwrap();
            assert!(!bytes.is_empty(), "expected non-empty .pak file");
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
            fs::write(p, bytes).unwrap();
            corrupted_any = true;
        }
    }
    assert!(corrupted_any, "expected at least one .pak file to corrupt");
}

fn assert_hydration_error(err: &DbError, context: &str) {
    assert!(
        matches!(err, DbError::Storage(_)),
        "{context}: expected DbError::Storage, got {err:?}"
    );
    let msg = err.to_string().to_ascii_lowercase();
    assert!(
        msg.contains("span payload could not be read from storage"),
        "{context}: expected sanitized storage error message, got: {err}"
    );
}

fn assert_sanitized_protocol_error(body: &str, chunk_hex: &str, context: &str) {
    let low = body.to_ascii_lowercase();
    assert!(
        low.contains("span payload could not be read from storage"),
        "{context}: expected sanitized storage message, got: {body}"
    );
    assert!(
        !low.contains(chunk_hex) && !low.contains(&chunk_hex[..16]),
        "{context}: response leaked chunk hash {chunk_hex}: {body}"
    );
    assert!(
        !low.contains("crc32c") && !low.contains(".pak"),
        "{context}: response leaked internal storage detail: {body}"
    );
}

fn parse_cluster_where(sql: &str) -> Expr {
    match parse_query(sql).unwrap() {
        Statement::ClusterFailures {
            where_clause: Some(expr),
            ..
        } => expr,
        other => panic!("expected CLUSTER statement with WHERE clause, got {other:?}"),
    }
}

fn parse_pg_error_fields(payload: &[u8]) -> (String, String) {
    let mut sqlstate = String::new();
    let mut message = String::new();
    let mut i = 0;
    while i < payload.len() && payload[i] != 0 {
        let field = payload[i];
        i += 1;
        let start = i;
        while i < payload.len() && payload[i] != 0 {
            i += 1;
        }
        let val = String::from_utf8_lossy(&payload[start..i]).into_owned();
        if field == b'C' {
            sqlstate = val;
        } else if field == b'M' {
            message = val;
        }
        if i < payload.len() {
            i += 1;
        }
    }
    (sqlstate, message)
}

#[test]
fn test_delete_spans_memtable_payload_hydration_error_fails_closed() {
    let tmp = TempDir::new("del_mem");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_700_000_000_000_000_000u64;

    {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        let sp = make_payload_span(
            "user_mem",
            "mem_span",
            "delete-needle-memtable",
            SpanStatus::Ok,
            base_ns,
        );
        db.ingest_span(sp).unwrap();
        // Do NOT flush: keep the span strictly in WAL -> memtable on reopen.
    }

    assert_eq!(
        count_tseg_files(&db_dir),
        0,
        "span must remain unflushed in memtable"
    );
    remove_chunk_files(&db_dir);

    let db2 = TrajectDb::open(DbConfig::new(db_dir)).unwrap();

    let err_output_text = db2
        .query("DELETE FROM spans WHERE output_text LIKE '%delete-needle-memtable%'")
        .expect_err("DELETE with output_text predicate MUST fail on unreadable memtable blob");
    assert_hydration_error(&err_output_text, "DELETE output_text (memtable)");

    let err_output_alias = db2
        .query("DELETE FROM spans WHERE output LIKE '%delete-needle-memtable%'")
        .expect_err("DELETE with output alias predicate MUST fail on unreadable memtable blob");
    assert_hydration_error(&err_output_alias, "DELETE output alias (memtable)");

    let count_res = db2.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        count_res.rows[0][0].as_i64(),
        Some(1),
        "failed DELETE must leave the unflushed span intact"
    );
}

#[test]
fn test_delete_spans_segment_payload_hydration_error_fails_closed() {
    let tmp = TempDir::new("del_seg");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_700_000_000_000_000_000u64;

    {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        let sp = make_payload_span(
            "user_seg",
            "seg_span",
            "delete-needle-segment",
            SpanStatus::Ok,
            base_ns,
        );
        db.ingest_span(sp).unwrap();
        db.flush().unwrap();
    }

    assert!(
        count_tseg_files(&db_dir) >= 1,
        "span must be flushed into a columnar segment"
    );
    remove_chunk_files(&db_dir);

    let db2 = TrajectDb::open(DbConfig::new(db_dir)).unwrap();

    let err = db2
        .query("DELETE FROM spans WHERE output_text LIKE '%delete-needle-segment%'")
        .expect_err("DELETE with payload predicate MUST fail on unreadable segment blob");
    assert_hydration_error(&err, "DELETE output_text (segment)");

    let count_res = db2.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        count_res.rows[0][0].as_i64(),
        Some(1),
        "failed DELETE must leave the flushed span intact"
    );
}

#[test]
fn test_cluster_entities_with_filter_payload_hydration_error_fails_closed() {
    let tmp = TempDir::new("cluster_err");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_700_000_000_000_000_000u64;

    {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        let sp = make_payload_span(
            "user_cluster",
            "cluster_span",
            "cluster-needle-payload",
            SpanStatus::Error,
            base_ns,
        );
        db.ingest_span(sp).unwrap();
        db.flush().unwrap();
    }

    remove_chunk_files(&db_dir);

    let db2 = TrajectDb::open(DbConfig::new(db_dir)).unwrap();
    let where_expr =
        parse_cluster_where("CLUSTER SPANS K 2 WHERE output_text LIKE '%cluster-needle-payload%'");

    let api_err = db2
        .cluster_entities_with_filter("spans", 2, None, Some(&where_expr), None, None)
        .expect_err("cluster_entities_with_filter MUST propagate payload hydration error");
    assert_hydration_error(&api_err, "cluster_entities_with_filter direct API");

    let sql_spans_err = db2
        .query("CLUSTER SPANS K 2 WHERE output_text LIKE '%cluster-needle-payload%'")
        .expect_err("SQL CLUSTER SPANS MUST propagate payload hydration error");
    assert_hydration_error(&sql_spans_err, "SQL CLUSTER SPANS");

    let sql_failures_err = db2
        .query("CLUSTER FAILURES K 2 WHERE output_text LIKE '%cluster-needle-payload%'")
        .expect_err("SQL CLUSTER FAILURES MUST propagate payload hydration error");
    assert_hydration_error(&sql_failures_err, "SQL CLUSTER FAILURES");
}

#[test]
fn test_delete_and_cluster_readable_and_purged_spans_succeed() {
    let tmp = TempDir::new("pos_ctrl");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_700_000_000_000_000_000u64;

    let db = TrajectDb::open(DbConfig::new(db_dir)).unwrap();

    // 1. Ingest a span that will be GDPR-purged + vacuumed, plus a live flushed span.
    let purged_sp = make_payload_span(
        "user_purged",
        "purged_span",
        "purged-secret-payload",
        SpanStatus::Error,
        base_ns,
    );
    let live_flushed = make_payload_span(
        "user_live_a",
        "live_flushed_span",
        "live-cluster-hit delete-target-flushed",
        SpanStatus::Error,
        base_ns + 1_000,
    );
    db.ingest_span(purged_sp).unwrap();
    db.ingest_span(live_flushed).unwrap();
    db.flush().unwrap();

    // Purge `user_purged` and reclaim its unreferenced Merkle blobs.
    db.delete_user_data("user_purged").unwrap();
    db.vacuum().unwrap();

    // 2. Ingest two live memtable spans (unflushed) with readable Merkle blobs.
    let live_mem_keep = make_payload_span(
        "user_live_b",
        "live_mem_keep_span",
        "live-cluster-hit keep-me-memtable",
        SpanStatus::Error,
        base_ns + 2_000,
    );
    let keep_span_id_hex = live_mem_keep.span_id.to_hex();
    let live_mem_del = make_payload_span(
        "user_live_c",
        "live_mem_del_span",
        "delete-target-memtable",
        SpanStatus::Error,
        base_ns + 3_000,
    );
    db.ingest_span(live_mem_keep).unwrap();
    db.ingest_span(live_mem_del).unwrap();

    // 3. Clustering readable spans with a payload WHERE clause succeeds cleanly after purge/vacuum.
    let where_expr =
        parse_cluster_where("CLUSTER SPANS K 2 WHERE output_text LIKE '%live-cluster-hit%'");
    let clusters = db
        .cluster_entities_with_filter("spans", 2, None, Some(&where_expr), None, None)
        .unwrap();
    let total_clustered: usize = clusters.iter().map(|c| c.count).sum();
    assert_eq!(
        total_clustered, 2,
        "expected both readable matching spans (flushed + memtable) to be clustered"
    );

    let sql_cluster_res = db
        .query("CLUSTER SPANS K 2 WHERE output_text LIKE '%live-cluster-hit%'")
        .unwrap();
    assert!(
        !sql_cluster_res.rows.is_empty(),
        "SQL CLUSTER SPANS must return clusters for readable spans"
    );

    // 4. Payload-predicate DELETE removes matching flushed and memtable spans while keeping others.
    db.query("DELETE FROM spans WHERE output_text LIKE '%delete-target-%'")
        .unwrap();

    let remaining = db.query("SELECT span_id FROM spans").unwrap();
    assert_eq!(
        remaining.rows.len(),
        1,
        "expected exactly one surviving span after DELETE"
    );
    assert_eq!(
        remaining.rows[0][0].as_str(),
        Some(keep_span_id_hex.as_str()),
        "only the non-matching memtable span should survive"
    );
}

#[test]
fn test_metadata_only_delete_and_cluster_skip_unrelated_unreadable_blob() {
    let tmp = TempDir::new("meta_only");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_700_000_000_000_000_000u64;

    // 1. Leave one unrelated unreadable span in a flushed segment AND one in the memtable.
    {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        let sp_a_seg = make_payload_span(
            "user_a",
            "user_a_broken_seg",
            "user-a-missing-segment",
            SpanStatus::Error,
            base_ns,
        );
        db.ingest_span(sp_a_seg).unwrap();
        db.flush().unwrap();

        let sp_a_mem = make_payload_span(
            "user_a",
            "user_a_broken_mem",
            "user-a-missing-memtable",
            SpanStatus::Error,
            base_ns + 500,
        );
        db.ingest_span(sp_a_mem).unwrap();
        // Do NOT flush `sp_a_mem`: it stays in WAL -> memtable on reopen.
    }
    remove_chunk_files(&db_dir);

    // 2. Reopen (without flushing `sp_a_mem`!) and ingest readable spans for `user_b` & `user_c`.
    let db2 = TrajectDb::open(DbConfig::new(db_dir)).unwrap();
    let sp_b = make_payload_span(
        "user_b",
        "user_b_readable",
        "user-b-readable-payload",
        SpanStatus::Error,
        base_ns + 1_000,
    );
    db2.ingest_span(sp_b).unwrap();

    let sp_c = make_payload_span(
        "user_c",
        "user_c_meta_del",
        "user-c-readable-payload",
        SpanStatus::Error,
        base_ns + 2_000,
    );
    db2.ingest_span(sp_c).unwrap();

    // 3. No-match metadata DELETE scans `sp_a_mem` in the memtable and `sp_a_seg` in segments
    //    without flushing `sp_a_mem`, proving both memtable and segment gates skip hydration.
    db2.query("DELETE FROM spans WHERE name = 'no_such_span'")
        .unwrap();

    // 4. Metadata-filtered clustering of `user_b` skips `user_a`'s memtable & segment spans.
    let where_b = parse_cluster_where("CLUSTER SPANS K 2 WHERE user_id = 'user_b'");
    let clusters = db2
        .cluster_entities_with_filter("spans", 2, None, Some(&where_b), None, None)
        .unwrap();
    let clustered_count: usize = clusters.iter().map(|c| c.count).sum();
    assert_eq!(
        clustered_count, 1,
        "metadata-filtered clustering must succeed when only an unrelated span has a missing blob"
    );

    // 5. Metadata-only DELETE (both `user_id` fast-path and general `name` segment scan)
    //    succeeds without being blocked by `user_a`'s unrelated missing payload blobs.
    db2.query("DELETE FROM spans WHERE user_id = 'user_b'")
        .unwrap();
    db2.query("DELETE FROM spans WHERE name = 'user_c_meta_del'")
        .unwrap();

    let count_res = db2.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        count_res.rows[0][0].as_i64(),
        Some(2),
        "only user_a's two spans should remain after deleting user_b and user_c"
    );

    // 6. Payload-predicate DELETE still fails closed with DbError::Storage on `user_a`.
    let err = db2
        .query("DELETE FROM spans WHERE output_text LIKE '%user-a-missing-%'")
        .expect_err("payload-predicate DELETE must still fail closed on unreadable blob");
    assert_hydration_error(&err, "DELETE output_text on remaining missing-blob spans");
}

#[test]
fn test_dotted_payload_and_cdc_attr_paths_fail_closed_in_delete_and_cluster() {
    let base_ns = 1_700_000_000_000_000_000u64;
    let predicates = [
        "tool_args.user_id = 'alice'",
        "output_text.status = 'ok'",
        "tool_result.name = 'calc'",
        "attributes.payload_meta.user_id = 'alice'",
        "service_name.user_id = 'alice'",
    ];

    // 1. Positive control: readable dotted payload & CDC-interned JSON attribute paths match.
    {
        let tmp = TempDir::new("dotted_ok");
        let db = TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap();
        db.ingest_span(make_dotted_payload_span(base_ns)).unwrap();

        for pred in predicates {
            let sql = format!("CLUSTER SPANS K 2 WHERE {pred}");
            let res = db.query(&sql).unwrap();
            assert!(
                !res.rows.is_empty(),
                "readable dotted predicate must match in CLUSTER: {pred}"
            );
        }
        db.query("DELETE FROM spans WHERE tool_args.user_id = 'alice'")
            .unwrap();
        assert_eq!(
            db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(0),
            "readable dotted predicate DELETE must remove the matching span"
        );
    }

    // 2. Fail closed for BOTH memtable (unflushed) and flushed columnar segments.
    for flush in [false, true] {
        let tmp = TempDir::new(if flush { "dotted_seg" } else { "dotted_mem" });
        let db_dir = tmp.0.join("db");
        {
            let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
            db.ingest_span(make_dotted_payload_span(base_ns)).unwrap();
            if flush {
                db.flush().unwrap();
            }
        }
        if flush {
            assert!(count_tseg_files(&db_dir) >= 1);
        } else {
            assert_eq!(count_tseg_files(&db_dir), 0);
        }
        remove_chunk_files(&db_dir);

        let db2 = TrajectDb::open(DbConfig::new(db_dir)).unwrap();
        for pred in predicates {
            let del_sql = format!("DELETE FROM spans WHERE {pred}");
            let del_err = match db2.query(&del_sql) {
                Ok(_) => panic!("flush={flush} DELETE MUST fail closed for {pred}"),
                Err(e) => e,
            };
            assert_hydration_error(&del_err, &format!("flush={flush} DELETE {pred}"));

            let cl_sql = format!("CLUSTER SPANS K 2 WHERE {pred}");
            let where_expr = parse_cluster_where(&cl_sql);
            let api_err = match db2.cluster_entities_with_filter(
                "spans",
                2,
                None,
                Some(&where_expr),
                None,
                None,
            ) {
                Ok(_) => panic!(
                    "flush={flush} cluster_entities_with_filter MUST fail closed for {pred}"
                ),
                Err(e) => e,
            };
            assert_hydration_error(&api_err, &format!("flush={flush} CLUSTER API {pred}"));

            let sql_err = match db2.query(&cl_sql) {
                Ok(_) => panic!("flush={flush} CLUSTER SQL MUST fail closed for {pred}"),
                Err(e) => e,
            };
            assert_hydration_error(&sql_err, &format!("flush={flush} CLUSTER SQL {pred}"));
        }

        assert_eq!(
            db2.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(1),
            "flush={flush}: failed dotted DELETEs must leave the span intact"
        );
    }
}

#[test]
fn test_corrupt_chunk_error_sanitized_across_rest_ch_http_ch_native_and_pgwire() {
    let tmp = TempDir::new("corrupt_proto");
    let db_dir = tmp.0.join("db");
    let base_ns = 1_700_000_000_000_000_000u64;
    let payload_text = format!("{}corrupt-needle", "alpha ".repeat(1500));

    let mut hasher = Blake3Hasher::new();
    hasher.update(&[0x00]);
    hasher.update(payload_text.as_bytes());
    let chunk_hex = Hash256(hasher.finalize()).to_hex();

    {
        let db = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
        let sp = Span {
            trace_id: TraceId::new_random(),
            span_id: SpanId::new_random(),
            user_id: "user_corrupt".to_string(),
            name: "corrupt_span".to_string(),
            kind: SpanKind::Llm,
            status: SpanStatus::Error,
            start_ns: base_ns,
            end_ns: base_ns + 100,
            output_text: payload_text,
            ..Span::default()
        };
        db.ingest_span(sp).unwrap();
        db.flush().unwrap();
    }

    // Reopen first so the Merkle chunk index holds the chunk location (with an empty blob
    // cache because the >4 KiB payload exceeds the secondary index cap), then corrupt 1 byte
    // of the .pak payload so `read_blob` hits `DbError::Corruption("chunk <hex> CRC32C mismatch")`.
    let db2 = TrajectDb::open(DbConfig::new(&db_dir)).unwrap();
    corrupt_pak_files(&db_dir);
    let del_sql = "DELETE FROM spans WHERE output_text LIKE '%corrupt-needle%'";

    // 1. REST HTTP (/api/v1/query and /api/v1/cluster) -> HTTP 500, no chunk hash leaked.
    let rest_query_resp = handle_request(
        &db2,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/api/v1/query".to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: format!(r#"{{"query":"{del_sql}"}}"#).into_bytes(),
        },
    );
    assert_eq!(rest_query_resp.status, 500, "REST /api/v1/query must return 500");
    assert_sanitized_protocol_error(
        &String::from_utf8_lossy(&rest_query_resp.body),
        &chunk_hex,
        "REST /api/v1/query",
    );

    let rest_cluster_resp = handle_request(
        &db2,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/api/v1/cluster".to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: br#"{"entity":"spans","k":2,"where_sql":"output_text LIKE '%corrupt-needle%'"}"#
                .to_vec(),
        },
    );
    assert_eq!(
        rest_cluster_resp.status, 500,
        "REST /api/v1/cluster must return 500"
    );
    assert_sanitized_protocol_error(
        &String::from_utf8_lossy(&rest_cluster_resp.body),
        &chunk_hex,
        "REST /api/v1/cluster",
    );

    // 2. ClickHouse HTTP (POST /) -> HTTP 500, no chunk hash leaked.
    let ch_http_resp = handle_request(
        &db2,
        &HttpRequest {
            method: "POST".to_string(),
            path: "/".to_string(),
            query: String::new(),
            headers: HashMap::new(),
            body: del_sql.as_bytes().to_vec(),
        },
    );
    assert_eq!(ch_http_resp.status, 500, "ClickHouse HTTP must return 500");
    assert_sanitized_protocol_error(
        &String::from_utf8_lossy(&ch_http_resp.body),
        &chunk_hex,
        "ClickHouse HTTP",
    );

    // 3. ClickHouse Native TCP -> ServerException with server/storage code (not SYNTAX_ERROR), no hash leaked.
    let ch_srv = spawn_clickhouse_tcp_server("127.0.0.1:0", db2.clone()).unwrap();
    {
        fn write_varuint(buf: &mut Vec<u8>, mut v: u64) {
            loop {
                let b = (v & 0x7f) as u8;
                v >>= 7;
                if v == 0 {
                    buf.push(b);
                    break;
                }
                buf.push(b | 0x80);
            }
        }
        fn write_str(buf: &mut Vec<u8>, s: &str) {
            write_varuint(buf, s.len() as u64);
            buf.extend_from_slice(s.as_bytes());
        }
        fn read_varuint(s: &mut TcpStream) -> u64 {
            let mut out = 0u64;
            let mut shift = 0u32;
            loop {
                let mut b = [0u8; 1];
                s.read_exact(&mut b).unwrap();
                out |= ((b[0] & 0x7f) as u64) << shift;
                if (b[0] & 0x80) == 0 {
                    return out;
                }
                shift += 7;
            }
        }
        fn read_str(s: &mut TcpStream) -> String {
            let n = read_varuint(s) as usize;
            let mut buf = vec![0u8; n];
            s.read_exact(&mut buf).unwrap();
            String::from_utf8_lossy(&buf).into_owned()
        }

        let mut s = TcpStream::connect(ch_srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let rev = 54405u64;
        let mut hello = Vec::new();
        write_varuint(&mut hello, 0); // ClientHello
        write_str(&mut hello, "hydr-test");
        write_varuint(&mut hello, 24);
        write_varuint(&mut hello, 8);
        write_varuint(&mut hello, rev);
        write_str(&mut hello, "default");
        write_str(&mut hello, "default");
        write_str(&mut hello, "");
        s.write_all(&hello).unwrap();

        let pkt = read_varuint(&mut s);
        assert_eq!(pkt, 0, "CH native expected ServerHello, got {pkt}");
        let _name = read_str(&mut s);
        let _maj = read_varuint(&mut s);
        let _min = read_varuint(&mut s);
        let srev = read_varuint(&mut s);
        let used_rev = rev.min(srev);
        if used_rev >= 54058 {
            let _tz = read_str(&mut s);
        }
        if used_rev >= 54372 {
            let _disp = read_str(&mut s);
        }
        if used_rev >= 54401 {
            let _patch = read_varuint(&mut s);
        }

        let mut qpkt = Vec::new();
        write_varuint(&mut qpkt, 1); // ClientQuery
        write_str(&mut qpkt, "hydr-q1");
        qpkt.push(1);
        write_str(&mut qpkt, "default");
        write_str(&mut qpkt, "hydr-q1");
        write_str(&mut qpkt, "127.0.0.1:0");
        qpkt.push(1);
        write_str(&mut qpkt, "hydr");
        write_str(&mut qpkt, "localhost");
        write_str(&mut qpkt, "hydr-test");
        write_varuint(&mut qpkt, 24);
        write_varuint(&mut qpkt, 8);
        write_varuint(&mut qpkt, used_rev);
        write_str(&mut qpkt, "");
        if used_rev >= 54401 {
            write_varuint(&mut qpkt, 0);
        }
        write_str(&mut qpkt, "");
        write_varuint(&mut qpkt, 2);
        write_varuint(&mut qpkt, 0);
        write_str(&mut qpkt, del_sql);
        // Empty trailing data block
        write_varuint(&mut qpkt, 2);
        write_str(&mut qpkt, "");
        write_varuint(&mut qpkt, 0);
        write_varuint(&mut qpkt, 0);
        write_varuint(&mut qpkt, 0);
        s.write_all(&qpkt).unwrap();

        let ch_err: Option<(i32, String)> = match read_varuint(&mut s) {
            2 => {
                let mut code_b = [0u8; 4];
                s.read_exact(&mut code_b).unwrap();
                let code = i32::from_le_bytes(code_b);
                let _ename = read_str(&mut s);
                let msg = read_str(&mut s);
                Some((code, msg))
            }
            5 => None,
            other => panic!("unexpected CH native packet type {other}"),
        };
        let (ch_code, ch_msg) = ch_err.expect("CH native must return ServerException");
        assert_eq!(
            ch_code, CH_ERR_UNKNOWN_EXCEPTION,
            "CH native must return server exception code (not syntax error), got {ch_code}: {ch_msg}"
        );
        assert_sanitized_protocol_error(&ch_msg, &chunk_hex, "ClickHouse Native TCP");
    }

    // 4. PGwire -> ErrorResponse with SQLSTATE 58030 (not 42000), no chunk hash leaked.
    let pg_srv = spawn_pgwire_server(db2, "127.0.0.1:0").unwrap();
    {
        let mut s = TcpStream::connect(&pg_srv.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let params = b"user\0postgres\0database\0trajectdb\0\0";
        let total = (8 + params.len()) as u32;
        let mut startup = Vec::new();
        startup.extend_from_slice(&total.to_be_bytes());
        startup.extend_from_slice(&196608u32.to_be_bytes());
        startup.extend_from_slice(params);
        s.write_all(&startup).unwrap();

        let read_pg_msg = |st: &mut TcpStream| -> (u8, Vec<u8>) {
            let mut hdr = [0u8; 5];
            st.read_exact(&mut hdr).unwrap();
            let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
            let mut payload = vec![0u8; len.saturating_sub(4)];
            st.read_exact(&mut payload).unwrap();
            (hdr[0], payload)
        };
        loop {
            let (tag, payload) = read_pg_msg(&mut s);
            if tag == b'Z' {
                break;
            } else if tag == b'E' {
                panic!("PGwire startup failed: {}", String::from_utf8_lossy(&payload));
            }
        }

        let mut qmsg = vec![b'Q'];
        let qbytes = format!("{del_sql}\0");
        qmsg.extend_from_slice(&((4 + qbytes.len()) as u32).to_be_bytes());
        qmsg.extend_from_slice(qbytes.as_bytes());
        s.write_all(&qmsg).unwrap();

        let mut pg_err: Option<(String, String)> = None;
        loop {
            let (tag, payload) = read_pg_msg(&mut s);
            match tag {
                b'E' => pg_err = Some(parse_pg_error_fields(&payload)),
                b'Z' => break,
                _ => {}
            }
        }
        let (sqlstate, pg_msg) = pg_err.expect("PGwire must return ErrorResponse");
        assert_eq!(
            sqlstate, "58030",
            "PGwire must map DbError::Storage to SQLSTATE 58030 (not 42000), got {sqlstate}: {pg_msg}"
        );
        assert_sanitized_protocol_error(&pg_msg, &chunk_hex, "PGwire");
    }
}

#[test]
fn cluster_refuses_search_predicates_sql_and_rest() {
    let tmp = TempDir::new("cluster_search_refusal");
    let db = TrajectDb::open(DbConfig::new(tmp.0.join("db"))).unwrap();
    let base_ns = 1_700_000_000_000_000_000u64;

    for (idx, out) in [
        (0u64, "billing invoice failed"),
        (1, "billing payment retry"),
        (2, "shipping label created"),
    ] {
        let sp = make_payload_span(
            "u1",
            &format!("cluster_sp_{idx}"),
            out,
            SpanStatus::Error,
            base_ns + idx * 1_000,
        );
        db.ingest_span(sp).unwrap();
    }

    for sql in [
        "CLUSTER SPANS K 2 WHERE NOT MATCHES 'billing'",
        "CLUSTER FAILURES K 2 WHERE MATCHES 'billing'",
        "CLUSTER SPANS K 2 WHERE NOT SIMILAR_TO 'billing' TOP 1",
        "CLUSTER SPANS K 2 WHERE NOT TRAJECTORY 'TOOL(x)'",
    ] {
        let err = db
            .query(sql)
            .expect_err(&format!("SQL `{sql}` must be refused"));
        let msg = err.to_string();
        assert!(
            msg.contains("is not supported in CLUSTER WHERE predicates"),
            "unexpected CLUSTER SQL error for `{sql}`: {msg}"
        );
        assert!(
            !msg.to_ascii_lowercase().contains("apply level"),
            "CLUSTER error must not mention apply level: {msg}"
        );
    }

    // REST POST /api/v1/cluster with NOT MATCHES must return 400 with the same refusal message.
    let resp = handle_request(
        &db,
        &HttpRequest {
            method: "POST".into(),
            path: "/api/v1/cluster".into(),
            query: String::new(),
            headers: HashMap::from([("content-type".into(), "application/json".into())]),
            body: br#"{"entity":"spans","k":2,"where":"NOT MATCHES 'billing'"}"#.to_vec(),
        },
    );
    assert_eq!(resp.status, 400);
    let body = String::from_utf8_lossy(&resp.body);
    assert!(
        body.contains("MATCHES is not supported in CLUSTER WHERE predicates"),
        "unexpected REST /api/v1/cluster response: {body}"
    );
}
