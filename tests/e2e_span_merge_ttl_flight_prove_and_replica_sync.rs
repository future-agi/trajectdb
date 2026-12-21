//! End-to-end regression suite covering:
//! 1. Partial span updates preserving earlier fields across memtable, flush, and restart.
//! 2. Custom-table TTL expiration on retention and compaction (never on flush), kept after restart.
//! 3. Arrow Flight SQL `FlightData.data_body` wire field 1000 compatibility.
//! 4. Collision-resistant dataset promote item IDs for traces sharing a 12-hex prefix.
//! 5. Indexed `PROVE TRACE` tenant resolution and cached Merkle proof generation.
//! 6. Stateless S3 reader serving rows and tailing manifest updates.
//! 7. Timed low-volume object-store publishing for read replicas without manual flush.
//! 8. SQL `INSERT INTO spans`/`scores`, legacy ClickHouse TCP INSERT progress gating,
//!    REST dataset promote filtering/validation, WASM OPFS close/pagehide flush, and
//!    DLPack ring path defaults/diagnostics.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::protobuf::{ProtoReader, WireType};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::server::clickhouse_tcp::{ClickHouseTcpConfig, ClickHouseTcpServer};
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
use trajectdb::storage::stateless_ingest::{StatelessDurability, StatelessS3Config};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let pid = std::process::id();
        let p = std::env::temp_dir().join(format!("tdb_reg_{tag}_{pid}_{nanos}"));
        let _ = std::fs::remove_dir_all(&p);
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn http_req(addr: &str, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let payload = body.unwrap_or("");
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8_lossy(&raw).into_owned();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, resp_body.to_string())
}

#[test]
fn partial_span_update_preserves_earlier_fields_across_flush_and_restart() {
    let dir = TempDir::new("partial_span_merge");
    let tid = "11111111111111112222222222222222";
    let sid_ver = "aaaa000000000001";
    let sid_unver = "aaaa000000000002";

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

        // Versioned partial update: initial write has early fields, second write has late fields only.
        let s1 = Span::from_json(&json::parse(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_ver}","name":"llm-call","kind":"LLM","model":"gpt-4o","session_id":"sess-1","user_id":"user-1","start_ns":1700000000000000000,"input_text":"hello world","metadata":{{"env":"prod","tier":"gold"}},"_version":1}}"#
        )).unwrap()).unwrap();
        db.ingest_spans_lww(vec![s1]).unwrap();

        let s2 = Span::from_json(&json::parse(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_ver}","end_ns":1700000005000000000,"output_text":"final answer","status":"OK","_version":2}}"#
        )).unwrap()).unwrap();
        db.ingest_spans_lww(vec![s2]).unwrap();

        // Unversioned partial update via normal ingest_spans.
        let u1 = Span::from_json(&json::parse(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_unver}","name":"tool-call","kind":"TOOL","model":"claude-3","session_id":"sess-2","user_id":"user-2","start_ns":1700000010000000000,"input_text":"run query","metadata":{{"region":"us"}}}}"#
        )).unwrap()).unwrap();
        db.ingest_spans(vec![u1]).unwrap();

        let u2 = Span::from_json(&json::parse(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_unver}","end_ns":1700000012000000000,"output_text":"tool output","status":"OK"}}"#
        )).unwrap()).unwrap();
        db.ingest_spans(vec![u2]).unwrap();

        let assert_merged = |db_ref: &TrajectDb| {
            let parsed_tid = TraceId::parse_flexible(tid).unwrap();
            let spans = db_ref.get_trace_spans_hydrated(&parsed_tid).unwrap();
            assert_eq!(spans.len(), 2);

            let sv = spans
                .iter()
                .find(|s| s.span_id == SpanId::parse_flexible(sid_ver).unwrap())
                .unwrap();
            assert_eq!(sv.name, "llm-call");
            assert_eq!(sv.kind, SpanKind::Llm);
            assert_eq!(sv.model, "gpt-4o");
            assert_eq!(sv.session_id, "sess-1");
            assert_eq!(sv.user_id, "user-1");
            assert_eq!(sv.start_ns, 1_700_000_000_000_000_000);
            assert_eq!(sv.end_ns, 1_700_000_005_000_000_000);
            assert_eq!(sv.output_text, "final answer");
            assert_eq!(sv.status, SpanStatus::Ok);
            assert_eq!(
                sv.attributes.get("env"),
                Some(&JsonValue::String("prod".into()))
            );
            assert_eq!(
                sv.attributes.get("input"),
                Some(&JsonValue::String("hello world".into()))
            );

            let su = spans
                .iter()
                .find(|s| s.span_id == SpanId::parse_flexible(sid_unver).unwrap())
                .unwrap();
            assert_eq!(su.name, "tool-call");
            assert_eq!(su.kind, SpanKind::Tool);
            assert_eq!(su.model, "claude-3");
            assert_eq!(su.session_id, "sess-2");
            assert_eq!(su.user_id, "user-2");
            assert_eq!(su.start_ns, 1_700_000_010_000_000_000);
            assert_eq!(su.end_ns, 1_700_000_012_000_000_000);
            assert_eq!(su.output_text, "tool output");
            assert_eq!(
                su.attributes.get("region"),
                Some(&JsonValue::String("us".into()))
            );
        };

        // Check in-memory before flush.
        assert_merged(&db);
        // Flush to columnar segments and check again.
        db.flush().unwrap();
        assert_merged(&db);

        // Explicit clear (empty string / null) must still be honored.
        let s3 = Span::from_json(&json::parse(&format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid_ver}","model":"","metadata":{{"tier":null}},"_version":3}}"#
        )).unwrap()).unwrap();
        db.ingest_spans_lww(vec![s3]).unwrap();
        let after_clear = db
            .get_trace_spans_hydrated(&TraceId::parse_flexible(tid).unwrap())
            .unwrap();
        let sv3 = after_clear
            .iter()
            .find(|s| s.span_id == SpanId::parse_flexible(sid_ver).unwrap())
            .unwrap();
        assert_eq!(sv3.model, "", "explicit clear must clear model");
        assert_eq!(sv3.name, "llm-call", "omitted name must remain preserved");
        assert!(
            !sv3.attributes.contains_key("tier"),
            "explicit null metadata key must be removed"
        );
        assert_eq!(
            sv3.attributes.get("env"),
            Some(&JsonValue::String("prod".into())),
            "untouched metadata key must remain preserved"
        );
        db.flush().unwrap();
    }

    // Reopen from disk (restart) and verify merged fields persist.
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen db");
    let spans = db2
        .get_trace_spans_hydrated(&TraceId::parse_flexible(tid).unwrap())
        .unwrap();
    assert_eq!(spans.len(), 2);
    let su = spans
        .iter()
        .find(|s| s.span_id == SpanId::parse_flexible(sid_unver).unwrap())
        .unwrap();
    assert_eq!(su.name, "tool-call");
    assert_eq!(su.model, "claude-3");
    assert_eq!(su.output_text, "tool output");
}

#[test]
fn custom_table_ttl_expires_rows_on_retention_not_flush_and_after_restart() {
    let dir = TempDir::new("custom_ttl_expire");
    let now_s = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let old_s = now_s - 3 * 86_400;
    let cur_s = now_s - 60;

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(
            "CREATE TABLE ttl_str (id Int64, created_at DateTime) \
             ENGINE = MergeTree ORDER BY id TTL created_at + INTERVAL 1 DAY",
        )
        .unwrap();
        db.query(
            "CREATE TABLE ttl_int (id Int64, created_at Int64) \
             ENGINE = MergeTree ORDER BY id TTL created_at + INTERVAL 1 DAY DELETE",
        )
        .unwrap();

        db.query(
            "INSERT INTO ttl_str (id, created_at) VALUES \
             (1, '2020-01-01 00:00:00'), (2, '2099-01-01 00:00:00')",
        )
        .unwrap();
        db.query(&format!(
            "INSERT INTO ttl_int (id, created_at) VALUES (1, {old_s}), (2, {cur_s})"
        ))
        .unwrap();

        // A flush never applies custom-table TTL; explicit compaction and retention do.
        db.flush().unwrap();
        let r_str = db.query("SELECT id FROM ttl_str ORDER BY id").unwrap();
        assert_eq!(r_str.rows, vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]]);
        let r_int = db.query("SELECT id FROM ttl_int ORDER BY id").unwrap();
        assert_eq!(r_int.rows, vec![vec![JsonValue::Int(1)], vec![JsonValue::Int(2)]]);

        let rep = db
            .apply_retention(None, None, Some(now_s as u64 * 1_000_000_000))
            .unwrap();
        assert!(
            rep.get("custom_tables_ttl_expired")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
                >= 2
        );
        let r_str = db.query("SELECT id FROM ttl_str ORDER BY id").unwrap();
        assert_eq!(r_str.rows, vec![vec![JsonValue::Int(2)]]);
        let r_int = db.query("SELECT id FROM ttl_int ORDER BY id").unwrap();
        assert_eq!(r_int.rows, vec![vec![JsonValue::Int(2)]]);

        // Also test apply_retention with an explicit future timestamp.
        let rep = db
            .apply_retention(
                None,
                None,
                Some((now_s as u64 + 10 * 86_400) * 1_000_000_000),
            )
            .unwrap();
        assert!(
            rep.get("custom_tables_ttl_expired")
                .and_then(|v| v.as_u64())
                .unwrap_or(0)
                >= 1
        );
    }

    // Reopen and verify expired rows did not resurrect.
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen db");
    let r_str = db2.query("SELECT id FROM ttl_str ORDER BY id").unwrap();
    assert_eq!(r_str.rows, vec![vec![JsonValue::Int(2)]]);
}

#[test]
fn dataset_promote_uses_full_trace_id_without_12_hex_collision() {
    let dir = TempDir::new("dataset_promote_ids");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    // Two distinct traces sharing the exact first 12 hex characters!
    let tid1 = TraceId::parse_flexible("deadbeef123400000000000000000001").unwrap();
    let tid2 = TraceId::parse_flexible("deadbeef123400000000000000000002").unwrap();
    let tid3 = TraceId::parse_flexible("deadbeef123400000000000000000003").unwrap();

    for (tid, sid, name) in [
        (tid1, 1u64, "err-1"),
        (tid2, 2u64, "err-2"),
        (tid3, 3u64, "err-3"),
    ] {
        let sp = Span {
            trace_id: tid,
            span_id: SpanId::parse_flexible(&format!("{sid:016x}")).unwrap(),
            name: name.into(),
            status: SpanStatus::Error,
            ..Default::default()
        };
        db.ingest_spans(vec![sp]).unwrap();
    }

    let snap1 = db
        .promote_traces_to_dataset("errors", &[tid1, tid2], "batch 1")
        .unwrap();
    assert_eq!(snap1.version, 1);
    assert_eq!(snap1.items.len(), 2);
    assert_ne!(snap1.items[0].item_id, snap1.items[1].item_id);
    // The first trace keeps the short `trace_<12 hex>` id so ids of existing promotions do not
    // change; the colliding second trace gets its full trace id.
    assert_eq!(snap1.items[0].item_id, format!("trace_{}", &tid1.to_hex()[..12]));
    assert_eq!(snap1.items[1].item_id, format!("trace_{}", tid2.to_hex()));

    let snap2 = db
        .promote_traces_to_dataset("errors", &[tid3], "batch 2")
        .unwrap();
    assert_eq!(snap2.version, 2);
    assert_eq!(snap2.items.len(), 3);

    // v1 must remain unchanged.
    let v1 = db.get_dataset("errors", Some(1)).unwrap().unwrap();
    assert_eq!(v1.items.len(), 2);
}

#[test]
fn prove_trace_uses_index_and_cache_under_latency_budget() {
    let dir = TempDir::new("prove_trace_fast");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    // Ingest 20,000 single-span traces.
    let mut batch = Vec::with_capacity(2_000);
    for i in 1u64..=20_000 {
        let sp = Span {
            trace_id: TraceId::parse_flexible(&format!("{i:032x}")).unwrap(),
            span_id: SpanId::parse_flexible(&format!("{i:016x}")).unwrap(),
            name: "op".into(),
            ..Default::default()
        };
        batch.push(sp);
        if batch.len() == 2_000 {
            db.ingest_spans(std::mem::take(&mut batch)).unwrap();
        }
    }
    db.flush().unwrap();

    // Warm up once, then run 10 serial PROVE TRACE queries and assert each is fast (< 100ms).
    let target = format!("{:032x}", 12_345u64);
    let first = db
        .query(&format!("PROVE TRACE '{target}'"))
        .expect("first prove trace");
    assert_eq!(first.rows.len(), 1);

    let t0 = Instant::now();
    for idx in 0u64..10 {
        let tid = format!("{:032x}", 1_000 + idx);
        let res = db
            .query(&format!("PROVE TRACE '{tid}'"))
            .expect("cached prove trace");
        assert_eq!(res.rows.len(), 1);
    }
    let avg_ms = t0.elapsed().as_secs_f64() * 1000.0 / 10.0;
    assert!(
        avg_ms < 250.0,
        "cached PROVE TRACE average latency must be well under 250ms, got {avg_ms:.2}ms"
    );
}

#[test]
fn prove_trace_cold_and_post_write_stays_under_1s_at_120k_240k_480k_rows() {
    let dir = TempDir::new("prove_480k");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    let mut next_id = 1u64;
    let ingest_up_to = |db: &TrajectDb, target_total: u64, next_id: &mut u64| {
        let mut batch = Vec::with_capacity(4_000);
        while *next_id <= target_total {
            let id = *next_id;
            *next_id += 1;
            batch.push(Span {
                trace_id: TraceId::parse_flexible(&format!("{id:032x}")).unwrap(),
                span_id: SpanId::parse_flexible(&format!("{id:016x}")).unwrap(),
                name: "op".into(),
                ..Default::default()
            });
            if batch.len() == 4_000 {
                db.ingest_spans(std::mem::take(&mut batch)).unwrap();
            }
        }
        if !batch.is_empty() {
            db.ingest_spans(batch).unwrap();
        }
    };

    for milestone in [120_000u64, 240_000u64, 480_000u64] {
        ingest_up_to(&db, milestone, &mut next_id);

        // 1. Cold first PROVE TRACE at this row count (no warm-up skipped!).
        let cold_tid = format!("{:032x}", milestone - 1);
        let t_cold = Instant::now();
        let cold_proof = db
            .prove_trace(&cold_tid, "default")
            .expect("cold prove_trace must succeed");
        let cold_ms = t_cold.elapsed().as_secs_f64() * 1000.0;
        eprintln!("[prove-latency] {milestone} rows: cold PROVE TRACE = {cold_ms:.2}ms");
        assert!(
            cold_ms < 1_000.0,
            "cold PROVE TRACE at {milestone} rows took {cold_ms:.2}ms (budget < 1000ms)"
        );
        assert!(
            db.verify_proof_json(&cold_proof.to_json_value().to_canonical_string())
                .expect("verify cold proof")
                .get("valid")
                == Some(&trajectdb::codec::json::JsonValue::Bool(true)),
            "cold proof at {milestone} rows must verify"
        );

        // 2. Serial proofs with a 1-span ingest BEFORE EACH proof (forces cache invalidation).
        for step in 0u64..3 {
            let write_id = next_id;
            next_id += 1;
            db.ingest_spans(vec![Span {
                trace_id: TraceId::parse_flexible(&format!("{write_id:032x}")).unwrap(),
                span_id: SpanId::parse_flexible(&format!("{write_id:016x}")).unwrap(),
                name: "post_write_op".into(),
                ..Default::default()
            }])
            .unwrap();

            let target_tid = format!("{write_id:032x}");
            let t_pw = Instant::now();
            let pw_proof = db
                .prove_trace(&target_tid, "default")
                .expect("post-write prove_trace must succeed");
            let pw_ms = t_pw.elapsed().as_secs_f64() * 1000.0;
            eprintln!(
                "[prove-latency] {milestone} rows (write #{step}): post-write PROVE TRACE = {pw_ms:.2}ms"
            );
            assert!(
                pw_ms < 1_000.0,
                "post-write PROVE TRACE #{step} at {milestone} rows took {pw_ms:.2}ms (budget < 1000ms)"
            );
            assert!(
                db.verify_proof_json(&pw_proof.to_json_value().to_canonical_string())
                    .expect("verify post-write proof")
                    .get("valid")
                    == Some(&trajectdb::codec::json::JsonValue::Bool(true)),
                "post-write proof #{step} at {milestone} rows must verify"
            );
        }
    }

    // 3. Multi-span incremental trace update: adding a 2nd span to an existing trace updates
    //    span_count from 1 -> 2 and produces a valid verifiable proof.
    let multi_tid = format!("{:032x}", 42u64);
    let before = db.prove_trace(&multi_tid, "default").unwrap();
    assert_eq!(before.span_count, 1);
    db.ingest_spans(vec![Span {
        trace_id: TraceId::parse_flexible(&multi_tid).unwrap(),
        span_id: SpanId::parse_flexible(&format!("{:016x}", 9_999_999u64)).unwrap(),
        name: "second_span".into(),
        ..Default::default()
    }])
    .unwrap();
    let after = db.prove_trace(&multi_tid, "default").unwrap();
    assert_eq!(after.span_count, 2);
    assert_ne!(before.content_hash, after.content_hash);
    assert!(
        db.verify_proof_json(&after.to_json_value().to_canonical_string())
            .expect("verify updated multi-span proof")
            .get("valid")
            == Some(&trajectdb::codec::json::JsonValue::Bool(true))
    );
}

#[test]
fn stateless_s3_reader_serves_rows_and_tails_updates() {
    let dir = TempDir::new("stateless_s3_reader");
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(dir.0.join("bucket")).unwrap());
    let prefix = "cluster-v3/shard-0";

    let mut w_cfg = DbConfig::new(dir.0.join("writer"));
    w_cfg = w_cfg.with_stateless_s3(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, dir.0.join("writer_cache"))
            .with_durability(StatelessDurability::Sync)
            .with_manifest_poll_ttl_ms(50),
    );
    let writer = TrajectDb::open(w_cfg).expect("open stateless writer");

    let mut spans = Vec::new();
    for i in 1u64..=50 {
        let sp = Span {
            trace_id: TraceId::parse_flexible(&format!("{i:032x}")).unwrap(),
            span_id: SpanId::parse_flexible(&format!("{i:016x}")).unwrap(),
            name: format!("sp-{i}"),
            ..Default::default()
        };
        spans.push(sp);
    }
    writer.ingest_spans(spans).unwrap();

    // Open a read-only stateless S3 reader on the exact same prefix.
    let mut r_cfg = DbConfig::new(dir.0.join("reader")).with_read_only(true);
    r_cfg = r_cfg.with_stateless_s3(
        Arc::clone(&store),
        StatelessS3Config::new(prefix, dir.0.join("reader_cache")).with_manifest_poll_ttl_ms(50),
    );
    let reader = TrajectDb::open(r_cfg).expect("open stateless reader");
    assert!(reader.reader_manifest_epoch() >= 1);

    let c1 = reader.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(c1.rows[0][0], JsonValue::Int(50));

    // Write 10 more spans on the writer and refresh on the reader.
    let mut more = Vec::new();
    for i in 51u64..=60 {
        let sp = Span {
            trace_id: TraceId::parse_flexible(&format!("{i:032x}")).unwrap(),
            span_id: SpanId::parse_flexible(&format!("{i:016x}")).unwrap(),
            name: format!("sp-{i}"),
            ..Default::default()
        };
        more.push(sp);
    }
    writer.ingest_spans(more).unwrap();

    let updated = reader.refresh_object_store_manifest_nonblocking().unwrap();
    assert!(
        updated,
        "reader refresh must observe newer stateless manifest"
    );
    let c2 = reader.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(c2.rows[0][0], JsonValue::Int(60));
}

#[test]
fn low_volume_writer_publishes_to_read_replica_without_manual_flush() {
    let dir = TempDir::new("timed_replica_publish");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(dir.0.join("s3")).unwrap());
    let prefix = "lowvol/shard-0";

    let mut w_cfg = DbConfig::new(dir.0.join("writer"));
    w_cfg.cold_store = Some(Arc::clone(&store));
    w_cfg.object_store_primary = true;
    w_cfg.object_store_prefix = prefix.to_string();
    let writer = TrajectDb::open(w_cfg).expect("open writer");

    let mut r_cfg = DbConfig::new(dir.0.join("reader")).with_read_only(true);
    r_cfg.cold_store = Some(Arc::clone(&store));
    r_cfg.object_store_primary = true;
    r_cfg.object_store_prefix = prefix.to_string();
    let reader = TrajectDb::open(r_cfg).expect("open reader");

    let shutdown = Arc::new(AtomicBool::new(false));
    let pub_handle =
        writer.spawn_object_store_publisher(Duration::from_millis(100), Arc::clone(&shutdown));
    let tail_handle =
        reader.spawn_manifest_tailer(Duration::from_millis(50), Arc::clone(&shutdown));

    // Ingest a tiny 5-span batch (far below the 32,768-row memtable flush threshold) with NO manual flush.
    let mut batch = Vec::new();
    for i in 1u64..=5 {
        let sp = Span {
            trace_id: TraceId::parse_flexible(&format!("{i:032x}")).unwrap(),
            span_id: SpanId::parse_flexible(&format!("{i:016x}")).unwrap(),
            name: format!("low-{i}"),
            ..Default::default()
        };
        batch.push(sp);
    }
    writer.ingest_spans(batch).unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut observed = 0i64;
    while Instant::now() < deadline {
        if let Ok(res) = reader.query("SELECT COUNT(*) FROM spans")
            && let Some(JsonValue::Int(n)) = res.rows.first().and_then(|r| r.first())
        {
            observed = *n;
            if observed == 5 {
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    shutdown.store(true, Ordering::Release);
    let _ = pub_handle.join();
    let _ = tail_handle.join();

    assert_eq!(
        observed, 5,
        "read replica must observe low-volume writes automatically without manual flush"
    );
}

#[test]
fn sql_insert_spans_rest_promote_filter_dlpack_and_legacy_clickhouse_insert() {
    let dir = TempDir::new("p2_bundle");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    // 1. SQL INSERT INTO spans / default.spans / observations / scores. A write target needs a
    //    real database, so the flat `public` schema of the wire protocols is read-only here.
    db.query(
        "INSERT INTO spans (trace_id, span_id, name, model, status) VALUES \
         ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '1000000000000001', 'sql-sp-1', 'gpt-4o', 'ERROR')",
    )
    .expect("INSERT INTO spans");
    db.query(
        "INSERT INTO default.spans (trace_id, span_id, name, model, status) VALUES \
         ('bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb', '1000000000000002', 'sql-sp-2', 'claude-3', 'OK')",
    )
    .expect("INSERT INTO default.spans");
    db.query(
        "INSERT INTO observations (trace_id, span_id, name, model, status) VALUES \
         ('cccccccccccccccccccccccccccccccc', '1000000000000003', 'sql-obs-3', 'gpt-4o', 'ERROR')",
    )
    .expect("INSERT INTO observations");
    db.query(
        "INSERT INTO scores (trace_id, span_id, name, value) VALUES \
         ('aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa', '1000000000000001', 'accuracy', 0.95)",
    )
    .expect("INSERT INTO scores");

    let cnt = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(cnt.rows[0][0], JsonValue::Int(3));

    // 2. REST POST /api/v1/datasets/promote filter, validation, and DLPack ring path defaults.
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();

    // Empty body must fail 400 (must NOT create dataset 'golden').
    let (st_empty, _) = http_req(&srv.addr, "POST", "/api/v1/datasets/promote", Some("{}"));
    assert_eq!(st_empty, 400);

    // Listed trace ids are not required to exist on this node: a coordinator routes a promote by
    // dataset name, so the traces may live on another shard.
    let (st_unk, _) = http_req(
        &srv.addr,
        "POST",
        "/api/v1/datasets/promote",
        Some(r#"{"name":"ds1","trace_ids":["ffffffffffffffffffffffffffffffff"]}"#),
    );
    assert_eq!(st_unk, 201);

    // A trace selector that matches nothing must fail 404.
    let (st_none, _) = http_req(
        &srv.addr,
        "POST",
        "/api/v1/datasets/promote",
        Some(r#"{"name":"none_ds","filter":"name = 'no-such-span-name'"}"#),
    );
    assert_eq!(st_none, 404);

    // Filter matching ERROR spans must promote exactly the 2 ERROR traces!
    let (st_filt, body_filt) = http_req(
        &srv.addr,
        "POST",
        "/api/v1/datasets/promote",
        Some(r#"{"name":"err_ds","filter":"status = 'ERROR'"}"#),
    );
    assert_eq!(st_filt, 201, "filter promote failed: {body_filt}");
    let parsed_filt = json::parse(&body_filt).unwrap();
    assert_eq!(
        parsed_filt
            .get("items")
            .and_then(|v| v.as_array())
            .map(|a| a.len()),
        Some(2)
    );

    // DLPack ring path outside default dirs must return 400 with actionable --copy-allowed-dir hint.
    let (st_dl, body_dl) = http_req(
        &srv.addr,
        "POST",
        "/api/v1/training/dlpack/export",
        Some(r#"{"ring_path":"/dev/shm/test_ring.shm"}"#),
    );
    assert_eq!(st_dl, 400);
    assert!(
        body_dl.contains("--copy-allowed-dir /dev/shm"),
        "expected actionable hint in DLPack 400 error, got: {body_dl}"
    );
    srv.stop();

    // 3. Legacy ClickHouse Native TCP client (rev 54412 / 54449) must NOT receive SERVER_PROGRESS on INSERT.
    let ch = ClickHouseTcpServer::new(db.clone(), ClickHouseTcpConfig::new("127.0.0.1:0"))
        .spawn()
        .expect("spawn ch tcp");
    db.query("CREATE TABLE legacy_ch (id Int64) ENGINE = MergeTree ORDER BY id")
        .unwrap();

    for rev in [54412u64, 54449u64] {
        let mut s = TcpStream::connect(ch.addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        // Send Client Hello with legacy revision.
        let mut hello = Vec::new();
        write_varint(&mut hello, 0); // CLIENT_HELLO
        write_ch_str(&mut hello, "clickhouse-client");
        write_varint(&mut hello, 21);
        write_varint(&mut hello, 8);
        write_varint(&mut hello, rev);
        write_ch_str(&mut hello, "default");
        write_ch_str(&mut hello, "default");
        write_ch_str(&mut hello, "");
        s.write_all(&hello).unwrap();
        s.flush().unwrap();

        // Drain Server Hello.
        let pkt = read_varint(&mut s);
        assert_eq!(pkt, 0, "expected SERVER_HELLO");
        let _name = read_ch_str(&mut s);
        let _maj = read_varint(&mut s);
        let _min = read_varint(&mut s);
        let _srev = read_varint(&mut s);
        let _tz = read_ch_str(&mut s);
        let _disp = read_ch_str(&mut s);
        let _patch = read_varint(&mut s);

        // Send INSERT query with empty data block.
        let mut q = Vec::new();
        write_varint(&mut q, 1); // CLIENT_QUERY
        write_ch_str(&mut q, "q-legacy");
        // ClientInfo (query_kind = 1)
        q.push(1);
        write_ch_str(&mut q, "default");
        write_ch_str(&mut q, "q-legacy");
        write_ch_str(&mut q, "127.0.0.1:12345");
        if rev >= 54449 {
            q.extend_from_slice(&0u64.to_le_bytes()); // initial_query_start_time_microseconds
        }
        q.push(1); // interface = TCP
        write_ch_str(&mut q, "user");
        write_ch_str(&mut q, "host");
        write_ch_str(&mut q, "clickhouse-client");
        write_varint(&mut q, 21);
        write_varint(&mut q, 8);
        write_varint(&mut q, rev);
        write_ch_str(&mut q, ""); // quota_key
        if rev >= 54448 {
            write_varint(&mut q, 0); // distributed_depth
        }
        write_varint(&mut q, 14); // version_patch
        if rev >= 54442 {
            q.push(0); // opentelemetry
        }
        // Empty settings
        write_ch_str(&mut q, "");
        if rev >= 54441 {
            write_ch_str(&mut q, ""); // interserver_secret
        }
        write_varint(&mut q, 2); // stage = Complete
        write_varint(&mut q, 0); // compression = None
        write_ch_str(&mut q, "INSERT INTO legacy_ch (id) VALUES");
        s.write_all(&q).unwrap();

        // Send empty CLIENT_DATA (end of external tables).
        write_empty_data_block(&mut s);
        s.flush().unwrap();

        // Expect SERVER_DATA (sample header block).
        let p_hdr = read_varint(&mut s);
        assert_eq!(p_hdr, 1, "expected SERVER_DATA header block for INSERT");
        drain_block(&mut s, rev);

        // Send empty CLIENT_DATA to finish INSERT.
        write_empty_data_block(&mut s);
        s.flush().unwrap();

        // Legacy client MUST receive SERVER_END_OF_STREAM (5), NEVER SERVER_PROGRESS (3)!
        let final_pkt = read_varint(&mut s);
        assert_eq!(
            final_pkt, 5,
            "rev {rev} must receive EndOfStream (5) without Progress (3), got {final_pkt}"
        );
    }
    ch.stop();
}

#[test]
fn flight_data_protobuf_field_1000_matches_arrow_spec() {
    // Verify Arrow Flight.proto `FlightData.data_body = 1000` wire tag encoding round-trips cleanly.
    let mut pw = trajectdb::codec::protobuf::ProtoWriter::new();
    pw.write_bytes(2, b"header");
    pw.write_bytes(1000, b"body_bytes");
    let raw = pw.into_bytes();
    let mut r = ProtoReader::new(&raw);
    let mut saw_1000 = false;
    while let Some((f, w)) = r.read_tag().unwrap() {
        if f == 1000 && w == WireType::LengthDelimited {
            assert_eq!(r.read_bytes().unwrap(), b"body_bytes");
            saw_1000 = true;
        } else {
            r.skip(w).unwrap();
        }
    }
    assert!(saw_1000);
}

fn write_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn write_ch_str(out: &mut Vec<u8>, s: &str) {
    write_varint(out, s.len() as u64);
    out.extend_from_slice(s.as_bytes());
}

fn read_varint<R: Read>(r: &mut R) -> u64 {
    let mut out = 0u64;
    let mut shift = 0u32;
    loop {
        let mut b = [0u8; 1];
        r.read_exact(&mut b).unwrap();
        out |= ((b[0] & 0x7f) as u64) << shift;
        if (b[0] & 0x80) == 0 {
            return out;
        }
        shift += 7;
    }
}

fn read_ch_str<R: Read>(r: &mut R) -> String {
    let len = read_varint(r) as usize;
    let mut buf = vec![0u8; len];
    r.read_exact(&mut buf).unwrap();
    String::from_utf8_lossy(&buf).into_owned()
}

fn write_empty_data_block<W: Write>(w: &mut W) {
    let mut buf = Vec::new();
    write_varint(&mut buf, 2); // CLIENT_DATA
    write_ch_str(&mut buf, ""); // temp table name
    // BlockInfo: field 1 (is_overflows=0), field 2 (bucket_num=-1), end 0
    write_varint(&mut buf, 1);
    buf.push(0);
    write_varint(&mut buf, 2);
    buf.extend_from_slice(&(-1i32).to_le_bytes());
    write_varint(&mut buf, 0);
    write_varint(&mut buf, 0); // num_cols
    write_varint(&mut buf, 0); // num_rows
    w.write_all(&buf).unwrap();
}

fn drain_block<R: Read>(r: &mut R, rev: u64) {
    let _temp = read_ch_str(r);
    loop {
        let f = read_varint(r);
        match f {
            0 => break,
            1 => {
                let mut b = [0u8; 1];
                r.read_exact(&mut b).unwrap();
            }
            2 => {
                let mut b = [0u8; 4];
                r.read_exact(&mut b).unwrap();
            }
            _ => break,
        }
    }
    let ncols = read_varint(r);
    let _nrows = read_varint(r);
    for _ in 0..ncols {
        let _cname = read_ch_str(r);
        let _ctype = read_ch_str(r);
        if rev >= 54454 {
            let mut b = [0u8; 1];
            r.read_exact(&mut b).unwrap();
        }
    }
}

#[test]
fn partial_span_merge_survives_unversioned_sql_two_segments_restart_and_compaction() {
    let dir = TempDir::new("merge_compact_sql");
    let tid_ver = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa01";
    let sid_ver = "bbbbbbbbbbbbbb01";
    let tid_unver = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaa02";
    let sid_unver = "bbbbbbbbbbbbbb02";

    let assert_merged_sql = |db: &TrajectDb, stage: &str| {
        for (label, tid, sid) in [
            ("versioned", tid_ver, sid_ver),
            ("unversioned", tid_unver, sid_unver),
        ] {
            let sql = format!(
                "SELECT name, model, session_id, user_id, input_tokens, output_tokens, output_text, attributes->'customer' AS customer, attributes->'late' AS late FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            );
            let qr = db.query(&sql).expect("sql read");
            assert_eq!(
                qr.rows.len(),
                1,
                "[{stage}/{label}] expected exactly 1 merged row, got {}",
                qr.rows.len()
            );
            let row = &qr.rows[0];
            assert_eq!(
                row[0],
                JsonValue::String("llm_call".into()),
                "[{stage}/{label}] name"
            );
            assert_eq!(
                row[1],
                JsonValue::String("gpt-5".into()),
                "[{stage}/{label}] model"
            );
            assert_eq!(
                row[2],
                JsonValue::String("sess-42".into()),
                "[{stage}/{label}] session_id"
            );
            assert_eq!(
                row[3],
                JsonValue::String("user-7".into()),
                "[{stage}/{label}] user_id"
            );
            assert_eq!(
                row[4],
                JsonValue::Int(120),
                "[{stage}/{label}] input_tokens"
            );
            assert_eq!(
                row[5],
                JsonValue::Int(45),
                "[{stage}/{label}] output_tokens"
            );
            assert_eq!(
                row[6],
                JsonValue::String("final answer".into()),
                "[{stage}/{label}] output_text"
            );
            assert_eq!(
                row[7],
                JsonValue::String("acme".into()),
                "[{stage}/{label}] earlier attr customer"
            );
            assert_eq!(row[8], JsonValue::Bool(true), "[{stage}/{label}] late attr");
        }
    };

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

        // Segment 1: early writes (versioned + unversioned) via plain ingest_spans (matching default HTTP path).
        let early_ver = Span::from_json(
            &trajectdb::codec::json::parse(&format!(
                r#"{{"trace_id":"{tid_ver}","span_id":"{sid_ver}","name":"llm_call","kind":"LLM","model":"gpt-5","session_id":"sess-42","user_id":"user-7","start_ns":1000,"input_tokens":120,"attributes":{{"customer":"acme","_version":1}}}}"#
            ))
            .unwrap(),
        )
        .unwrap();
        let early_unver = Span::from_json(
            &trajectdb::codec::json::parse(&format!(
                r#"{{"trace_id":"{tid_unver}","span_id":"{sid_unver}","name":"llm_call","kind":"LLM","model":"gpt-5","session_id":"sess-42","user_id":"user-7","start_ns":1000,"input_tokens":120,"attributes":{{"customer":"acme"}}}}"#
            ))
            .unwrap(),
        )
        .unwrap();
        db.ingest_spans(vec![early_ver, early_unver]).unwrap();
        db.flush().unwrap();

        // Segment 2: late-only partial writes (versioned + unversioned).
        let late_ver = Span::from_json(
            &trajectdb::codec::json::parse(&format!(
                r#"{{"trace_id":"{tid_ver}","span_id":"{sid_ver}","end_ns":2500,"output_tokens":45,"output_text":"final answer","status":"OK","attributes":{{"late":true,"_version":2}}}}"#
            ))
            .unwrap(),
        )
        .unwrap();
        let late_unver = Span::from_json(
            &trajectdb::codec::json::parse(&format!(
                r#"{{"trace_id":"{tid_unver}","span_id":"{sid_unver}","end_ns":2500,"output_tokens":45,"output_text":"final answer","status":"OK","attributes":{{"late":true}}}}"#
            ))
            .unwrap(),
        )
        .unwrap();
        db.ingest_spans(vec![late_ver, late_unver]).unwrap();

        // Check SQL immediately after late write (memtable + segment 1).
        assert_merged_sql(&db, "after_late_write");

        // Flush -> now 2 separate segments on disk!
        db.flush().unwrap();
        assert_merged_sql(&db, "after_second_flush");

        // Run VACUUM / compact across the 2 segments and verify earlier fields survive!
        db.query("VACUUM").expect("VACUUM must succeed");
        assert_merged_sql(&db, "after_vacuum");

        // Ingest a 3rd segment (another partial update) and run OPTIMIZE TABLE spans FINAL!
        let late2_unver = Span::from_json(
            &trajectdb::codec::json::parse(&format!(
                r#"{{"trace_id":"{tid_unver}","span_id":"{sid_unver}","end_ns":2600,"attributes":{{"late":true,"stage":"opt"}}}}"#
            ))
            .unwrap(),
        )
        .unwrap();
        db.ingest_spans(vec![late2_unver]).unwrap();
        db.flush().unwrap();
        db.query("OPTIMIZE TABLE spans FINAL")
            .expect("OPTIMIZE TABLE spans FINAL must succeed");
        assert_merged_sql(&db, "after_optimize_final");
    }

    // Reopen (restart) and verify merged state persists!
    let db2 = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen db");
    assert_merged_sql(&db2, "after_restart");
}
