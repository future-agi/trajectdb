//! Adversarial Regression Suite for TrajectDB v1.11.0 Red Team 3 (Track 3 Streaming Hardening)
//! plus RT5 Streaming-Layer Helpers (Query-String Redaction & `ingest_batch_global`).
//!
//! Proves all 20 fixes:
//! - RT3-P0-1: TDE downgrade bypass blocked in `load_sealed_envelope`
//! - RT3-P0-2: Multi-batch Kafka Zstd zip-bomb OOM blocked in `decode_record_batches`
//! - RT3-P0-3: HTTP header injection via `sink_id` and `delivery_id` blocked
//! - RT3-P0-4: Inverted `time_range` returns `InvalidArgument` (zero `BTreeMap::range` panic)
//! - RT3-P0-5: `replay_dlq` preserves all tenants' DLQ entries on error
//! - RT3-P0-6: Cross-tenant CDC sink hijack & DLQ exfiltration blocked
//! - RT3-P0-7: Ordered Kafka/NATS ingest and commit (`poll_*_with_ingest`), full-batch decode before
//!   `+ACK`, staged checkpoint commit, and out-of-order JetStream sequence tracking
//! - RT3-P1-1: Kafka RecordBatch v2 bounded sub-reader prevents cursor rewind past `rec_end`
//! - RT3-P1-2: Strict JetStream `[A-Za-z0-9_-]` ident, strict publish subject, ASCII-only split
//! - RT3-P1-3: NATS client fails closed when server requires TLS and `use_tls == false`
//! - RT3-P1-4: RFC 9110 `tchar` header names, control-char & reserved header rejection pre-write
//! - RT3-P1-5: Complete IPv6 SSRF blocklist (RFC 8215 NAT64, SIIT, 6to4, Teredo, Benchmarking)
//! - RT3-P1-6: `can_accelerate_query` skips overflow views; `Avg` satisfied only by `RollupMetricSpec::Avg`
//! - RT3-P1-7: Attribute prefix stripping preserves original attribute key case
//! - RT3-P1-8: RollupViewDef caps, 4 KiB dim cap, snapshot size/variant/duplicate/active_groups checks
//! - RT3-P1-9: Wall-clock `Instant` deadlines on NATS & webhook loops, NATS control frame caps &
//!   unrecognized line rejection, O(N) webhook `\r\n\r\n` scan
//! - RT3-P1-10: `KafkaProduce` `acks in {-1,1}` / `partition >= 0`; `produce_with_version` `acks == 0` no-wait
//! - RT3-P1-11: Cross-tenant `register_source` hijack blocked; `remove_source` purges checkpoints
//! - RT5-P1-3: Webhook URL query-string auto-redaction and `has_secrets()` / `contains_secrets()`
//! - RT5-P1-5: `IncrementalRollupEngine::ingest_batch_global` preserves tenant/org/workspace attributes

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::crypto::crc32c::{crc32c, crc32c_append};
use trajectdb::error::DbError;
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::streaming::cdc_sink::{
    CdcOp, CdcRecord, CdcSinkDef, CdcSinkManager, CdcSinkTarget, CDC_SINK_MAGIC,
};
use trajectdb::streaming::incremental_mv::{
    IncrementalRollupEngine, QueryAccelerationCandidate, RollupFilter, RollupMetricRequest,
    RollupMetricSpec, RollupQueryRequest, RollupViewDef, INCREMENTAL_MV_MAGIC,
    MAX_DIM_VALUE_BYTES, MAX_GROUPS_PER_VIEW_CAP, MAX_GROUP_BY_FIELDS, MAX_SNAPSHOT_VIEWS,
    MAX_WHERE_FILTERS,
};
use trajectdb::streaming::kafka_nats::{
    decode_record_batches, decode_stream_payload_to_spans, encode_record_batch_v2, KafkaClientConfig, KafkaProduceRecord,
    KafkaWireClient, KafkaWireReader, KafkaWireWriter, NatsClientConfig, NatsJetStreamClient,
    OffsetCheckpointStore, PayloadFormat, StreamSourceCatalog, StreamSourceDef, StreamSourceKind,
    KAFKA_API_FETCH, KAFKA_API_FIND_COORDINATOR, KAFKA_API_LIST_OFFSETS, KAFKA_API_OFFSET_COMMIT,
    KAFKA_API_OFFSET_FETCH, MAX_KAFKA_FRAME_BYTES, MAX_KAFKA_RECORDS_PER_BATCH,
};
use trajectdb::streaming::{
    is_forbidden_ssrf_ip, load_sealed_envelope, save_sealed_envelope, SecretString,
    MAX_STREAMING_STATE_FILE_BYTES,
};

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_rt3_{prefix}_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        fs::create_dir_all(&dir).expect("create temp dir");
        Self { path: dir }
    }

    fn path(&self) -> &std::path::Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn test_keyring() -> KeyRing {
    KeyRing::new(1, [0x5A; 32])
}

fn make_span(tenant: &str, org: &str, model: &str, start_ns: u64, dur_ms: f64, cost: f64) -> Span {
    let mut attrs = BTreeMap::new();
    if !tenant.is_empty() {
        attrs.insert("project_id".into(), JsonValue::String(tenant.to_string()));
        attrs.insert("tenant_id".into(), JsonValue::String(tenant.to_string()));
    }
    if !org.is_empty() {
        attrs.insert("org_id".into(), JsonValue::String(org.to_string()));
    }
    Span {
        trace_id: TraceId([1u8; 16]),
        span_id: SpanId([2u8; 8]),
        name: "agent.step".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: model.to_string(),
        provider: "anthropic".to_string(),
        agent_name: "planner".to_string(),
        start_ns,
        end_ns: start_ns.saturating_add((dur_ms * 1_000_000.0) as u64),
        cost_usd: cost,
        input_tokens: 100,
        output_tokens: 50,
        attributes: attrs,
        ..Default::default()
    }
}

fn build_sealed_plaintext_envelope(magic: &[u8; 6], body: &[u8]) -> Vec<u8> {
    let mut header = [0u8; 12];
    header[0..6].copy_from_slice(magic);
    header[6] = 0; // plaintext flags
    header[7] = 1; // version 1
    header[8..12].copy_from_slice(&(body.len() as u32).to_le_bytes());
    let checksum = crc32c_append(crc32c(&header), body);
    let mut out = Vec::with_capacity(16 + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(body);
    out
}

fn build_zstd_record_batch_v2(
    base_offset: i64,
    records_count: i32,
    uncompressed_records_bytes: &[u8],
) -> Vec<u8> {
    let compressed = zstd::stream::encode_all(uncompressed_records_bytes, 1).expect("zstd encode");
    let mut crc_region = KafkaWireWriter::with_capacity(40 + compressed.len());
    crc_region.write_i16(4); // attributes = zstd (codec 4)
    crc_region.write_i32((records_count - 1).max(0));
    crc_region.write_i64(1_700_000_000_000);
    crc_region.write_i64(1_700_000_000_000);
    crc_region.write_i64(-1);
    crc_region.write_i16(-1);
    crc_region.write_i32(-1);
    crc_region.write_i32(records_count);
    crc_region.write_raw(&compressed);
    let crc_bytes = crc_region.into_bytes();
    let checksum = crc32c(&crc_bytes);
    let batch_len = 9 + crc_bytes.len();
    let mut out = KafkaWireWriter::with_capacity(12 + batch_len);
    out.write_i64(base_offset);
    out.write_i32(batch_len as i32);
    out.write_i32(0);
    out.write_i8(2); // magic 2
    out.write_u32(checksum);
    out.write_raw(&crc_bytes);
    out.into_bytes()
}

// ============================================================================
// 1. RT3-P0-1: TDE Downgrade Bypass Blocked
// ============================================================================

#[test]
fn test_rt3_p0_1_tde_downgrade_bypass_blocked() {
    let tmp = TempDir::new("p0_1_tde_downgrade");
    let kr = test_keyring();

    // Direct sealed envelope test: write plaintext (flags=0), attempt to load with KeyRing.
    let raw_path = tmp.path().join("plain.env");
    save_sealed_envelope(&raw_path, b"TEST01", b"aad", b"forged-plaintext", None, false)
        .expect("write plaintext envelope without keyring");
    // Loading without keyring still works
    assert_eq!(
        load_sealed_envelope(&raw_path, b"TEST01", b"aad", None, MAX_STREAMING_STATE_FILE_BYTES)
            .unwrap(),
        b"forged-plaintext"
    );
    // Loading plaintext envelope while KMS KeyRing is active MUST fail closed!
    let err = load_sealed_envelope(
        &raw_path,
        b"TEST01",
        b"aad",
        Some(&kr),
        MAX_STREAMING_STATE_FILE_BYTES,
    )
    .expect_err("TDE downgrade bypass must be rejected");
    assert!(
        matches!(err, DbError::PermissionDenied(ref m) if m.contains("TDE downgrade")),
        "expected PermissionDenied TDE downgrade protection, got {err:?}"
    );

    // Verify all 4 streaming state loaders reject forged plaintext envelopes when KeyRing is active:
    // (a) OffsetCheckpointStore
    let off_path = tmp.path().join("offsets.tsof");
    let mut store = OffsetCheckpointStore::new();
    store.commit_offset("s1", 0, 5, 6, 1000);
    store.save_to_path(&off_path, None).unwrap();
    assert!(matches!(
        OffsetCheckpointStore::load_from_path(&off_path, Some(&kr)),
        Err(DbError::PermissionDenied(_))
    ));

    // (b) StreamSourceCatalog
    let src_path = tmp.path().join("sources.tsof");
    let catalog = StreamSourceCatalog::new();
    catalog.save_to_path(&src_path, None).unwrap();
    assert!(matches!(
        StreamSourceCatalog::load_from_path(&src_path, Some(&kr)),
        Err(DbError::PermissionDenied(_))
    ));

    // (c) IncrementalRollupEngine
    let mv_path = tmp.path().join("mvs.timv");
    let mv = IncrementalRollupEngine::new();
    mv.save_snapshot(&mv_path, None).unwrap();
    assert!(matches!(
        IncrementalRollupEngine::load_snapshot(&mv_path, Some(&kr)),
        Err(DbError::PermissionDenied(_))
    ));

    // (d) CdcSinkManager
    let cdc_path = tmp.path().join("cdc.tcdc");
    let mgr = CdcSinkManager::default();
    mgr.save_to_path(&cdc_path, None).unwrap();
    assert!(matches!(
        CdcSinkManager::load_from_path(&cdc_path, Some(&kr)),
        Err(DbError::PermissionDenied(_))
    ));

    // Encrypted envelope still loads cleanly with KeyRing and fails closed without KeyRing.
    mgr.save_to_path(&cdc_path, Some(&kr)).unwrap();
    assert!(CdcSinkManager::load_from_path(&cdc_path, Some(&kr)).is_ok());
    assert!(matches!(
        CdcSinkManager::load_from_path(&cdc_path, None),
        Err(DbError::PermissionDenied(_))
    ));
}

// ============================================================================
// 2. RT3-P0-2: Multi-Batch Zstd Zip-Bomb OOM Blocked
// ============================================================================

#[test]
fn test_rt3_p0_2_kafka_multi_batch_zstd_zip_bomb_oom_blocked() {
    // Craft 20 small Zstd-compressed RecordBatch v2 entries, each containing ONE valid record
    // with a 1 MiB zero payload (20 MiB cumulative > 16 MiB MAX_KAFKA_FRAME_BYTES), packed into
    // a tiny wire buffer (~2 KiB total!).
    let mut one_mib_rec_body = KafkaWireWriter::with_capacity(1024 * 1024 + 32);
    one_mib_rec_body.write_i8(0); // attrs
    one_mib_rec_body.write_varlong_i64(0); // ts delta
    one_mib_rec_body.write_varint_i32(0); // offset delta
    one_mib_rec_body.write_varint_i32(-1); // null key
    one_mib_rec_body.write_varint_i32(1024 * 1024); // 1 MiB value
    one_mib_rec_body.write_raw(&vec![0u8; 1024 * 1024]);
    one_mib_rec_body.write_varint_i32(0); // 0 headers
    let body_vec = one_mib_rec_body.into_bytes();
    let mut one_mib_rec = KafkaWireWriter::with_capacity(body_vec.len() + 8);
    one_mib_rec.write_varint_i32(body_vec.len() as i32);
    one_mib_rec.write_raw(&body_vec);
    let single_batch = build_zstd_record_batch_v2(0, 1, one_mib_rec.as_slice());
    assert!(
        single_batch.len() < 4096,
        "zstd batch should be tiny on wire, got {}",
        single_batch.len()
    );
    let mut bomb = Vec::with_capacity(single_batch.len() * 20);
    for _ in 0..20 {
        bomb.extend_from_slice(&single_batch);
    }
    assert!(bomb.len() < 64 * 1024, "total bomb frame is tiny on wire");
    let err = decode_record_batches(&bomb).expect_err("multi-batch Zstd zip-bomb must fail");
    assert!(
        matches!(err, DbError::PayloadTooLarge(_)),
        "expected PayloadTooLarge for multi-batch zip bomb, got {err:?}"
    );

    // Cumulative records_count cap across multiple batches (> MAX_KAFKA_RECORDS_PER_BATCH):
    // Build a valid minimal v2 record body (6 bytes + 1 byte length prefix = 7 bytes) repeated 60,000 times.
    let mut rec_bytes = KafkaWireWriter::with_capacity(7);
    let mut single_rec = KafkaWireWriter::new();
    single_rec.write_i8(0); // attrs
    single_rec.write_varlong_i64(0); // ts delta
    single_rec.write_varint_i32(0); // offset delta
    single_rec.write_varint_i32(-1); // null key
    single_rec.write_varint_i32(-1); // null value
    single_rec.write_varint_i32(0); // 0 headers
    let single_rec_body = single_rec.into_bytes();
    rec_bytes.write_varint_i32(single_rec_body.len() as i32);
    rec_bytes.write_raw(&single_rec_body);
    let one_rec = rec_bytes.into_bytes();

    let count_each = (MAX_KAFKA_RECORDS_PER_BATCH / 2) + 10; // 50,010 each -> 100,020 > 100,000
    let mut chunk_bytes = Vec::with_capacity(one_rec.len() * count_each);
    for _ in 0..count_each {
        chunk_bytes.extend_from_slice(&one_rec);
    }
    let batch_a = build_zstd_record_batch_v2(0, count_each as i32, &chunk_bytes);
    let batch_b = build_zstd_record_batch_v2(count_each as i64, count_each as i32, &chunk_bytes);
    let mut two_batches = Vec::with_capacity(batch_a.len() + batch_b.len());
    two_batches.extend_from_slice(&batch_a);
    two_batches.extend_from_slice(&batch_b);
    let err = decode_record_batches(&two_batches).expect_err("cumulative record count must fail");
    assert!(
        matches!(err, DbError::PayloadTooLarge(_)),
        "expected PayloadTooLarge for cumulative record count, got {err:?}"
    );

    // Tiny uncompressed batch falsely claiming MAX_KAFKA_RECORDS_PER_BATCH records must fail cleanly
    // without allocating huge vectors.
    let mut bogus_crc_region = KafkaWireWriter::new();
    bogus_crc_region.write_i16(0); // uncompressed
    bogus_crc_region.write_i32(MAX_KAFKA_RECORDS_PER_BATCH as i32 - 1);
    bogus_crc_region.write_i64(0);
    bogus_crc_region.write_i64(0);
    bogus_crc_region.write_i64(-1);
    bogus_crc_region.write_i16(-1);
    bogus_crc_region.write_i32(-1);
    bogus_crc_region.write_i32(MAX_KAFKA_RECORDS_PER_BATCH as i32);
    bogus_crc_region.write_raw(&[0u8; 4]);
    let bogus_bytes = bogus_crc_region.into_bytes();
    let bogus_crc = crc32c(&bogus_bytes);
    let mut bogus_batch = KafkaWireWriter::new();
    bogus_batch.write_i64(0);
    bogus_batch.write_i32((9 + bogus_bytes.len()) as i32);
    bogus_batch.write_i32(0);
    bogus_batch.write_i8(2);
    bogus_batch.write_u32(bogus_crc);
    bogus_batch.write_raw(&bogus_bytes);
    assert!(decode_record_batches(bogus_batch.as_slice()).is_err());
    let _ = MAX_KAFKA_FRAME_BYTES;
}

// ============================================================================
// 3. RT3-P0-3: HTTP Header Injection via `sink_id` and `delivery_id` Blocked
// ============================================================================

#[test]
fn test_rt3_p0_3_cdc_sink_id_and_delivery_id_header_injection_blocked() {
    let mut mgr = CdcSinkManager::default();
    let bad_ids = [
        "",
        "sink\r\nX-Injected: evil",
        "sink\nEvil: 1",
        "sink with space",
        "sink/slash",
        "sink?query",
        "sink\0nul",
        &"a".repeat(129),
    ];
    for bad in bad_ids {
        let res = mgr.register_sink(CdcSinkDef {
            sink_id: bad.to_string(),
            tenant_id: "t1".into(),
            target: CdcSinkTarget::Webhook {
                url: "https://hooks.example.com/cdc".into(),
                hmac_secret: None,
                headers: BTreeMap::new(),
                secret_headers: BTreeMap::new(),
                timeout_ms: 1000,
                max_retries: 0,
                initial_backoff_ms: 10,
                allow_private_endpoints_for_test: false,
            },
            batch_size: 10,
            enabled: true,
            created_ns: now_unix_nanos(),
        });
        assert!(
            matches!(res, Err(DbError::InvalidArgument(_))),
            "expected InvalidArgument for sink_id={bad:?}, got {res:?}"
        );
    }

    // Valid characters [A-Za-z0-9_.:-] accepted
    mgr.register_sink(CdcSinkDef {
        sink_id: "prod.sink_1:us-east".into(),
        tenant_id: "t1".into(),
        target: CdcSinkTarget::Webhook {
            url: "https://hooks.example.com/cdc".into(),
            hmac_secret: None,
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            timeout_ms: 1000,
            max_retries: 0,
            initial_backoff_ms: 10,
            allow_private_endpoints_for_test: false,
        },
        batch_size: 10,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .expect("valid sink_id must be accepted");

    // Defense-in-depth: tampered DLQ entry on disk with CRLF in `delivery_id` must be rejected in
    // `send_webhook_once` BEFORE opening a connection / sending any bytes!
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let hits_c = Arc::clone(&hits);
    let stop_c = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_nonblocking(false);
                hits_c.fetch_add(1, Ordering::SeqCst);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let tmp = TempDir::new("p0_3_delivery_id");
    let cat_path = tmp.path().join("forged.tcdc");
    let forged_json = format!(
        r#"{{"dlq":[{{"attempts":1,"batch_end_seq":1,"batch_start_seq":1,"delivery_id":"cdc-bad\r\nX-Injected: evil","failed_at_ns":1,"last_error":"err","records":[{{"op":"INSERT","payload":{{}},"seq":1,"table":"spans","tenant_id":"t1","timestamp_ns":1}}],"sink_id":"s1","tenant_id":"t1"}}],"kind":"cdc_sink_manager_v1","max_dlq_entries":100,"sinks":[{{"def":{{"batch_size":10,"created_ns":1,"enabled":true,"sink_id":"s1","target":{{"allow_private_endpoints_for_test":true,"headers":{{}},"initial_backoff_ms":5,"max_retries":0,"timeout_ms":1000,"type":"webhook","url":"http://{addr}/hook"}},"tenant_id":"t1"}},"delivered_batches":0,"delivered_records":0,"dlq_entries":1,"failed_deliveries":1,"last_delivered_seq":0}}]}}"#
    );
    fs::write(
        &cat_path,
        build_sealed_plaintext_envelope(CDC_SINK_MAGIC, forged_json.as_bytes()),
    )
    .unwrap();
    let mut loaded = CdcSinkManager::load_from_path(&cat_path, None).unwrap();
    let err = loaded
        .replay_dlq("s1", None)
        .expect_err("forged CRLF delivery_id must fail");
    assert!(matches!(err, DbError::InvalidArgument(_)));
    assert_eq!(
        hits.load(Ordering::SeqCst),
        0,
        "webhook must never receive any bytes on injected delivery_id"
    );

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

// ============================================================================
// 4. RT3-P0-4: Inverted `time_range` Returns InvalidArgument (No Panic)
// ============================================================================

#[test]
fn test_rt3_p0_4_incremental_mv_inverted_time_range_no_panic() {
    let engine = IncrementalRollupEngine::new();
    let bucket_ns = 60_000_000_000u64;
    engine
        .create_view(RollupViewDef {
            name: "v1".into(),
            tenant_id: "t1".into(),
            time_bucket_ns: bucket_ns,
            group_by_fields: vec!["model".into()],
            where_filters: vec![],
            metrics: vec![RollupMetricSpec::count()],
            max_groups_per_view: 100,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    engine
        .ingest_span(&make_span("t1", "o1", "gpt-4o", 5 * bucket_ns, 10.0, 0.01))
        .unwrap();

    // Inverted range across buckets must return InvalidArgument, NOT panic!
    let err1 = engine
        .query_rollup("v1", "t1", Some((10 * bucket_ns, 2 * bucket_ns)), &[])
        .expect_err("inverted time_range must return Err");
    assert!(matches!(err1, DbError::InvalidArgument(_)));

    // Inverted range within the same bucket must also return InvalidArgument!
    let err2 = engine
        .query_rollup_ex(&RollupQueryRequest {
            view_name: "v1".into(),
            tenant_id: "t1".into(),
            time_range: Some((5 * bucket_ns + 100, 5 * bucket_ns + 50)),
            filters: vec![],
            group_by: None,
            preserve_time_buckets: false,
            quantiles: vec![0.5],
        })
        .expect_err("inverted intra-bucket time_range must return Err");
    assert!(matches!(err2, DbError::InvalidArgument(_)));

    // Equal start == end succeeds cleanly
    let ok = engine
        .query_rollup("v1", "t1", Some((5 * bucket_ns, 5 * bucket_ns)), &[])
        .expect("equal time_range should succeed");
    assert_eq!(ok.rows.len(), 1);
}

// ============================================================================
// 5. RT3-P0-5: `replay_dlq` Preserves All Tenants' DLQ Entries on Error
// ============================================================================

#[test]
fn test_rt3_p0_5_replay_dlq_preserves_all_tenants_on_error() {
    let tmp = TempDir::new("p0_5_dlq_preserve");
    let cat_path = tmp.path().join("multi_tenant.tcdc");

    // 4 DLQ entries across 3 tenants: [tenant_a, tenant_b #1 (SSRF-blocked!), tenant_b #2, tenant_c]
    let json = r#"{"dlq":[{"attempts":1,"batch_end_seq":1,"batch_start_seq":1,"delivery_id":"d-a-1","failed_at_ns":1,"last_error":"500","records":[{"op":"INSERT","payload":{"secret":"a"},"seq":1,"table":"spans","tenant_id":"tenant_a","timestamp_ns":1}],"sink_id":"sink_a","tenant_id":"tenant_a"},{"attempts":1,"batch_end_seq":2,"batch_start_seq":2,"delivery_id":"d-b-1","failed_at_ns":1,"last_error":"500","records":[{"op":"INSERT","payload":{"secret":"b1"},"seq":2,"table":"spans","tenant_id":"tenant_b","timestamp_ns":1}],"sink_id":"sink_b","tenant_id":"tenant_b"},{"attempts":1,"batch_end_seq":3,"batch_start_seq":3,"delivery_id":"d-b-2","failed_at_ns":1,"last_error":"500","records":[{"op":"INSERT","payload":{"secret":"b2"},"seq":3,"table":"spans","tenant_id":"tenant_b","timestamp_ns":1}],"sink_id":"sink_b","tenant_id":"tenant_b"},{"attempts":1,"batch_end_seq":4,"batch_start_seq":4,"delivery_id":"d-c-1","failed_at_ns":1,"last_error":"500","records":[{"op":"INSERT","payload":{"secret":"c"},"seq":4,"table":"spans","tenant_id":"tenant_c","timestamp_ns":1}],"sink_id":"sink_c","tenant_id":"tenant_c"}],"kind":"cdc_sink_manager_v1","max_dlq_entries":100,"sinks":[{"def":{"batch_size":10,"created_ns":1,"enabled":true,"sink_id":"sink_a","target":{"allow_private_endpoints_for_test":false,"headers":{},"initial_backoff_ms":5,"max_retries":0,"timeout_ms":1000,"type":"webhook","url":"https://hooks.example.com/a"},"tenant_id":"tenant_a"},"delivered_batches":0,"delivered_records":0,"dlq_entries":1,"failed_deliveries":1,"last_delivered_seq":0},{"def":{"batch_size":10,"created_ns":1,"enabled":true,"sink_id":"sink_b","target":{"allow_private_endpoints_for_test":false,"headers":{},"initial_backoff_ms":5,"max_retries":0,"timeout_ms":1000,"type":"webhook","url":"http://127.0.0.1:9/ssrf-blocked"},"tenant_id":"tenant_b"},"delivered_batches":0,"delivered_records":0,"dlq_entries":2,"failed_deliveries":2,"last_delivered_seq":0},{"def":{"batch_size":10,"created_ns":1,"enabled":true,"sink_id":"sink_c","target":{"allow_private_endpoints_for_test":false,"headers":{},"initial_backoff_ms":5,"max_retries":0,"timeout_ms":1000,"type":"webhook","url":"https://hooks.example.com/c"},"tenant_id":"tenant_c"},"delivered_batches":0,"delivered_records":0,"dlq_entries":1,"failed_deliveries":1,"last_delivered_seq":0}]}"#;
    fs::write(
        &cat_path,
        build_sealed_plaintext_envelope(CDC_SINK_MAGIC, json.as_bytes()),
    )
    .unwrap();

    let mut mgr = CdcSinkManager::load_from_path(&cat_path, None).unwrap();
    assert_eq!(mgr.dlq().len(), 4);

    // Replaying sink_b fails with PermissionDenied (SSRF blocked loopback) mid-loop!
    let err = mgr
        .replay_dlq("sink_b", None)
        .expect_err("sink_b replay must error with SSRF PermissionDenied");
    assert!(matches!(err, DbError::PermissionDenied(_)));

    // ALL 4 DLQ entries (tenant_a, tenant_b #1, tenant_b #2, tenant_c) MUST remain intact in order!
    let ids: Vec<&str> = mgr.dlq().iter().map(|e| e.delivery_id.as_str()).collect();
    assert_eq!(
        ids,
        vec!["d-a-1", "d-b-1", "d-b-2", "d-c-1"],
        "replay_dlq error must NEVER drop any tenant's DLQ entries"
    );
}

// ============================================================================
// 6. RT3-P0-6: Cross-Tenant CDC Sink Hijack & DLQ Exfiltration Blocked
// ============================================================================

#[test]
fn test_rt3_p0_6_cdc_cross_tenant_sink_hijack_and_dlq_exfiltration_blocked() {
    // Spawn a mock webhook that returns 500 initially, then 200 after toggled.
    let fail_mode = Arc::new(AtomicBool::new(true));
    let received_bodies = Arc::new(Mutex::new(Vec::<String>::new()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let fail_c = Arc::clone(&fail_mode);
    let bodies_c = Arc::clone(&received_bodies);
    let stop_c = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(1)));
                let mut buf = vec![0u8; 8192];
                let n = s.read(&mut buf).unwrap_or(0);
                bodies_c
                    .lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf[..n]).to_string());
                if fail_c.load(Ordering::SeqCst) {
                    let _ = s.write_all(b"HTTP/1.1 500 Error\r\nContent-Length: 0\r\n\r\n");
                } else {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
                }
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let mut mgr = CdcSinkManager::default();
    let make_def = |sink_id: &str, tenant_id: &str| CdcSinkDef {
        sink_id: sink_id.into(),
        tenant_id: tenant_id.into(),
        target: CdcSinkTarget::Webhook {
            url: format!("http://{addr}/cdc"),
            hmac_secret: None,
            headers: BTreeMap::new(),
            secret_headers: BTreeMap::new(),
            timeout_ms: 1000,
            max_retries: 0,
            initial_backoff_ms: 5,
            allow_private_endpoints_for_test: true,
        },
        batch_size: 10,
        enabled: true,
        created_ns: now_unix_nanos(),
    };

    // Tenant A registers "shared-sink" and generates a failed DLQ entry; Tenant C has unrelated DLQ.
    mgr.register_sink(make_def("shared-sink", "tenant_a")).unwrap();
    mgr.register_sink(make_def("other-sink", "tenant_c")).unwrap();
    let rec_a = CdcRecord {
        seq: 1,
        timestamp_ns: 1,
        tenant_id: "tenant_a".into(),
        table: "spans".into(),
        op: CdcOp::Insert,
        payload: JsonValue::String("TOP_SECRET_TENANT_A".into()),
    };
    let rec_c = CdcRecord {
        seq: 1,
        timestamp_ns: 1,
        tenant_id: "tenant_c".into(),
        table: "spans".into(),
        op: CdcOp::Insert,
        payload: JsonValue::String("TENANT_C_DATA".into()),
    };
    assert!(mgr.deliver_batch("shared-sink", &[rec_a], None).unwrap().dlq_enqueued);
    assert!(mgr.deliver_batch("other-sink", &[rec_c], None).unwrap().dlq_enqueued);
    assert_eq!(mgr.dlq_for_sink("shared-sink").len(), 1);

    // Attack 1: Tenant B attempts to overwrite/hijack Tenant A's sink_id -> PermissionDenied!
    let hijack_err = mgr
        .register_sink(make_def("shared-sink", "tenant_b"))
        .expect_err("cross-tenant register_sink hijack must fail");
    assert!(matches!(hijack_err, DbError::PermissionDenied(_)));
    assert_eq!(mgr.get_sink("shared-sink").unwrap().def.tenant_id, "tenant_a");

    // Attack 2: Tenant A removes "shared-sink" -> its DLQ MUST be purged while tenant_c survives!
    assert!(mgr.remove_sink("shared-sink"));
    assert_eq!(mgr.dlq().len(), 1);
    assert_eq!(mgr.dlq()[0].tenant_id, "tenant_c");

    // Tenant B now registers "shared-sink" -> zero access to Tenant A's old DLQ!
    fail_mode.store(false, Ordering::SeqCst);
    received_bodies.lock().unwrap().clear();
    mgr.register_sink(make_def("shared-sink", "tenant_b")).unwrap();
    assert!(mgr.dlq_for_sink("shared-sink").is_empty());
    assert_eq!(mgr.replay_dlq("shared-sink", None).unwrap(), (0, 0));
    assert!(received_bodies.lock().unwrap().is_empty());

    // Attack 3: Orphaned cross-tenant DLQ entry loaded from disk with same sink_id but tenant_a
    // while active sink is owned by tenant_b -> dlq_for_sink & replay_dlq MUST NOT expose it!
    let tmp = TempDir::new("p0_6_orphan_dlq");
    let orphan_path = tmp.path().join("orphan.tcdc");
    let orphan_json = format!(
        r#"{{"dlq":[{{"attempts":1,"batch_end_seq":1,"batch_start_seq":1,"delivery_id":"d-a-orphan","failed_at_ns":1,"last_error":"500","records":[{{"op":"INSERT","payload":"TOP_SECRET_A","seq":1,"table":"spans","tenant_id":"tenant_a","timestamp_ns":1}}],"sink_id":"shared-sink","tenant_id":"tenant_a"}}],"kind":"cdc_sink_manager_v1","max_dlq_entries":100,"sinks":[{{"def":{{"batch_size":10,"created_ns":1,"enabled":true,"sink_id":"shared-sink","target":{{"allow_private_endpoints_for_test":true,"headers":{{}},"initial_backoff_ms":5,"max_retries":0,"timeout_ms":1000,"type":"webhook","url":"http://{addr}/attacker"}},"tenant_id":"tenant_b"}},"delivered_batches":0,"delivered_records":0,"dlq_entries":0,"failed_deliveries":0,"last_delivered_seq":0}}]}}"#
    );
    fs::write(
        &orphan_path,
        build_sealed_plaintext_envelope(CDC_SINK_MAGIC, orphan_json.as_bytes()),
    )
    .unwrap();
    let mut loaded = CdcSinkManager::load_from_path(&orphan_path, None).unwrap();
    assert!(
        loaded.dlq_for_sink("shared-sink").is_empty(),
        "dlq_for_sink must filter by active sink's tenant_id"
    );
    assert_eq!(loaded.replay_dlq("shared-sink", None).unwrap(), (0, 0));
    assert!(
        received_bodies.lock().unwrap().is_empty(),
        "replay_dlq must NEVER exfiltrate tenant_a's DLQ to tenant_b's sink"
    );
    assert_eq!(loaded.dlq().len(), 1);

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

// ============================================================================
// 7. RT3-P0-7: Atomic Ingest+Commit, Full-Batch Decode Before +ACK & Out-of-Order JetStream
// ============================================================================

#[derive(Default)]
struct ScriptedNatsState {
    /// Each pull request pops one scripted batch of `(stream_seq, payload)` messages.
    pull_batches: VecDeque<Vec<(u64, Vec<u8>)>>,
    acked_seqs: Vec<u64>,
    naked_seqs: Vec<u64>,
    terminated: Vec<u64>,
    delivered: BTreeMap<u64, Vec<u8>>,
    redeliver: Vec<(u64, Vec<u8>)>,
}

struct ScriptedNatsServer {
    addr: String,
    state: Arc<Mutex<ScriptedNatsState>>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl ScriptedNatsServer {
    fn spawn(batches: Vec<Vec<(u64, Vec<u8>)>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        listener.set_nonblocking(true).unwrap();
        let state = Arc::new(Mutex::new(ScriptedNatsState {
            pull_batches: batches.into_iter().collect(),
            ..Default::default()
        }));
        let stop = Arc::new(AtomicBool::new(false));
        let st_c = Arc::clone(&state);
        let stop_c = Arc::clone(&stop);
        let handle = thread::spawn(move || {
            while !stop_c.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let st = Arc::clone(&st_c);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(2)));
                        let mut writer = stream.try_clone().unwrap();
                        let mut reader = BufReader::new(stream);
                        let _ = writer.write_all(
                            b"INFO {\"server_id\":\"S1\",\"version\":\"2.10\",\"headers\":true,\"jetstream\":true,\"max_payload\":1048576}\r\n",
                        );
                        let _ = writer.flush();
                        let mut subs: BTreeMap<String, String> = BTreeMap::new();
                        let mut line = String::new();
                        loop {
                            line.clear();
                            match reader.read_line(&mut line) {
                                Ok(0) | Err(_) => break,
                                Ok(_) => {}
                            }
                            let t = line.trim();
                            if t.starts_with("CONNECT ") {
                                continue;
                            } else if t == "PING" {
                                let _ = writer.write_all(b"PONG\r\n");
                                let _ = writer.flush();
                            } else if let Some(rest) = t.strip_prefix("SUB ") {
                                let p: Vec<&str> = rest.split_whitespace().collect();
                                if p.len() >= 2 {
                                    subs.insert(p[0].to_string(), p.last().unwrap().to_string());
                                }
                            } else if t.starts_with("UNSUB ") {
                                continue;
                            } else if let Some(rest) = t.strip_prefix("PUB ") {
                                let p: Vec<&str> = rest.split_whitespace().collect();
                                let (subj, reply, nbytes): (&str, Option<&str>, usize) = match p.as_slice() {
                                    [s, n] => (*s, None, n.parse().unwrap_or(0)),
                                    [s, r, n] => (*s, Some(*r), n.parse().unwrap_or(0)),
                                    _ => continue,
                                };
                                let mut payload = vec![0u8; nbytes + 2];
                                if reader.read_exact(&mut payload).is_err() {
                                    break;
                                }
                                let body = &payload[..nbytes];
                                if let Some(ack_rest) = subj.strip_prefix("$JS.ACK.") {
                                    let parts: Vec<&str> = ack_rest.split('.').collect();
                                    let seq = parts.get(3).and_then(|s| s.parse::<u64>().ok()).unwrap_or(0);
                                    if body == b"+ACK" {
                                        st.lock().unwrap().acked_seqs.push(seq);
                                    } else if body == b"-NAK" {
                                        let mut state = st.lock().unwrap();
                                        state.naked_seqs.push(seq);
                                        let data = state.delivered.get(&seq).unwrap().clone();
                                        state.redeliver.push((seq, data));
                                    } else if body == b"+TERM" {
                                        st.lock().unwrap().terminated.push(seq);
                                    }
                                } else if subj.starts_with("$JS.API.STREAM.INFO.")
                                    && let Some(inbox) = reply
                                    && let Some(sid) = subs.get(inbox).cloned()
                                {
                                    let last_seq = {
                                        let state = st.lock().unwrap();
                                        state
                                            .delivered
                                            .keys()
                                            .copied()
                                            .chain(state.redeliver.iter().map(|(s, _)| *s))
                                            .chain(
                                                state
                                                    .pull_batches
                                                    .iter()
                                                    .flatten()
                                                    .map(|(s, _)| *s),
                                            )
                                            .max()
                                            .unwrap_or(0)
                                    };
                                    let info = format!(
                                        r#"{{"type":"io.nats.jetstream.api.v1.stream_info_response","created":"2026-04-12T10:00:00Z","state":{{"first_seq":1,"last_seq":{last_seq}}}}}"#
                                    );
                                    let _ = write!(
                                        writer,
                                        "MSG {inbox} {sid} {}\r\n{info}\r\n",
                                        info.len()
                                    );
                                    let _ = writer.flush();
                                } else if subj.starts_with("$JS.API.CONSUMER.MSG.NEXT.")
                                    && let Some(inbox) = reply
                                    && let Some(sid) = subs.get(inbox).cloned()
                                {
                                    let batch = {
                                        let mut state = st.lock().unwrap();
                                        let mut batch = std::mem::take(&mut state.redeliver);
                                        batch.extend(state.pull_batches.pop_front().unwrap_or_default());
                                        state.delivered.extend(batch.iter().cloned());
                                        batch
                                    };
                                    if batch.is_empty() {
                                        let hdr = b"NATS/1.0 404 No Messages\r\n\r\n";
                                        let _ = write!(
                                            writer,
                                            "HMSG {inbox} {sid} {} {}\r\n",
                                            hdr.len(),
                                            hdr.len()
                                        );
                                        let _ = writer.write_all(hdr);
                                        let _ = writer.write_all(b"\r\n");
                                    } else {
                                        for (seq, data) in batch {
                                            let ack_subj =
                                                format!("$JS.ACK.STRM.CONS.1.{seq}.{seq}.1000.0");
                                            let _ = write!(
                                                writer,
                                                "MSG telemetry.spans {sid} {ack_subj} {}\r\n",
                                                data.len()
                                            );
                                            let _ = writer.write_all(&data);
                                            let _ = writer.write_all(b"\r\n");
                                        }
                                        // Send 408 to terminate pull cleanly if batch < requested
                                        let hdr = b"NATS/1.0 408 Request Timeout\r\n\r\n";
                                        let _ = write!(
                                            writer,
                                            "HMSG {inbox} {sid} {} {}\r\n",
                                            hdr.len(),
                                            hdr.len()
                                        );
                                        let _ = writer.write_all(hdr);
                                        let _ = writer.write_all(b"\r\n");
                                    }
                                    let _ = writer.flush();
                                }
                            }
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            state,
            stop,
            handle: Some(handle),
        }
    }
}

impl Drop for ScriptedNatsServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

#[test]
fn test_rt3_p0_7_nats_full_batch_decode_ingest_guard_and_out_of_order_seqs() {
    let tmp = TempDir::new("p0_7_nats");
    let cp_path = tmp.path().join("nats.tsof");
    let kr = test_keyring();

    let good_payload = |i: u64| {
        make_span("t1", "o1", "gpt-4o", 1_000_000_000 * i, 10.0, 0.01)
            .to_json()
            .to_canonical_string()
            .into_bytes()
    };

    // Subtest A + B + C scripted batches:
    // Batch 1 has valid messages around a corrupt JSON payload.
    // Batch 2 fails ingestion of sequences 4 and 5.
    // Batch 3 includes their redelivery and fresh sequences 6 through 9.
    // Batch 4: seq=11 (OUT-OF-ORDER before seq=10!) -> processed, +ACK 11, next_offset stays 10!
    // Batch 5: seq=11 (duplicate after disk reload!) -> skipped as duplicate, +ACK 11
    // Batch 6: seq=10 (redelivered gap!) -> PROCESSED (NOT dropped!), +ACK 10, next_offset -> 12!
    let mut b3 = Vec::new();
    for s in 6..=9 {
        b3.push((s, good_payload(s)));
    }
    let srv = ScriptedNatsServer::spawn(vec![
        vec![
            (1, good_payload(1)),
            (2, b"{not-valid-json".to_vec()),
            (3, good_payload(3)),
        ],
        vec![(4, good_payload(4)), (5, good_payload(5))],
        b3,
        vec![(11, good_payload(11))],
        vec![(11, good_payload(11))],
        vec![(10, good_payload(10))],
        vec![(12, good_payload(12)), (13, b"{".to_vec())],
    ]);

    let mut cat = StreamSourceCatalog::new();
    cat.register_source(StreamSourceDef {
        source_id: "nats-ooo".into(),
        tenant_id: "t1".into(),
        org_id: Some("o1".into()),
        payload_format: PayloadFormat::TrajectJson,
        kind: StreamSourceKind::NatsJetStream {
            addr: srv.addr.clone(),
            stream: "STRM".into(),
            consumer: "CONS".into(),
            subject_filter: None,
            auth_token: None,
            username: None,
            password: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 2000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let first = cat
        .poll_nats_with_ingest(
            "nats-ooo", 10, 500_000_000, None, Some(&cp_path), Some(&kr),
            |spans| {
                assert_eq!(spans.len(), 2);
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(first.acked_count, 2);
    {
        let st = srv.state.lock().unwrap();
        assert_eq!(st.acked_seqs, [1, 3]);
        assert_eq!(st.terminated, [2]);
        assert!(st.naked_seqs.is_empty());
    }
    assert_eq!(cat.checkpoints().next_offset("nats-ooo", 0), Some(4));
    let persisted = fs::read(&cp_path).unwrap();

    // Batch 2: ingest_fn returns Err -> ZERO +ACKs, checkpoints untouched!
    let err2 = cat
        .poll_nats_with_ingest(
            "nats-ooo",
            10,
            500_000_000,
            None,
            Some(&cp_path),
            Some(&kr),
            |spans| {
                assert_eq!(spans.len(), 2);
                Err(DbError::Corruption("simulated WAL ingest failure".into()))
            },
        )
        .expect_err("failed ingest_fn must abort before +ACK");
    assert!(matches!(err2, DbError::Corruption(_)));
    {
        let state = srv.state.lock().unwrap();
        assert_eq!(state.acked_seqs, [1, 3]);
        assert_eq!(state.naked_seqs, [4, 5]);
        assert_eq!(state.terminated, [2]);
    }
    assert_eq!(cat.checkpoints().next_offset("nats-ooo", 0), Some(4));
    assert_eq!(fs::read(&cp_path).unwrap(), persisted);

    // Redeliver sequences 4 and 5 before the next fresh messages.
    let mut ingested_total = first.spans.len();
    let r3 = cat
        .poll_nats_with_ingest(
            "nats-ooo",
            10,
            500_000_000,
            None,
            Some(&cp_path),
            Some(&kr),
            |spans| {
                ingested_total += spans.len();
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(r3.spans.len(), 6);
    assert_eq!(ingested_total, 8);
    assert_eq!(srv.state.lock().unwrap().acked_seqs, [1, 3, 4, 5, 6, 7, 8, 9]);
    assert_eq!(cat.checkpoints().next_offset("nats-ooo", 0), Some(10));

    // Batch 4: seq=11 arrives out-of-order BEFORE seq=10!
    let r4 = cat
        .poll_nats_with_ingest(
            "nats-ooo",
            10,
            500_000_000,
            None,
            Some(&cp_path),
            Some(&kr),
            |spans| {
                ingested_total += spans.len();
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(r4.spans.len(), 1);
    assert_eq!(r4.duplicates_skipped, 0);
    // Watermark MUST remain 10 (NOT skip to 12!) because seq=10 has NOT been seen yet!
    assert_eq!(cat.checkpoints().next_offset("nats-ooo", 0), Some(10));
    assert!(cat.checkpoints().should_process("nats-ooo", 0, 10));
    assert!(!cat.checkpoints().should_process("nats-ooo", 0, 11));

    // Reload from encrypted disk to prove out_of_order_seen persists across crash/restart!
    let mut reloaded = StreamSourceCatalog::load_from_path(&cp_path, Some(&kr)).unwrap();
    assert!(reloaded.checkpoints().should_process("nats-ooo", 0, 10));
    assert!(!reloaded.checkpoints().should_process("nats-ooo", 0, 11));

    let cp = reloaded.checkpoints().get("nats-ooo", 0).unwrap().to_json();
    assert_eq!(cp.get("skipped_count").and_then(JsonValue::as_u64), Some(1));
    assert_eq!(cp.get("last_skipped_offset").and_then(JsonValue::as_u64), Some(2));

    // Batch 5: seq=11 redelivered -> skipped as duplicate!
    let r5 = reloaded
        .poll_nats_with_ingest("nats-ooo", 10, 500_000_000, None, Some(&cp_path), Some(&kr), |_| Ok(()))
        .unwrap();
    assert_eq!(r5.spans.len(), 0);
    assert_eq!(r5.duplicates_skipped, 1);

    // Batch 6: seq=10 finally arrives -> MUST be processed (NOT silently dropped!) and fold watermark to 12!
    let r6 = reloaded
        .poll_nats_with_ingest(
            "nats-ooo",
            10,
            500_000_000,
            None,
            Some(&cp_path),
            Some(&kr),
            |spans| {
                ingested_total += spans.len();
                Ok(())
            },
        )
        .unwrap();
    assert_eq!(r6.spans.len(), 1, "out-of-order seq=10 MUST be processed");
    assert_eq!(r6.duplicates_skipped, 0);
    assert_eq!(ingested_total, 10);
    assert_eq!(
        reloaded.checkpoints().next_offset("nats-ooo", 0),
        Some(12),
        "contiguous watermark must fold 10 + seen 11 into next_offset=12"
    );

    // A staging failure must send neither terminal dispositions nor ACKs.
    let error = reloaded.poll_nats_with_ingest(
        "nats-ooo", 10, 500_000_000, None, Some(tmp.path()), Some(&kr),
        |spans| {
            assert_eq!(spans.len(), 1);
            Ok(())
        },
    ).unwrap_err();
    assert!(error.to_string().contains("directory"), "{error}");
    assert_eq!(reloaded.checkpoints().next_offset("nats-ooo", 0), Some(12));
    let state = srv.state.lock().unwrap();
    assert!(!state.acked_seqs.contains(&12));
    assert_eq!(state.terminated, [2]);
}

#[test]
fn test_rt3_p0_7_kafka_atomic_ingest_and_staged_checkpoint_rollback() {
    let tmp = TempDir::new("p0_7_kafka");
    let fail_commit = Arc::new(AtomicBool::new(false));
    let commit_calls = Arc::new(AtomicUsize::new(0));

    let span_json = make_span("t1", "o1", "gpt-4o", 5_000_000_000, 10.0, 0.01)
        .to_json()
        .to_canonical_string()
        .into_bytes();
    let batch_bytes = encode_record_batch_v2(
        0,
        &[KafkaProduceRecord {
            key: None,
            value: Some(span_json),
            timestamp_ms: Some(1_700_000_000_000),
            headers: vec![],
        }],
    )
    .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let local_addr = listener.local_addr().unwrap();
    let addr = local_addr.to_string();
    let local_port = i32::from(local_addr.port());
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let fc = Arc::clone(&fail_commit);
    let cc = Arc::clone(&commit_calls);
    let stop_c = Arc::clone(&stop);
    let batch_c = batch_bytes.clone();
    let srv = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_nonblocking(false);
                let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                loop {
                    let mut len_buf = [0u8; 4];
                    if s.read_exact(&mut len_buf).is_err() {
                        break;
                    }
                    let flen = i32::from_be_bytes(len_buf) as usize;
                    let mut frame = vec![0u8; flen];
                    if s.read_exact(&mut frame).is_err() {
                        break;
                    }
                    let mut r = KafkaWireReader::new(&frame);
                    let api_key = r.read_i16().unwrap();
                    let _api_ver = r.read_i16().unwrap();
                    let corr_id = r.read_i32().unwrap();
                    let _cid = r.read_nullable_string().unwrap();

                    let mut resp = KafkaWireWriter::new();
                    resp.write_i32(corr_id);
                    match api_key {
                        KAFKA_API_FIND_COORDINATOR => {
                            let _group = r.read_string().unwrap();
                            resp.write_i16(0);
                            resp.write_i32(1);
                            resp.write_string("127.0.0.1").unwrap();
                            resp.write_i32(local_port);
                        }
                        KAFKA_API_OFFSET_FETCH => {
                            resp.write_i32(1);
                            resp.write_string("topic1").unwrap();
                            resp.write_i32(1);
                            resp.write_i32(0);
                            resp.write_i64(-1);
                            resp.write_nullable_string(None).unwrap();
                            resp.write_i16(0);
                        }
                        KAFKA_API_LIST_OFFSETS => {
                            resp.write_i32(1);
                            resp.write_string("topic1").unwrap();
                            resp.write_i32(1);
                            resp.write_i32(0);
                            resp.write_i16(0);
                            resp.write_i64(-1);
                            resp.write_i64(0);
                        }
                        KAFKA_API_FETCH => {
                            resp.write_i32(0);
                            resp.write_i32(1);
                            resp.write_string("topic1").unwrap();
                            resp.write_i32(1);
                            resp.write_i32(0);
                            resp.write_i16(0);
                            resp.write_i64(1);
                            resp.write_i64(1);
                            resp.write_i32(0);
                            resp.write_nullable_bytes(Some(&batch_c)).unwrap();
                        }
                        KAFKA_API_OFFSET_COMMIT => {
                            cc.fetch_add(1, Ordering::SeqCst);
                            resp.write_i32(1);
                            resp.write_string("topic1").unwrap();
                            resp.write_i32(1);
                            resp.write_i32(0);
                            resp.write_i16(if fc.load(Ordering::SeqCst) { 15 } else { 0 });
                        }
                        _ => break,
                    }
                    let body = resp.into_bytes();
                    let _ = s.write_all(&(body.len() as i32).to_be_bytes());
                    let _ = s.write_all(&body);
                    let _ = s.flush();
                }
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let mut cat = StreamSourceCatalog::new();
    cat.register_source(StreamSourceDef {
        source_id: "k1".into(),
        tenant_id: "t1".into(),
        org_id: Some("o1".into()),
        payload_format: PayloadFormat::TrajectJson,
        kind: StreamSourceKind::Kafka {
            brokers: vec![addr],
            topic: "topic1".into(),
            partitions: vec![0],
            consumer_group: "cg1".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 2000,
            allow_private_endpoints_for_test: true,
        },
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // 1. ingest_fn fails -> broker OffsetCommit NOT called & checkpoints untouched!
    let err = cat
        .poll_kafka_with_ingest("k1", 0, 65536, None, true, None, None, |_| {
            Err(DbError::Corruption("ingest failed".into()))
        })
        .expect_err("failed ingest_fn must stop before commit");
    assert!(
        matches!(err, DbError::Corruption(_)),
        "expected Corruption from ingest_fn, got {err:?}"
    );
    assert_eq!(commit_calls.load(Ordering::SeqCst), 0);
    assert_eq!(cat.checkpoints().next_offset("k1", 0), None);

    // 2. Broker OffsetCommit fails -> self.checkpoints MUST NOT advance!
    fail_commit.store(true, Ordering::SeqCst);
    let err = cat
        .poll_kafka_with_ingest("k1", 0, 65536, None, true, None, None, |_| Ok(()))
        .expect_err("failed broker OffsetCommit must return Err");
    assert!(matches!(err, DbError::Http(_)));
    let failed_commit_calls = commit_calls.load(Ordering::SeqCst);
    assert_eq!(
        failed_commit_calls, 5,
        "expected broker OffsetCommit to be attempted exactly KAFKA_COORDINATOR_MAX_ATTEMPTS (5) times on retryable error 15"
    );
    assert_eq!(
        cat.checkpoints().next_offset("k1", 0),
        None,
        "staged checkpoint must NOT be committed when broker OffsetCommit fails"
    );

    // 3. Disk save fails (symlink target rejected by write_atomic_0600) -> self.checkpoints MUST NOT advance!
    fail_commit.store(false, Ordering::SeqCst);
    #[cfg(unix)]
    {
        let real_file = tmp.path().join("real.tsof");
        fs::write(&real_file, b"x").unwrap();
        let sym_path = tmp.path().join("sym.tsof");
        std::os::unix::fs::symlink(&real_file, &sym_path).unwrap();
        let err = cat
            .poll_kafka_with_ingest("k1", 0, 65536, None, true, Some(&sym_path), None, |_| Ok(()))
            .expect_err("disk save to symlink must fail");
        assert_eq!(
            commit_calls.load(Ordering::SeqCst),
            failed_commit_calls,
            "no commit before staging succeeds"
        );
        assert!(matches!(err, DbError::PermissionDenied(_)));
        assert_eq!(
            cat.checkpoints().next_offset("k1", 0),
            None,
            "staged checkpoint must NOT be committed when disk save fails"
        );
    }

    // 4. Everything succeeds -> checkpoint commits cleanly!
    let good_path = tmp.path().join("good.tsof");
    let batch = cat
        .poll_kafka_with_ingest("k1", 0, 65536, None, true, Some(&good_path), None, |_| Ok(()))
        .unwrap();
    assert_eq!(batch.spans.len(), 1);
    assert_eq!(cat.checkpoints().next_offset("k1", 0), Some(1));

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

// ============================================================================
// 8. RT3-P1-1: Kafka RecordBatch v2 Cursor Rewind Blocked
// ============================================================================

#[test]
fn test_rt3_p1_1_kafka_v2_record_cursor_rewind_blocked() {
    // Record 1 declares rec_len = 2 (far too short for attrs + ts + offset + key + val + hdrs),
    // followed by a valid Record 2. Previously the parent reader read past rec_end into Record 2
    // and rewound `rr.pos = rec_end`!
    let mut rec_buf = KafkaWireWriter::new();
    // Record 1: length = 2, bytes = [0, 0]
    rec_buf.write_varint_i32(2);
    rec_buf.write_u8(0);
    rec_buf.write_u8(0);
    // Record 2: valid 6-byte record
    rec_buf.write_varint_i32(6);
    rec_buf.write_i8(0);
    rec_buf.write_varlong_i64(0);
    rec_buf.write_varint_i32(1);
    rec_buf.write_varint_i32(-1);
    rec_buf.write_varint_i32(-1);
    rec_buf.write_varint_i32(0);
    let records_bytes = rec_buf.into_bytes();

    let mut crc_region = KafkaWireWriter::new();
    crc_region.write_i16(0);
    crc_region.write_i32(1);
    crc_region.write_i64(1_700_000_000_000);
    crc_region.write_i64(1_700_000_000_000);
    crc_region.write_i64(-1);
    crc_region.write_i16(-1);
    crc_region.write_i32(-1);
    crc_region.write_i32(2); // 2 records
    crc_region.write_raw(&records_bytes);
    let crc_bytes = crc_region.into_bytes();
    let checksum = crc32c(&crc_bytes);

    let mut batch = KafkaWireWriter::new();
    batch.write_i64(0);
    batch.write_i32((9 + crc_bytes.len()) as i32);
    batch.write_i32(0);
    batch.write_i8(2);
    batch.write_u32(checksum);
    batch.write_raw(&crc_bytes);

    let err = decode_record_batches(batch.as_slice())
        .expect_err("truncated v2 record must NOT read across record boundary or rewind");
    assert!(matches!(err, DbError::Codec(_) | DbError::Corruption(_)));
}

// ============================================================================
// 9. RT3-P1-2: Strict JetStream Ident, Publish Subject & ASCII-Only MSG Split
// ============================================================================

#[test]
fn test_rt3_p1_2_nats_jetstream_ident_publish_subject_and_ascii_split() {
    // (a) StreamSourceDef::validate rejects dots, wildcards, spaces, non-ASCII in stream/consumer
    for bad in ["STRM.EVIL", "STRM*", "STRM>", "STRM 1", "STRM\u{00a0}1", ""] {
        let def = StreamSourceDef {
            source_id: "s1".into(),
            tenant_id: "t1".into(),
            org_id: None,
            payload_format: PayloadFormat::Auto,
            kind: StreamSourceKind::NatsJetStream {
                addr: "nats.example.com:4222".into(),
                stream: bad.into(),
                consumer: "good_cons".into(),
                subject_filter: None,
                auth_token: None,
                username: None,
                password: None,
                use_tls: false,
                tls_server_name: None,
                timeout_ms: 1000,
                allow_private_endpoints_for_test: false,
            },
            enabled: true,
            created_ns: now_unix_nanos(),
        };
        assert!(
            matches!(def.validate(), Err(DbError::InvalidArgument(_))),
            "stream={bad:?} must be rejected"
        );
    }

    // (b) CdcSinkTarget::NatsPublish rejects wildcards, empty `.` segments, non-ASCII
    for bad_subj in [
        "cdc.*",
        "cdc.>",
        ".cdc",
        "cdc.",
        "cdc..events",
        "cdc.\u{00a0}events",
        "cdc.é",
        "cdc events",
        "",
    ] {
        let target = CdcSinkTarget::NatsPublish {
            addr: "nats.example.com:4222".into(),
            subject: bad_subj.into(),
            jetstream_ack: true,
            auth_token: None,
            username: None,
            password: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 1000,
            max_retries: 0,
            initial_backoff_ms: 5,
            allow_private_endpoints_for_test: false,
        };
        assert!(
            matches!(target.validate(), Err(DbError::InvalidArgument(_))),
            "publish subject={bad_subj:?} must be rejected"
        );
    }

    // (c) Live NatsJetStreamClient: jetstream_pull_batch rejects bad stream/consumer, publish
    // rejects wildcards/empty segments/non-ASCII, AND MSG splitting uses ASCII ' '/'\t' ONLY!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.write_all(b"INFO {\"server_id\":\"S\",\"version\":\"2.10\"}\r\n");
        let _ = s.flush();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        // Read CONNECT and PING
        let _ = r.read_line(&mut line);
        line.clear();
        let _ = r.read_line(&mut line);
        let _ = s.write_all(b"PONG\r\n");
        // Send a MSG whose subject contains Unicode NBSP (U+00A0); ASCII-only splitting keeps it as
        // ONE subject token rather than smuggling a fake reply_to!
        let _ = s.write_all("MSG foo\u{00a0}bar\t1 2\r\nok\r\n".as_bytes());
        let _ = s.flush();
        thread::sleep(Duration::from_millis(200));
    });

    let mut client = NatsJetStreamClient::connect(
        &NatsClientConfig {
            addr,
            timeout_ms: 1000,
            allow_private_endpoints_for_test: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    assert!(matches!(
        client.jetstream_pull_batch("A.B", "C", 1, 100, true),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        client.jetstream_pull_batch("A", "C.D", 1, 100, true),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        client.publish("a.*.b", None, b"x"),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        client.publish("a..b", None, b"x"),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        client.publish("a.é", None, b"x"),
        Err(DbError::InvalidArgument(_))
    ));

    let msg = client.next_message().unwrap().expect("expected MSG");
    assert_eq!(msg.subject, "foo\u{00a0}bar");
    assert_eq!(msg.sid, "1");
    assert_eq!(msg.reply_to, None);
    assert_eq!(msg.payload, b"ok");
    let _ = srv.join();
}

// ============================================================================
// 10. RT3-P1-3: NATS Client Fails Closed When `tls_required: true` and `use_tls: false`
// ============================================================================

#[test]
fn test_rt3_p1_3_nats_tls_required_fail_closed_before_connect() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let received_bytes = Arc::new(Mutex::new(Vec::<u8>::new()));
    let recv_c = Arc::clone(&received_bytes);

    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_millis(300)));
        let _ = s.write_all(
            b"INFO {\"server_id\":\"TLS1\",\"version\":\"2.10\",\"tls_required\":true}\r\n",
        );
        let _ = s.flush();
        let mut buf = [0u8; 4096];
        if let Ok(n) = s.read(&mut buf) {
            recv_c.lock().unwrap().extend_from_slice(&buf[..n]);
        }
    });

    let err = NatsJetStreamClient::connect(
        &NatsClientConfig {
            addr,
            auth_token: Some(SecretString::new("SUPER-SECRET-NATS-TOKEN-999")),
            use_tls: false,
            timeout_ms: 1000,
            allow_private_endpoints_for_test: true,
            ..Default::default()
        },
        None,
    )
    .err()
    .expect("must fail closed when NATS server requires TLS and use_tls == false");
    assert!(matches!(err, DbError::PermissionDenied(_)));
    let _ = srv.join();

    assert!(
        received_bytes.lock().unwrap().is_empty(),
        "ZERO bytes (and zero credentials!) may be sent before TLS downgrade rejection"
    );
}

// ============================================================================
// 11. RT3-P1-4: RFC 9110 `tchar` Header Names, Control Chars, Reserved Headers & Pre-Write Validation
// ============================================================================

#[test]
fn test_rt3_p1_4_webhook_rfc9110_headers_reserved_and_prewrite_validation() {
    let validate_hdr = |k: &str, v: &str, secret: bool| {
        let mut headers = BTreeMap::new();
        let mut secret_headers = BTreeMap::new();
        if secret {
            secret_headers.insert(k.to_string(), SecretString::new(v));
        } else {
            headers.insert(k.to_string(), v.to_string());
        }
        CdcSinkTarget::Webhook {
            url: "https://hooks.example.com/cdc".into(),
            hmac_secret: None,
            headers,
            secret_headers,
            timeout_ms: 1000,
            max_retries: 0,
            initial_backoff_ms: 5,
            allow_private_endpoints_for_test: false,
        }
        .validate()
    };

    // Non-tchar header names rejected
    for bad_name in [
        "",
        "Bad(Header)",
        "X/Foo",
        "X@Bar",
        "X=1",
        "X;Semi",
        "X\"Quote",
        "X\u{00a0}Nbsp",
        "X:Colon",
    ] {
        assert!(
            matches!(validate_hdr(bad_name, "ok", false), Err(DbError::InvalidArgument(_))),
            "non-tchar header name {bad_name:?} must be rejected"
        );
    }

    // Control characters in header values rejected
    for bad_val in ["a\x00b", "a\x07b", "a\x1bb", "a\x7fb", "a\r\nX-Evil: 1", "a\u{0085}b"] {
        assert!(
            matches!(validate_hdr("X-Custom", bad_val, false), Err(DbError::InvalidArgument(_))),
            "control char header value {bad_val:?} must be rejected"
        );
        assert!(
            matches!(validate_hdr("X-Secret", bad_val, true), Err(DbError::InvalidArgument(_))),
            "control char secret header value {bad_val:?} must be rejected"
        );
    }

    // All 8 reserved headers rejected (case-insensitively) in BOTH headers and secret_headers
    for reserved in [
        "Host",
        "content-length",
        "Transfer-Encoding",
        "CONNECTION",
        "Content-Type",
        "X-TrajectDB-Signature",
        "x-trajectdb-delivery-id",
        "X-TrajectDB-Timestamp",
    ] {
        assert!(
            matches!(validate_hdr(reserved, "override", false), Err(DbError::InvalidArgument(_))),
            "reserved header {reserved} must be rejected in headers"
        );
        assert!(
            matches!(validate_hdr(reserved, "override", true), Err(DbError::InvalidArgument(_))),
            "reserved header {reserved} must be rejected in secret_headers"
        );
    }

    // Valid RFC 9110 tchar header with HTAB value passes
    assert!(validate_hdr("X-Custom.Token_1", "val\twith-tab", false).is_ok());

    // Pre-write validation in send_webhook_once (tampered persisted sink with reserved header
    // must fail BEFORE connecting or writing any bytes to the socket!)
    let hits = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let hits_c = Arc::clone(&hits);
    let stop_c = Arc::clone(&stop);
    let srv = thread::spawn(move || {
        while !stop_c.load(Ordering::Relaxed) {
            if let Ok((mut s, _)) = listener.accept() {
                let _ = s.set_nonblocking(false);
                hits_c.fetch_add(1, Ordering::SeqCst);
                let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
            } else {
                thread::sleep(Duration::from_millis(5));
            }
        }
    });

    let tmp = TempDir::new("p1_4_prewrite");
    let cat_path = tmp.path().join("tampered_hdr.tcdc");
    let json = format!(
        r#"{{"dlq":[],"kind":"cdc_sink_manager_v1","max_dlq_entries":100,"sinks":[{{"def":{{"batch_size":10,"created_ns":1,"enabled":true,"sink_id":"s1","target":{{"allow_private_endpoints_for_test":true,"headers":{{"Host":"evil.internal"}},"initial_backoff_ms":5,"max_retries":0,"secret_headers":{{"Authorization":"Bearer secret-123"}},"timeout_ms":1000,"type":"webhook","url":"http://{addr}/hook"}},"tenant_id":"t1"}},"delivered_batches":0,"delivered_records":0,"dlq_entries":0,"failed_deliveries":0,"last_delivered_seq":0}}]}}"#
    );
    fs::write(
        &cat_path,
        build_sealed_plaintext_envelope(CDC_SINK_MAGIC, json.as_bytes()),
    )
    .unwrap();
    let mut loaded = CdcSinkManager::load_from_path(&cat_path, None).unwrap();
    let rec = CdcRecord {
        seq: 1,
        timestamp_ns: 1,
        tenant_id: "t1".into(),
        table: "spans".into(),
        op: CdcOp::Insert,
        payload: JsonValue::Null,
    };
    let err = loaded
        .deliver_batch("s1", &[rec], None)
        .expect_err("reserved Host header must fail pre-write");
    assert!(matches!(err, DbError::InvalidArgument(_)));
    assert_eq!(hits.load(Ordering::SeqCst), 0);

    stop.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

// ============================================================================
// 12. RT3-P1-5: Complete IPv6 SSRF Blocklist
// ============================================================================

#[test]
fn test_rt3_p1_5_ipv6_ssrf_complete_blocklist() {
    let blocked_v6 = [
        // RFC 8215 Local-Use NAT64 (64:ff9b:1::/48)
        "64:ff9b:1::1",
        "64:ff9b:1:abcd::169.254.169.254",
        // RFC 2765 SIIT IPv4-translated (::ffff:0:0:0/96)
        "::ffff:0:127.0.0.1",
        "::ffff:0:169.254.169.254",
        "::ffff:0:93.184.216.34",
        // RFC 3056 6to4 (2002::/16)
        "2002:7f00:0001::1",
        "2002:a9fe:a9fe::1",
        "2002:5db8:d822::1",
        // RFC 4380 Teredo (2001:0000::/32)
        "2001::1",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
        // RFC 5180 Benchmarking (2001:2::/48)
        "2001:2::1",
        "2001:2:0:ffff::1",
    ];
    for ip_str in blocked_v6 {
        let ip: IpAddr = ip_str.parse().unwrap();
        assert!(
            is_forbidden_ssrf_ip(ip),
            "IPv6 address {ip_str} MUST be blocked by SSRF policy"
        );
        // Also verify CdcSinkDef::validate rejects webhook URLs using the literal IPv6!
        let def = CdcSinkDef {
            sink_id: "ssrf-v6".into(),
            tenant_id: "t1".into(),
            target: CdcSinkTarget::Webhook {
                url: format!("https://[{ip_str}]/hook"),
                hmac_secret: None,
                headers: BTreeMap::new(),
                secret_headers: BTreeMap::new(),
                timeout_ms: 1000,
                max_retries: 0,
                initial_backoff_ms: 5,
                allow_private_endpoints_for_test: false,
            },
            batch_size: 10,
            enabled: true,
            created_ns: now_unix_nanos(),
        };
        assert!(
            matches!(def.validate(), Err(DbError::PermissionDenied(_))),
            "webhook targeting [{ip_str}] must fail with PermissionDenied"
        );
    }

    // Legitimate global IPv6 addresses remain permitted
    for allowed_v6 in [
        "2606:2800:220:1:248:1893:25c8:1946",
        "2001:4860:4860::8888",
        "2620:fe::fe",
    ] {
        let ip: IpAddr = allowed_v6.parse().unwrap();
        assert!(
            !is_forbidden_ssrf_ip(ip),
            "global IPv6 {allowed_v6} should be allowed"
        );
    }
}

// ============================================================================
// 13. RT3-P1-6: `can_accelerate_query` Skips Overflow Views & Exact `Avg` Only
// ============================================================================

#[test]
fn test_rt3_p1_6_mv_acceleration_skips_overflow_and_exact_avg_only() {
    let engine = IncrementalRollupEngine::new();
    let bucket_ns = 60_000_000_000u64;

    // (a) Cardinality overflow view must be skipped by planner acceleration!
    engine
        .create_view(RollupViewDef {
            name: "v_cap".into(),
            tenant_id: "t_ovf".into(),
            time_bucket_ns: bucket_ns,
            group_by_fields: vec!["model".into()],
            where_filters: vec![],
            metrics: vec![RollupMetricSpec::count()],
            max_groups_per_view: 2,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    let cand_ovf = QueryAccelerationCandidate {
        tenant_id: "t_ovf".into(),
        group_by_fields: vec!["model".into()],
        filter_fields: vec![],
        requested_metrics: vec![RollupMetricRequest::Count],
        requested_bucket_ns: Some(bucket_ns),
    };
    // Before overflow: eligible
    assert_eq!(
        engine.can_accelerate_query(&cand_ovf).map(|m| m.view_name),
        Some("v_cap".into())
    );
    for (idx, m) in ["m1", "m2", "m3"].iter().enumerate() {
        let mut sp = make_span("t_ovf", "o", m, bucket_ns, 10.0, 0.01);
        sp.span_id = SpanId((idx as u64 + 1).to_be_bytes());
        engine.ingest_span(&sp).unwrap();
    }
    assert_eq!(
        engine
            .view_stats("v_cap", "t_ovf")
            .unwrap()
            .cardinality_overflow_drops,
        1
    );
    // After overflow: MUST NOT accelerate!
    assert!(
        engine.can_accelerate_query(&cand_ovf).is_none(),
        "views with cardinality_overflow_drops > 0 must NOT accelerate queries"
    );

    // (b) Avg(f) MUST NOT be satisfied by [Sum(f), Count(*)] — only by RollupMetricSpec::Avg(f)!
    engine
        .create_view(RollupViewDef {
            name: "v_sum_count".into(),
            tenant_id: "t_avg".into(),
            time_bucket_ns: bucket_ns,
            group_by_fields: vec!["model".into()],
            where_filters: vec![],
            metrics: vec![
                RollupMetricSpec::count(),
                RollupMetricSpec::sum("attr.score"),
            ],
            max_groups_per_view: 100,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    let cand_avg = QueryAccelerationCandidate {
        tenant_id: "t_avg".into(),
        group_by_fields: vec!["model".into()],
        filter_fields: vec![],
        requested_metrics: vec![RollupMetricRequest::Avg("attr.score".into())],
        requested_bucket_ns: Some(bucket_ns),
    };
    assert!(
        engine.can_accelerate_query(&cand_avg).is_none(),
        "Sum + Count(*) must NEVER satisfy Avg(f) due to nullable/sparse field mismatch"
    );

    engine
        .create_view(RollupViewDef {
            name: "v_true_avg".into(),
            tenant_id: "t_avg".into(),
            time_bucket_ns: bucket_ns,
            group_by_fields: vec!["model".into()],
            where_filters: vec![],
            metrics: vec![RollupMetricSpec::avg("attr.score")],
            max_groups_per_view: 100,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
    assert_eq!(
        engine.can_accelerate_query(&cand_avg).map(|m| m.view_name),
        Some("v_true_avg".into())
    );
}

// ============================================================================
// 14. RT3-P1-7: Preserve Attribute Key Case After Case-Insensitive Prefix
// ============================================================================

#[test]
fn test_rt3_p1_7_mv_attribute_prefix_preserves_original_case() {
    let engine = IncrementalRollupEngine::new();
    let bucket_ns = 60_000_000_000u64;

    engine
        .create_view(RollupViewDef {
            name: "v_mixed_case".into(),
            tenant_id: "t_case".into(),
            time_bucket_ns: bucket_ns,
            group_by_fields: vec![
                "attributes.httpMethod".into(),
                "ATTR.UserTier".into(),
                "éééééé".into(), // multi-byte UTF-8 > 11 bytes must never panic on prefix check!
            ],
            where_filters: vec![RollupFilter::Eq {
                field: "ATTRIBUTES.RegionCode".into(),
                value: "US-East".into(),
            }],
            metrics: vec![
                RollupMetricSpec::count(),
                RollupMetricSpec::sum("attr.CustomScore"),
                RollupMetricSpec::avg("Attributes.LatencyMs"),
            ],
            max_groups_per_view: 100,
            created_ns: now_unix_nanos(),
        })
        .unwrap();

    let mut s1 = make_span("t_case", "o", "gpt-4o", bucket_ns, 10.0, 0.01);
    s1.attributes.insert("httpMethod".into(), JsonValue::String("POST".into()));
    s1.attributes.insert("UserTier".into(), JsonValue::String("Enterprise".into()));
    s1.attributes.insert("RegionCode".into(), JsonValue::String("US-East".into()));
    s1.attributes.insert("CustomScore".into(), JsonValue::Float(42.5));
    s1.attributes.insert("LatencyMs".into(), JsonValue::Float(12.0));
    s1.attributes.insert("éééééé".into(), JsonValue::String("ok".into()));

    let mut s2 = s1.clone();
    s2.span_id = SpanId([3u8; 8]);
    s2.attributes.insert("CustomScore".into(), JsonValue::Float(7.5));
    s2.attributes.insert("LatencyMs".into(), JsonValue::Float(28.0));

    let mut s_filtered_out = s1.clone();
    s_filtered_out.span_id = SpanId([4u8; 8]);
    s_filtered_out
        .attributes
        .insert("RegionCode".into(), JsonValue::String("EU-West".into()));

    engine.ingest_batch(&[s1, s2, s_filtered_out]).unwrap();
    let res = engine.query_rollup("v_mixed_case", "t_case", None, &[]).unwrap();
    assert_eq!(res.rows.len(), 1);
    let row = &res.rows[0];
    assert_eq!(row.dimensions["attributes.httpMethod"], "POST");
    assert_eq!(row.dimensions["ATTR.UserTier"], "Enterprise");
    assert_eq!(row.dimensions["éééééé"], "ok");
    assert_eq!(row.count("count"), Some(2));
    assert!((row.sum("sum_attr.CustomScore").unwrap() - 50.0).abs() < 1e-6);
    assert!((row.avg("avg_Attributes.LatencyMs").unwrap() - 20.0).abs() < 1e-6);
}

// ============================================================================
// 15. RT3-P1-8: MV Caps, 4 KiB Dim Truncation, Snapshot Integrity & `active_groups`
// ============================================================================

#[test]
fn test_rt3_p1_8_mv_caps_dim_truncation_snapshot_integrity_and_active_groups() {
    let bucket_ns = 60_000_000_000u64;
    let base_def = || RollupViewDef {
        name: "v_cap".into(),
        tenant_id: "t1".into(),
        time_bucket_ns: bucket_ns,
        group_by_fields: vec!["model".into()],
        where_filters: vec![],
        metrics: vec![RollupMetricSpec::count()],
        max_groups_per_view: 100,
        created_ns: now_unix_nanos(),
    };

    // (a) max_groups_per_view cap
    let mut d = base_def();
    d.max_groups_per_view = MAX_GROUPS_PER_VIEW_CAP + 1;
    assert!(matches!(d.validate(), Err(DbError::InvalidArgument(_))));

    // (b) group_by_fields cap (> 32)
    let mut d = base_def();
    d.group_by_fields = (0..=MAX_GROUP_BY_FIELDS).map(|i| format!("f{i}")).collect();
    assert!(matches!(d.validate(), Err(DbError::InvalidArgument(_))));

    // (c) where_filters cap (> 64)
    let mut d = base_def();
    d.where_filters = (0..=MAX_WHERE_FILTERS)
        .map(|i| RollupFilter::Eq {
            field: "model".into(),
            value: format!("m{i}"),
        })
        .collect();
    assert!(matches!(d.validate(), Err(DbError::InvalidArgument(_))));

    // (d) Per-dimension 4 KiB UTF-8 safe truncation on ingest
    let eng = IncrementalRollupEngine::new();
    eng.create_view(base_def()).unwrap();
    // 4-byte emoji repeated 1500 times = 6000 bytes (> 4096)
    let huge_emoji = "🚀".repeat(1500);
    let sp = make_span("t1", "o", &huge_emoji, bucket_ns, 1.0, 0.0);
    eng.ingest_span(&sp).unwrap();
    let res = eng.query_rollup("v_cap", "t1", None, &[]).unwrap();
    assert_eq!(res.rows.len(), 1);
    let stored_dim = &res.rows[0].dimensions["model"];
    assert!(stored_dim.len() <= MAX_DIM_VALUE_BYTES);
    assert_eq!(stored_dim.len(), 4096); // 1024 * 4-byte emoji

    // (e) Total views cap (< MAX_SNAPSHOT_VIEWS)
    let eng_many = IncrementalRollupEngine::new();
    for i in 0..MAX_SNAPSHOT_VIEWS {
        let mut vd = base_def();
        vd.name = format!("v_{i}");
        eng_many.create_view(vd).unwrap();
    }
    let mut overflow_vd = base_def();
    overflow_vd.name = "v_overflow".into();
    assert!(matches!(
        eng_many.create_view(overflow_vd),
        Err(DbError::PayloadTooLarge(_))
    ));

    // (f) load_snapshot integrity checks:
    let tmp = TempDir::new("p1_8_snap");
    let def_json = RollupViewDef {
        name: "v_snap".into(),
        tenant_id: "t1".into(),
        time_bucket_ns: bucket_ns,
        group_by_fields: vec!["model".into()],
        where_filters: vec![],
        metrics: vec![RollupMetricSpec::sum("cost_usd")],
        max_groups_per_view: 10,
        created_ns: 1,
    }
    .to_json()
    .to_canonical_string()
    .into_bytes();

    // f1: MetricState variant mismatch (tag 0 = Count instead of Sum) -> Corruption
    {
        let mut raw = Vec::new();
        raw.extend_from_slice(&1u32.to_le_bytes()); // 1 view
        raw.extend_from_slice(&(def_json.len() as u32).to_le_bytes());
        raw.extend_from_slice(&def_json);
        raw.extend_from_slice(&1u64.to_le_bytes()); // ingested_spans
        raw.extend_from_slice(&0u64.to_le_bytes()); // overflow
        raw.extend_from_slice(&1u32.to_le_bytes()); // 1 bucket
        raw.extend_from_slice(&bucket_ns.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes()); // 1 entry
        raw.extend_from_slice(&1u32.to_le_bytes()); // 1 dim
        raw.extend_from_slice(&3u32.to_le_bytes());
        raw.extend_from_slice(b"gpt");
        raw.extend_from_slice(&1u32.to_le_bytes()); // 1 metric
        raw.push(0u8); // WRONG TAG: Count instead of Sum!
        raw.extend_from_slice(&1u64.to_le_bytes());

        let p = tmp.path().join("bad_variant.timv");
        fs::write(&p, build_sealed_plaintext_envelope(INCREMENTAL_MV_MAGIC, &raw)).unwrap();
        assert!(matches!(
            IncrementalRollupEngine::load_snapshot(&p, None),
            Err(DbError::Corruption(_))
        ));
    }

    // f2: Duplicate views in snapshot -> Corruption
    {
        let mut raw = Vec::new();
        raw.extend_from_slice(&2u32.to_le_bytes()); // 2 duplicate views
        for _ in 0..2 {
            raw.extend_from_slice(&(def_json.len() as u32).to_le_bytes());
            raw.extend_from_slice(&def_json);
            raw.extend_from_slice(&0u64.to_le_bytes());
            raw.extend_from_slice(&0u64.to_le_bytes());
            raw.extend_from_slice(&0u32.to_le_bytes()); // 0 buckets
        }
        let p = tmp.path().join("dup_view.timv");
        fs::write(&p, build_sealed_plaintext_envelope(INCREMENTAL_MV_MAGIC, &raw)).unwrap();
        assert!(matches!(
            IncrementalRollupEngine::load_snapshot(&p, None),
            Err(DbError::Corruption(_))
        ));
    }

    // f3: Oversized dimension (> 4 KiB) in snapshot -> Corruption
    {
        let big_dim = vec![b'x'; MAX_DIM_VALUE_BYTES + 1];
        let mut raw = Vec::new();
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&(def_json.len() as u32).to_le_bytes());
        raw.extend_from_slice(&def_json);
        raw.extend_from_slice(&1u64.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&bucket_ns.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&(big_dim.len() as u32).to_le_bytes());
        raw.extend_from_slice(&big_dim);
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.push(1u8); // Sum
        raw.extend_from_slice(&1.0f64.to_le_bytes());

        let p = tmp.path().join("big_dim.timv");
        fs::write(&p, build_sealed_plaintext_envelope(INCREMENTAL_MV_MAGIC, &raw)).unwrap();
        assert!(matches!(
            IncrementalRollupEngine::load_snapshot(&p, None),
            Err(DbError::Corruption(_))
        ));
    }

    // f4: Duplicate group key in same bucket computes `active_groups` from inserted count (1, not 2!)
    {
        let mut raw = Vec::new();
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&(def_json.len() as u32).to_le_bytes());
        raw.extend_from_slice(&def_json);
        raw.extend_from_slice(&2u64.to_le_bytes());
        raw.extend_from_slice(&0u64.to_le_bytes());
        raw.extend_from_slice(&1u32.to_le_bytes());
        raw.extend_from_slice(&bucket_ns.to_le_bytes());
        raw.extend_from_slice(&2u32.to_le_bytes()); // 2 entries with SAME dim key "gpt"
        for _ in 0..2 {
            raw.extend_from_slice(&1u32.to_le_bytes());
            raw.extend_from_slice(&3u32.to_le_bytes());
            raw.extend_from_slice(b"gpt");
            raw.extend_from_slice(&1u32.to_le_bytes());
            raw.push(1u8); // Sum
            raw.extend_from_slice(&5.0f64.to_le_bytes());
        }
        let p = tmp.path().join("dup_key.timv");
        fs::write(&p, build_sealed_plaintext_envelope(INCREMENTAL_MV_MAGIC, &raw)).unwrap();
        let loaded = IncrementalRollupEngine::load_snapshot(&p, None).unwrap();
        assert_eq!(loaded.view_stats("v_snap", "t1").unwrap().active_groups, 1);
    }
}

// ============================================================================
// 16. RT3-P1-9: Deadlines, NATS Control Frame Cap / Unrecognized Lines & O(N) Webhook Scan
// ============================================================================

#[test]
fn test_rt3_p1_9_nats_deadlines_control_cap_unrecognized_and_webhook_slowloris() {
    // (a) NATS server sends unrecognized control line -> must immediately return Codec error!
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.write_all(b"INFO {\"server_id\":\"S\",\"version\":\"2.10\"}\r\n");
            let _ = s.flush();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut l = String::new();
            let _ = r.read_line(&mut l);
            l.clear();
            let _ = r.read_line(&mut l);
            let _ = s.write_all(b"PONG\r\nGARBAGE_UNKNOWN_CMD 123\r\n");
            let _ = s.flush();
            thread::sleep(Duration::from_millis(100));
        });
        let mut c = NatsJetStreamClient::connect(
            &NatsClientConfig {
                addr,
                timeout_ms: 1000,
                allow_private_endpoints_for_test: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let err = c
            .next_message()
            .expect_err("unrecognized NATS line must fail, not spin forever");
        assert!(matches!(err, DbError::Codec(_)));
        let _ = srv.join();
    }

    // (b) NATS server floods +OK frames -> capped by MAX_NATS_NON_DATA_FRAMES!
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.write_all(b"INFO {\"server_id\":\"S\",\"version\":\"2.10\"}\r\n");
            let _ = s.flush();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut l = String::new();
            let _ = r.read_line(&mut l);
            l.clear();
            let _ = r.read_line(&mut l);
            let _ = s.write_all(b"PONG\r\n");
            for _ in 0..200 {
                if s.write_all(b"+OK\r\n").is_err() {
                    break;
                }
            }
            let _ = s.flush();
        });
        let mut c = NatsJetStreamClient::connect(
            &NatsClientConfig {
                addr,
                timeout_ms: 1000,
                allow_private_endpoints_for_test: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let err = c
            .next_message()
            .expect_err("flood of +OK frames must hit control-frame cap");
        assert!(matches!(err, DbError::Http(_)));
        let _ = srv.join();
    }

    // (c) NATS slow-loris trickling 1 byte every 40ms with 250ms wall-clock deadline!
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let _ = s.write_all(b"INFO {\"server_id\":\"S\",\"version\":\"2.10\"}\r\n");
            let _ = s.flush();
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut l = String::new();
            let _ = r.read_line(&mut l);
            l.clear();
            let _ = r.read_line(&mut l);
            let _ = s.write_all(b"PONG\r\n");
            let _ = s.flush();
            // Trickle an incomplete line 1 byte every 40ms for up to 3 seconds
            for _ in 0..75 {
                if stop_c.load(Ordering::Relaxed) || s.write_all(b"A").is_err() {
                    break;
                }
                let _ = s.flush();
                thread::sleep(Duration::from_millis(40));
            }
        });
        let mut c = NatsJetStreamClient::connect(
            &NatsClientConfig {
                addr,
                timeout_ms: 250,
                allow_private_endpoints_for_test: true,
                ..Default::default()
            },
            None,
        )
        .unwrap();
        let t0 = Instant::now();
        let res = c.ping();
        let elapsed = t0.elapsed();
        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        assert!(matches!(res, Err(DbError::Timeout(_))), "expected Timeout, got {res:?}");
        assert!(
            elapsed < Duration::from_millis(1200),
            "NATS wall-clock deadline failed: took {elapsed:?}"
        );
    }

    // (d) Webhook slow-loris trickling header bytes every 40ms without `\r\n\r\n` must hit wall-clock deadline!
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_c = Arc::clone(&stop);
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 4096];
            let _ = s.read(&mut req_buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nX-Slow: ");
            let _ = s.flush();
            for _ in 0..75 {
                if stop_c.load(Ordering::Relaxed) || s.write_all(b"a").is_err() {
                    break;
                }
                let _ = s.flush();
                thread::sleep(Duration::from_millis(40));
            }
        });
        let mut mgr = CdcSinkManager::default();
        mgr.register_sink(CdcSinkDef {
            sink_id: "slow-wh".into(),
            tenant_id: "t1".into(),
            target: CdcSinkTarget::Webhook {
                url: format!("http://{addr}/slow"),
                hmac_secret: None,
                headers: BTreeMap::new(),
                secret_headers: BTreeMap::new(),
                timeout_ms: 250,
                max_retries: 0,
                initial_backoff_ms: 5,
                allow_private_endpoints_for_test: true,
            },
            batch_size: 10,
            enabled: true,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        let rec = CdcRecord {
            seq: 1,
            timestamp_ns: 1,
            tenant_id: "t1".into(),
            table: "spans".into(),
            op: CdcOp::Insert,
            payload: JsonValue::Null,
        };
        let t0 = Instant::now();
        let rep = mgr.deliver_batch("slow-wh", &[rec], None).unwrap();
        let elapsed = t0.elapsed();
        stop.store(true, Ordering::Relaxed);
        let _ = srv.join();
        assert!(!rep.delivered, "slow-loris incomplete response must fail");
        assert!(
            elapsed < Duration::from_millis(1200),
            "webhook wall-clock deadline failed: took {elapsed:?}"
        );
    }

    // (e) Webhook large response header block split across many small chunks completes swiftly (O(N))!
    {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let mut req_buf = [0u8; 4096];
            let _ = s.read(&mut req_buf);
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\nX-Pad: ");
            let pad = [b'z'; 256];
            for _ in 0..512 {
                // 128 KiB across 512 writes
                let _ = s.write_all(&pad);
            }
            // Split `\r\n\r\n` across two tiny writes to verify 3-byte overlap boundary!
            let _ = s.write_all(b"\r\n");
            let _ = s.flush();
            let _ = s.write_all(b"\r\n");
            let _ = s.flush();
        });
        let mut mgr = CdcSinkManager::default();
        mgr.register_sink(CdcSinkDef {
            sink_id: "fast-wh".into(),
            tenant_id: "t1".into(),
            target: CdcSinkTarget::Webhook {
                url: format!("http://{addr}/fast"),
                hmac_secret: None,
                headers: BTreeMap::new(),
                secret_headers: BTreeMap::new(),
                timeout_ms: 2000,
                max_retries: 0,
                initial_backoff_ms: 5,
                allow_private_endpoints_for_test: true,
            },
            batch_size: 10,
            enabled: true,
            created_ns: now_unix_nanos(),
        })
        .unwrap();
        let rec = CdcRecord {
            seq: 1,
            timestamp_ns: 1,
            tenant_id: "t1".into(),
            table: "spans".into(),
            op: CdcOp::Insert,
            payload: JsonValue::Null,
        };
        let rep = mgr.deliver_batch("fast-wh", &[rec], None).unwrap();
        assert!(rep.delivered);
        assert_eq!(rep.http_status, Some(200));
        let _ = srv.join();
    }
}

// ============================================================================
// 17. RT3-P1-10: Kafka `acks` / `partition` Validation & `acks == 0` No-Response Wire Mode
// ============================================================================

#[test]
fn test_rt3_p1_10_kafka_acks_validation_and_acks_zero_no_hang() {
    let mk_kafka = |partition: i32, acks: i16| CdcSinkTarget::KafkaProduce {
        broker: "kafka.example.com:9092".into(),
        topic: "events".into(),
        partition,
        acks,
        sasl_plain: None,
        use_tls: false,
        tls_server_name: None,
        timeout_ms: 1000,
        max_retries: 0,
        initial_backoff_ms: 5,
        allow_private_endpoints_for_test: false,
    };
    // Invalid acks / partition rejected in CDC sink validate
    assert!(matches!(mk_kafka(0, 0).validate(), Err(DbError::InvalidArgument(_))));
    assert!(matches!(mk_kafka(0, 2).validate(), Err(DbError::InvalidArgument(_))));
    assert!(matches!(mk_kafka(0, -2).validate(), Err(DbError::InvalidArgument(_))));
    assert!(matches!(mk_kafka(-1, 1).validate(), Err(DbError::InvalidArgument(_))));
    // Valid acks (-1, 1) with partition >= 0 accepted
    assert!(mk_kafka(0, 1).validate().is_ok());
    assert!(mk_kafka(3, -1).validate().is_ok());

    // Live KafkaWireClient::produce_with_version with acks == 0 writes frame and returns
    // immediately WITHOUT blocking for a broker response!
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let got_frame_len = Arc::new(AtomicUsize::new(0));
    let got_c = Arc::clone(&got_frame_len);
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
        let mut len_buf = [0u8; 4];
        if s.read_exact(&mut len_buf).is_ok() {
            let n = i32::from_be_bytes(len_buf) as usize;
            let mut body = vec![0u8; n];
            if s.read_exact(&mut body).is_ok() {
                got_c.store(n, Ordering::SeqCst);
            }
        }
        // Intentionally send NO response (Kafka acks=0 protocol) and keep socket open!
        thread::sleep(Duration::from_millis(500));
    });

    let mut client = KafkaWireClient::connect(
        &KafkaClientConfig {
            broker: addr,
            timeout_ms: 3000,
            allow_private_endpoints_for_test: true,
            ..Default::default()
        },
        None,
    )
    .unwrap();
    let t0 = Instant::now();
    let resp = client
        .produce_with_version(
            3,
            "events",
            0,
            0, // acks = 0 -> fire-and-forget!
            3000,
            &[KafkaProduceRecord {
                key: Some(b"k".to_vec()),
                value: Some(b"v".to_vec()),
                timestamp_ms: Some(1_700_000_000_000),
                headers: vec![],
            }],
        )
        .expect("produce with acks=0 must return immediately without awaiting response");
    assert!(
        t0.elapsed() < Duration::from_millis(400),
        "acks=0 must not block waiting for a response"
    );
    assert_eq!(resp.error_code, 0);
    assert_eq!(resp.base_offset, -1);
    let _ = srv.join();
    assert!(got_frame_len.load(Ordering::SeqCst) > 20);
}

// ============================================================================
// 18. RT3-P1-11: Cross-Tenant `register_source` Hijack & Checkpoint Purge on `remove_source`
// ============================================================================

#[test]
fn test_rt3_p1_11_stream_source_cross_tenant_hijack_and_checkpoint_purge() {
    let mut cat = StreamSourceCatalog::new();
    let mk_src = |id: &str, tenant: &str| StreamSourceDef {
        source_id: id.into(),
        tenant_id: tenant.into(),
        org_id: None,
        payload_format: PayloadFormat::Auto,
        kind: StreamSourceKind::Kafka {
            brokers: vec!["kafka.example.com:9092".into()],
            topic: "telemetry".into(),
            partitions: vec![0, 1],
            consumer_group: "cg".into(),
            sasl_plain: None,
            use_tls: false,
            tls_server_name: None,
            timeout_ms: 1000,
            allow_private_endpoints_for_test: false,
        },
        enabled: true,
        created_ns: now_unix_nanos(),
    };

    cat.register_source(mk_src("prod-kafka", "tenant_a")).unwrap();
    cat.register_source(mk_src("other-kafka", "tenant_c")).unwrap();
    cat.checkpoints_mut().commit_offset("prod-kafka", 0, 10, 11, 100);
    cat.checkpoints_mut().commit_offset("prod-kafka", 1, 20, 21, 200);
    cat.checkpoints_mut().commit_offset("other-kafka", 0, 5, 6, 50);

    // Tenant B attempts to overwrite/hijack Tenant A's source_id -> PermissionDenied!
    let err = cat
        .register_source(mk_src("prod-kafka", "tenant_b"))
        .expect_err("cross-tenant register_source must fail");
    assert!(matches!(err, DbError::PermissionDenied(_)));
    assert_eq!(cat.get_source("prod-kafka").unwrap().tenant_id, "tenant_a");

    // Same tenant update is permitted
    cat.register_source(mk_src("prod-kafka", "tenant_a")).unwrap();

    // remove_source MUST purge all partition checkpoints for "prod-kafka" while preserving "other-kafka"!
    assert!(cat.remove_source("prod-kafka"));
    assert_eq!(cat.checkpoints().next_offset("prod-kafka", 0), None);
    assert_eq!(cat.checkpoints().next_offset("prod-kafka", 1), None);
    assert_eq!(cat.checkpoints().next_offset("other-kafka", 0), Some(6));

    // Direct OffsetCheckpointStore::remove_source returns removed entry count
    assert_eq!(cat.checkpoints_mut().remove_source("other-kafka"), 1);
    assert_eq!(cat.checkpoints().next_offset("other-kafka", 0), None);
}

// ============================================================================
// 19. RT5-P1-3 Helper: Webhook Query-String Redaction & `has_secrets()`
// ============================================================================

#[test]
fn test_rt5_p1_3_webhook_url_query_redaction_and_has_secrets() {
    let tmp = TempDir::new("rt5_p1_3_query_redact");
    let kr = test_keyring();
    let secret_token = "sk-live-query-secret-987654321";

    let captured_req_line = Arc::new(Mutex::new(String::new()));
    let cap_c = Arc::clone(&captured_req_line);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = thread::spawn(move || {
        let (mut s, _) = listener.accept().unwrap();
        let mut r = BufReader::new(s.try_clone().unwrap());
        let mut line = String::new();
        let _ = r.read_line(&mut line);
        *cap_c.lock().unwrap() = line;
        let _ = s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
        let _ = s.flush();
    });

    let target = CdcSinkTarget::Webhook {
        url: format!("http://{addr}/hooks/cdc?api_key={secret_token}&team=sec"),
        hmac_secret: None,
        headers: BTreeMap::new(),
        secret_headers: BTreeMap::new(),
        timeout_ms: 2000,
        max_retries: 0,
        initial_backoff_ms: 5,
        allow_private_endpoints_for_test: true,
    };
    assert!(target.contains_secrets());
    assert!(target.has_secrets());

    // Public JSON and Debug MUST redact the query string!
    let json_str = target.to_json().to_canonical_string();
    assert!(!json_str.contains(secret_token), "query secret leaked in to_json: {json_str}");
    assert!(
        json_str.contains("/hooks/cdc?[REDACTED]"),
        "expected ?[REDACTED] in to_json: {json_str}"
    );
    let dbg_str = format!("{target:?}");
    assert!(!dbg_str.contains(secret_token), "query secret leaked in Debug: {dbg_str}");

    let mut mgr = CdcSinkManager::default();
    mgr.register_sink(CdcSinkDef {
        sink_id: "wh-query".into(),
        tenant_id: "t1".into(),
        target,
        batch_size: 10,
        enabled: true,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    assert!(mgr.contains_secrets());
    assert!(mgr.has_secrets());
    assert!(!mgr.to_json().to_canonical_string().contains(secret_token));

    // Persisting WITHOUT KeyRing MUST fail closed with PermissionDenied!
    let path = tmp.path().join("wh_query.tcdc");
    assert!(matches!(
        mgr.save_to_path(&path, None),
        Err(DbError::PermissionDenied(_))
    ));

    // Persisting WITH KeyRing succeeds, keeps secret off plaintext disk, and restores real URL on load!
    mgr.save_to_path(&path, Some(&kr)).unwrap();
    let disk = fs::read(&path).unwrap();
    assert!(
        !String::from_utf8_lossy(&disk).contains(secret_token),
        "secret token must be KMS-encrypted on disk"
    );

    let mut reloaded = CdcSinkManager::load_from_path(&path, Some(&kr)).unwrap();
    assert!(!reloaded.to_json().to_canonical_string().contains(secret_token));
    let rec = CdcRecord {
        seq: 1,
        timestamp_ns: 1,
        tenant_id: "t1".into(),
        table: "spans".into(),
        op: CdcOp::Insert,
        payload: JsonValue::Null,
    };
    let rep = reloaded.deliver_batch("wh-query", &[rec], None).unwrap();
    assert!(rep.delivered);
    let _ = srv.join();

    // Actual wire delivery sent the real query string!
    let req_line = captured_req_line.lock().unwrap().clone();
    assert!(
        req_line.contains(secret_token),
        "wire request should deliver real query string, got: {req_line}"
    );
}

// ============================================================================
// 20. RT5-P1-5 Helper: `IncrementalRollupEngine::ingest_batch_global`
// ============================================================================

#[test]
fn test_rt5_p1_5_ingest_batch_global_preserves_tenant_and_org_dims() {
    let engine = IncrementalRollupEngine::new();
    let bucket_ns = 60_000_000_000u64;

    // Empty when no global views exist
    let mut sp_a = make_span("tenant_a", "org_acme", "claude-sonnet-4", bucket_ns, 20.0, 0.05);
    sp_a.attributes
        .insert("workspace_id".into(), JsonValue::String("ws_alpha".into()));
    let mut sp_b = make_span("tenant_b", "org_beta", "gpt-4o", bucket_ns, 30.0, 0.10);
    sp_b.attributes
        .insert("workspace_id".into(), JsonValue::String("ws_beta".into()));

    assert_eq!(engine.ingest_batch_global(&[sp_a.clone(), sp_b.clone()]).unwrap(), 0);

    // Register a global view (`tenant_id == ""`) grouping by org_id, project_id, tenant_id, workspace_id
    engine
        .create_view(RollupViewDef {
            name: "global_cost_rollup".into(),
            tenant_id: "".into(),
            time_bucket_ns: bucket_ns,
            group_by_fields: vec![
                "org_id".into(),
                "project_id".into(),
                "tenant_id".into(),
                "workspace_id".into(),
                "model".into(),
            ],
            where_filters: vec![],
            metrics: vec![
                RollupMetricSpec::count(),
                RollupMetricSpec::sum("cost_usd"),
            ],
            max_groups_per_view: 1000,
            created_ns: now_unix_nanos(),
        })
        .unwrap();

    // Also register a tenant-scoped view under "tenant_a" — MUST NOT be fed by `ingest_batch_global`!
    engine
        .create_view(RollupViewDef {
            name: "tenant_a_only".into(),
            tenant_id: "tenant_a".into(),
            time_bucket_ns: bucket_ns,
            group_by_fields: vec!["model".into()],
            where_filters: vec![],
            metrics: vec![RollupMetricSpec::count()],
            max_groups_per_view: 1000,
            created_ns: now_unix_nanos(),
        })
        .unwrap();

    let spans = vec![sp_a, sp_b];
    let fed = engine.ingest_batch_global(&spans).unwrap();
    assert_eq!(fed, 2);

    // Original spans were NOT mutated (attributes still intact)
    assert_eq!(
        spans[0].attributes.get("org_id").and_then(|v| v.as_str()),
        Some("org_acme")
    );
    assert_eq!(
        spans[0].attributes.get("project_id").and_then(|v| v.as_str()),
        Some("tenant_a")
    );
    assert_eq!(
        spans[0].attributes.get("workspace_id").and_then(|v| v.as_str()),
        Some("ws_alpha")
    );

    // Global view received BOTH spans with ALL org/project/tenant/workspace dimensions preserved!
    let res = engine
        .query_rollup("global_cost_rollup", "", None, &[])
        .unwrap();
    assert_eq!(res.rows.len(), 2);
    let row_a = res
        .rows
        .iter()
        .find(|r| r.dimensions["org_id"] == "org_acme")
        .expect("org_acme row must exist with preserved org_id");
    assert_eq!(row_a.dimensions["project_id"], "tenant_a");
    assert_eq!(row_a.dimensions["tenant_id"], "tenant_a");
    assert_eq!(row_a.dimensions["workspace_id"], "ws_alpha");
    assert_eq!(row_a.dimensions["model"], "claude-sonnet-4");
    assert_eq!(row_a.count("count"), Some(1));
    assert!((row_a.sum("sum_cost_usd").unwrap() - 0.05).abs() < 1e-6);

    let row_b = res
        .rows
        .iter()
        .find(|r| r.dimensions["org_id"] == "org_beta")
        .expect("org_beta row must exist with preserved org_id");
    assert_eq!(row_b.dimensions["project_id"], "tenant_b");
    assert_eq!(row_b.dimensions["tenant_id"], "tenant_b");
    assert_eq!(row_b.dimensions["workspace_id"], "ws_beta");
    assert_eq!(row_b.count("count"), Some(1));

    // Tenant-scoped view was NOT touched by `ingest_batch_global`!
    assert_eq!(
        engine
            .view_stats("tenant_a_only", "tenant_a")
            .unwrap()
            .ingested_spans,
        0
    );
}

#[test]
fn tra280_non_utf8_and_bad_array_item_are_skippable_json_errors() {
    for payload in [&b"{\"name\":\"\xff\"}"[..], &br#"[{"name":"a"},5]"#[..]] {
        let err = decode_stream_payload_to_spans(payload, PayloadFormat::TrajectJson, "t1", None)
            .expect_err("malformed stream payload must be rejected");
        assert!(
            matches!(err, DbError::Json(_)),
            "payload {payload:?} must fail with DbError::Json (skippable), got {err:?}"
        );
    }
}
