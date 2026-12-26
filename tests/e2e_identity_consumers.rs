//! The replication conflict key and the tenant used for routing have different
//! jobs. Exercise both using ordinary role-stamped records and a local stream.
use std::{path::PathBuf, sync::Arc};
use trajectdb::cluster::geo_replication::{
    GeoResidencyPolicy, GeoResidencyRegistry, RegionId, WanReplicationStream, WanStreamConfig,
    WanWalRecord, decode_wan_frame,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::streaming::cdc_sink::{CdcOp, CdcRecord};
use trajectdb::streaming::incremental_mv::{RollupMetricSpec, RollupViewDef};
use trajectdb::streaming::kafka_nats::{PayloadFormat, decode_stream_payload_to_spans};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

const TENANT: i64 = 9_007_199_254_740_993;
struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("identity-{}", SpanId::new_random().to_hex())))
    }
    fn open(&self) -> TrajectDb {
        let mut cfg = DbConfig::new(&self.0);
        cfg.wal_sync_mode = trajectdb::storage::wal::SyncMode::Always;
        TrajectDb::open(cfg).unwrap()
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
fn role(db: &TrajectDb, name: &str, col: &str, value: &str) {
    db.query(&format!("CREATE ROLE {name}")).unwrap();
    db.query(&format!("GRANT WRITE ON spans TO {name}"))
        .unwrap();
    db.query(&format!(
        "CREATE POLICY policy_{name} ON spans FOR {name} USING ({col} = '{value}')"
    ))
    .unwrap();
}
fn sample() -> Span {
    let mut span = Span {
        trace_id: TraceId([4; 16]),
        span_id: SpanId([9; 8]),
        start_ns: 1_700_000_000_000_000_000,
        end_ns: 1_700_000_000_000_000_001,
        name: "sample".into(),
        ..Default::default()
    };
    span.attributes
        .insert("tenant_id".into(), JsonValue::Int(TENANT));
    span
}
fn stamp(db: &TrajectDb, name: &str, mut span: Span) -> Span {
    db.validate_span_write_scope(std::slice::from_mut(&mut span), Some(name))
        .unwrap();
    span
}
fn create_counts(db: &TrajectDb, tenant: &str) {
    db.create_rollup_view(RollupViewDef {
        name: "counts".into(),
        tenant_id: tenant.into(),
        time_bucket_ns: 60_000_000_000,
        group_by_fields: vec![],
        where_filters: vec![],
        metrics: vec![RollupMetricSpec::count()],
        max_groups_per_view: 16,
        created_ns: 1,
    })
    .unwrap();
}
fn counts(db: &TrajectDb, tenant: &str) -> i64 {
    db.query_rollup_view("counts", tenant, None, None)
        .unwrap()
        .rows
        .iter()
        .map(|r| r[1].as_i64().unwrap())
        .sum()
}

#[test]
fn numeric_tenant_stamped_routing_survives_rollup_and_restart() {
    let dir = Temp::new();
    let db = dir.open();
    let tenant = TENANT.to_string();
    role(&db, "writer", "tenant_id", &tenant);
    create_counts(&db, &tenant);
    let mut original = sample();
    original
        .attributes
        .insert("project_id".into(), JsonValue::String("project-19".into()));
    original
        .attributes
        .insert("_version".into(), JsonValue::Int(1));
    let original = stamp(&db, "writer", original);
    let cdc = CdcRecord::from_span(1, CdcOp::Insert, &original);
    assert_eq!(
        cdc.tenant_id, tenant,
        "CDC must match the configured tenant"
    );
    assert_eq!(
        original.lww_key().tenant_scope,
        format!("tenant_id={tenant}")
    );
    db.ingest_spans_lww(vec![original.clone()]).unwrap();
    assert_eq!(counts(&db, &tenant), 1);
    db.flush().unwrap();
    drop(db);
    let db = dir.open();
    assert_eq!(counts(&db, &tenant), 1);
    let mut newer = original.clone();
    newer.name = "updated".into();
    newer
        .attributes
        .insert("tenant_id".into(), JsonValue::String(tenant.clone()));
    newer
        .attributes
        .insert("_version".into(), JsonValue::Int(2));
    db.ingest_spans_lww(vec![newer]).unwrap();
    assert_eq!(counts(&db, &tenant), 1);
    db.query("OPTIMIZE TABLE spans FINAL").unwrap();
    assert_eq!(db.get_trace_spans(&original.trace_id).unwrap().len(), 1);
}

#[test]
fn stamped_user_without_project_routes_by_bare_identity() {
    let dir = Temp::new();
    let db = dir.open();
    role(&db, "writer", "user_id", "123");
    create_counts(&db, "123");
    let mut span = sample();
    span.attributes.clear();
    let span = stamp(&db, "writer", span);
    db.ingest_spans_lww(vec![span.clone()]).unwrap();
    assert_eq!(counts(&db, "123"), 1);
    assert_eq!(
        CdcRecord::from_span(1, CdcOp::Insert, &span).tenant_id,
        "123"
    );
    assert_eq!(span.lww_key().tenant_scope, "user_id=123");
}

#[test]
fn stream_source_preserves_bare_tenant_for_sink_and_rollup() {
    let dir = Temp::new();
    let db = dir.open();
    let tenant = TENANT.to_string();
    create_counts(&db, &tenant);
    let mut rows = decode_stream_payload_to_spans(
        br#"{"name":"stream row","start_ns":1700000000000000000}"#,
        PayloadFormat::TrajectJson,
        &tenant,
        None,
    )
    .unwrap();
    let row = rows.pop().unwrap();
    assert_eq!(row.tenant_scope(), tenant);
    assert_eq!(
        CdcRecord::from_span(1, CdcOp::Insert, &row).tenant_id,
        tenant
    );
    db.ingest_spans(vec![row]).unwrap();
    assert_eq!(counts(&db, &tenant), 1);
}

#[test]
fn independent_scopes_in_a_single_wan_tenant_keep_distinct_winners() {
    let (one, two) = (Temp::new(), Temp::new());
    let a = Arc::new(one.open());
    let b = Arc::new(two.open());
    let source = RegionId::new("west").unwrap();
    let target = RegionId::new("east").unwrap();
    let registry = Arc::new(GeoResidencyRegistry::new());
    registry
        .upsert_policy(
            GeoResidencyPolicy::active_active(
                TENANT.to_string(),
                source.clone(),
                vec![target.clone()],
            )
            .unwrap(),
        )
        .unwrap();
    let sender =
        WanReplicationStream::new(a.clone(), registry.clone(), WanStreamConfig::new(source))
            .unwrap();
    let receiver =
        WanReplicationStream::new(b.clone(), registry, WanStreamConfig::new(target.clone()))
            .unwrap();
    sender.register_peer(target.clone()).unwrap();
    role(&a, "first_writer", "user_id", "alice");
    role(&a, "second_writer", "user_id", "bob");
    let first = stamp(&a, "first_writer", sample());
    let second = stamp(&a, "second_writer", sample());
    assert_ne!(first.lww_key(), second.lww_key());
    let (_, r1) = sender
        .local_write_span(first, Some(1_700_000_000_000_000_002))
        .unwrap();
    let (_, r2) = sender
        .local_write_span(second, Some(1_700_000_000_000_000_001))
        .unwrap();
    assert_eq!(r1.tenant_id, TENANT.to_string());
    assert_ne!(r1.conflict_key(), r2.conflict_key());
    assert_eq!(
        WanWalRecord::from_json(&r1.to_json())
            .unwrap()
            .conflict_key(),
        r1.conflict_key()
    );
    assert_eq!(sender.enqueue_batches_for_peer(&target, false).unwrap(), 1);
    let batch = sender.peek_pending_batch(&target).unwrap().unwrap();
    let (header, payload) = decode_wan_frame(&batch.wire_frame, None, false).unwrap();
    let ack = receiver
        .apply_decoded_batch(&header, &payload, false)
        .unwrap();
    assert!(ack.accepted);
    assert_eq!(ack.applied_records, 2);
    for db in [&a, &b] {
        let mut users = db
            .get_trace_spans(&sample().trace_id)
            .unwrap()
            .into_iter()
            .map(|s| s.user_id)
            .collect::<Vec<_>>();
        users.sort();
        assert_eq!(users, ["alice", "bob"]);
    }
    sender
        .ack_pending_batch(&target, batch.batch_seq, &ack)
        .unwrap();
    let mut finished = stamp(&a, "first_writer", sample());
    finished
        .attributes
        .insert("is_deleted".into(), JsonValue::Bool(true));
    let (version, tombstone) = sender
        .local_write_span(finished, Some(1_700_000_000_000_000_003))
        .unwrap();
    assert!(version.is_deleted);
    assert_eq!(tombstone.conflict_key(), r1.conflict_key());
    assert_eq!(sender.enqueue_batches_for_peer(&target, false).unwrap(), 1);
    let batch = sender.peek_pending_batch(&target).unwrap().unwrap();
    let (header, payload) = decode_wan_frame(&batch.wire_frame, None, false).unwrap();
    assert_eq!(
        receiver
            .apply_decoded_batch(&header, &payload, false)
            .unwrap()
            .applied_records,
        1
    );
    for db in [&a, &b] {
        let rows = db.get_trace_spans(&sample().trace_id).unwrap();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].user_id, "bob");
    }
}

#[test]
fn http_split_round_trip_preserves_stamped_identity() {
    use trajectdb::cluster::rebalancer::{HttpShardSplitTransport, ShardSplitTransport};
    use trajectdb::server::http::spawn_server;
    let (from, to) = (Temp::new(), Temp::new());
    let db = from.open();
    role(&db, "writer", "tenant_id", &TENANT.to_string());
    let row = stamp(&db, "writer", sample());
    let original = row.lww_key();
    db.ingest_spans(vec![row]).unwrap();
    let source = spawn_server(db, "127.0.0.1:0", 2).unwrap();
    let destination = spawn_server(to.open(), "127.0.0.1:0", 2).unwrap();
    let source_addr = [format!("http://{}", source.addr)];
    let dest_addr = [format!("http://{}", destination.addr)];
    let transport = HttpShardSplitTransport::new();
    let page = transport
        .export_spans_page(1, &source_addr, "sample-export", 0, 16)
        .unwrap();
    assert_eq!(page.spans.len(), 1);
    assert_eq!(page.spans[0].lww_key(), original);
    assert_eq!(
        transport
            .import_spans_verified(2, &dest_addr, page.spans, &page.batch_blake3)
            .unwrap(),
        1
    );
    let page = transport
        .export_spans_page(2, &dest_addr, "sample-receipt", 0, 16)
        .unwrap();
    assert_eq!(page.spans.len(), 1);
    assert_eq!(page.spans[0].lww_key(), original);
    source.stop();
    destination.stop();
}

#[test]
fn long_lossless_id_survives_wal_and_compaction() {
    let dir = Temp::new();
    let db = dir.open();
    let id = "external-".to_owned() + &"r".repeat(2500);
    let raw = trajectdb::codec::json::parse(&format!(
        r#"{{"trace_id":"{}","span_id":"{id}","name":"sample","tenant_id":{TENANT},"_version":1}}"#,
        sample().trace_id.to_hex()
    ))
    .unwrap();
    let row = Span::from_json(&raw).unwrap();
    let key = row.lww_key();
    db.ingest_spans(vec![row]).unwrap();
    drop(db);
    let db = dir.open();
    let stored = db.get_trace_spans(&sample().trace_id).unwrap();
    assert_eq!(stored.len(), 1);
    assert_eq!(
        stored[0].lww_key().raw_span_id.as_ref().map(String::len),
        Some(id.len())
    );
    assert_eq!(stored[0].lww_key(), key);
    db.flush().unwrap();
    db.query("OPTIMIZE TABLE spans FINAL").unwrap();
    assert_eq!(
        db.get_trace_spans(&sample().trace_id).unwrap()[0].lww_key(),
        key
    );
}

#[test]
fn numeric_identity_round_trips_without_float_conversion() {
    let dir = Temp::new();
    let db = dir.open();
    let mut source = sample();
    source
        .attributes
        .insert("tenant_id".into(), JsonValue::Int(TENANT));
    assert_eq!(source.tenant_scope(), TENANT.to_string());
    let mut record = CdcRecord::from_span(1, CdcOp::Insert, &source).to_json();
    if let JsonValue::Object(m) = &mut record {
        m.insert("tenant_id".into(), JsonValue::Int(TENANT));
    }
    assert_eq!(
        CdcRecord::from_json(&record).unwrap().tenant_id,
        TENANT.to_string()
    );
    db.ingest_spans(vec![source]).unwrap();
    let tid = sample().trace_id.to_hex();
    db.prove_trace(&tid, &TENANT.to_string()).unwrap();
    db.flush().unwrap();
    drop(db);
    dir.open().prove_trace(&tid, &TENANT.to_string()).unwrap();
}
