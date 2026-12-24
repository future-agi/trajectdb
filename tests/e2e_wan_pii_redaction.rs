//! with PII redaction on, spans queued for WAN replication carry the same redaction
//! as local storage. The redaction-off run is the positive control: the planted values must
//! reach the outbound frame there.
use std::collections::BTreeMap;
use std::sync::Arc;
use trajectdb::cluster::geo_replication::{
    GeoResidencyPolicy, GeoResidencyRegistry, RegionId, WanAuthConfig, WanReplicationMesh,
    WanStreamConfig, decode_wan_frame,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

const EMAIL: &str = "alice.smith@example.com";
const SSN: &str = "123-45-6789";
// Luhn-valid, so span redaction would rewrite it to [REDACTED_CARD]. A valid WAN tenant id.
const NUMERIC_TENANT: &str = "4111111111111111";

fn planted_span(tenant: &str) -> Span {
    let mut attributes = BTreeMap::new();
    attributes.insert("project_id".to_string(), JsonValue::String(tenant.to_string()));
    attributes.insert("note".to_string(), JsonValue::String(format!("reach {EMAIL}")));
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: "wan-redaction".into(),
        start_ns: 1_750_000_000_000_000_000,
        end_ns: 1_750_000_000_100_000_000,
        output_text: format!("mail {EMAIL} SSN {SSN}"),
        status_message: format!("failed for {EMAIL}"),
        attributes,
        ..Span::default()
    }
}

/// Ingest two local spans with a WAN mesh attached and return the record count and decoded
/// payload of the batch queued for the peer region.
fn queued_wan_payload(redact: bool) -> (u64, String) {
    let dir = std::env::temp_dir().join(format!(
        "tra59-wan-{redact}-{}",
        SpanId::new_random().to_hex()
    ));
    let mut cfg = DbConfig::new(&dir);
    cfg.enable_pii_redaction = redact;
    let db = Arc::new(TrajectDb::open(cfg).unwrap());
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let reg = Arc::new(GeoResidencyRegistry::new());
    for tenant in ["acme", NUMERIC_TENANT] {
        reg.upsert_policy(
            GeoResidencyPolicy::active_active(tenant, us.clone(), vec![eu.clone()]).unwrap(),
        )
        .unwrap();
    }
    let mesh = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db),
            reg,
            WanStreamConfig::new(us),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh.stream().register_peer(eu.clone()).unwrap();
    db.attach_wan_mesh(Arc::clone(&mesh)).unwrap();

    db.ingest_spans(vec![planted_span("acme"), planted_span(NUMERIC_TENANT)])
        .unwrap();
    assert_eq!(mesh.stream().enqueue_batches_for_peer(&eu, false).unwrap(), 1);
    let batch = mesh.stream().peek_pending_batch(&eu).unwrap().unwrap();
    let (_, payload) = decode_wan_frame(&batch.wire_frame, None, false).unwrap();
    let text = String::from_utf8(payload).unwrap();
    let _ = std::fs::remove_dir_all(&dir);
    (batch.record_count, text)
}

#[test]
fn wan_outbound_spans_are_redacted() {
    let (control_records, control) = queued_wan_payload(false);
    assert_eq!(control_records, 2);
    assert!(
        control.contains(EMAIL) && control.contains(SSN),
        "positive control: without redaction the planted values must reach the WAN frame"
    );

    // Whether a tenant id that redaction rewrites is still queued awaits an owner ruling,
    // so the redacted run checks the payload only, not the record count.
    let (_, redacted) = queued_wan_payload(true);
    assert!(!redacted.contains(EMAIL), "TRA-59: WAN frame carries the raw email");
    assert!(!redacted.contains(SSN), "TRA-59: WAN frame carries the raw SSN");
    assert!(redacted.contains("[REDACTED_EMAIL]"));
    assert!(redacted.contains("[REDACTED_SSN]"));
}
