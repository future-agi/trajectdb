//! End-to-end regression tests for WAN geo-replication default-allow behavior, durable
//! residency-filtered hold-back & restart/backfill without batch gaps, strict-policy permanent
//! filtering, retention-cap overflow accounting, tenantless peer non-wedging, and custom OIDC
//! tenant column residency enforcement.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use trajectdb::cluster::geo_replication::{
    GeoResidencyPolicy, GeoResidencyRegistry, LwwStamp, RegionId, RegionVectorClock,
    WanAuthConfig, WanBatchAck, WanCheckpointStore, WanCompression, WanFrameMeta, WanFrameType,
    WanRecordOp, WanReplicationMesh, WanReplicationStream, WanStreamConfig, WanWalRecord,
    decode_wan_frame, encode_wan_frame, read_wan_frame_from_stream,
};
use trajectdb::cluster::wan_outbound_log::WanOutboundLog;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::security::OidcConfig;
use trajectdb::server::http::spawn_server;
use trajectdb::{DbConfig, Span, SpanId, SpanKind, TraceId, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_wan_geo_{tag}_{}",
            SpanId::new_random().to_hex()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn wait_until(timeout: Duration, desc: &str, mut cond: impl FnMut() -> bool) {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if cond() {
            return;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    panic!("timed out after {timeout:?} waiting for: {desc}");
}

fn make_span(tenant: Option<&str>, name: &str, offset: u64) -> Span {
    let mut attrs = BTreeMap::new();
    if let Some(t) = tenant {
        attrs.insert("project_id".into(), JsonValue::String(t.to_string()));
    }
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.to_string(),
        kind: SpanKind::Llm,
        start_ns: 1_760_000_000_000_000_000 + offset * 1_000_000,
        end_ns: 1_760_000_000_000_500_000 + offset * 1_000_000,
        attributes: attrs,
        ..Span::default()
    }
}

fn post_http(addr: &str, path: &str, body: &[u8]) -> u16 {
    let mut stream = TcpStream::connect(addr).expect("connect HTTP server");
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    let mut resp = Vec::new();
    let _ = stream.read_to_end(&mut resp);
    let head = String::from_utf8_lossy(&resp);
    head.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0)
}

#[test]
fn wan_geo_default_config_ships_unregistered_and_unscoped_batch_and_otlp_spans() {
    let dir = TempDirGuard::new("default_allow");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    // Default DbConfig has `geo_default_deny_unregistered = false` and no residency policies.
    let db_a = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let db_b = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("eu_db")).with_region_id("eu-west-1")).unwrap(),
    );

    let mesh_a = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_a),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );

    mesh_a
        .add_peer(
            eu.clone(),
            mesh_b.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    mesh_b
        .add_peer(
            us.clone(),
            mesh_a.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();

    db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

    let mut bg_a = mesh_a
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();
    let mut bg_b = mesh_b
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();

    // 1. Batch write with an unregistered tenant (no residency policy registered).
    db_a.ingest_spans(vec![
        make_span(Some("unreg-tenant"), "batch_unreg_1", 1),
        make_span(Some("unreg-tenant"), "batch_unreg_2", 2),
    ])
    .expect("insert unregistered-tenant batch");

    // 2. Batch write with no tenant attribute (unscoped/default span).
    db_a.ingest_spans(vec![make_span(None, "batch_unscoped_1", 3)])
        .expect("insert unscoped batch");

    // 3. OTLP/HTTP `/v1/traces` ingest with no tenant attribute.
    let http_a = spawn_server((*db_a).clone(), "127.0.0.1:0", 2).expect("spawn HTTP server");
    let otlp_payload = br#"{"resourceSpans":[{"scopeSpans":[{"spans":[{"traceId":"00000000000000000000000000051501","spanId":"0000000000051501","name":"otlp_unscoped_1","startTimeUnixNano":"1760000000004000000","endTimeUnixNano":"1760000000004500000"}]}]}]}"#;
    let code = post_http(&http_a.addr, "/v1/traces", otlp_payload);
    assert_eq!(code, 200, "OTLP ingest must succeed under default config");

    // All 4 spans (2 unregistered-tenant batch + 1 unscoped batch + 1 OTLP) MUST reach peer B!
    wait_until(
        Duration::from_secs(5),
        "all 4 default-allowed spans replicate to EU peer",
        || {
            db_b.query("SELECT COUNT(*) FROM spans")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(4)
        },
    );

    let names: Vec<String> = db_b
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        names,
        vec![
            "batch_unreg_1",
            "batch_unreg_2",
            "batch_unscoped_1",
            "otlp_unscoped_1"
        ]
    );

    let status = db_a.geo_replication_status().unwrap();
    let eu_peer = status
        .get("peers")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|p| p.get("peer_region").and_then(|r| r.as_str()) == Some("eu-west-1"))
        })
        .expect("eu-west-1 peer status");
    assert_eq!(
        eu_peer
            .get("records_filtered_residency")
            .and_then(|v| v.as_u64()),
        Some(0)
    );
    assert!(
        eu_peer
            .get("records_shipped")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            >= 4
    );

    http_a.stop();
    bg_a.stop();
    bg_b.stop();
    mesh_a.shutdown();
    mesh_b.shutdown();
}

#[test]
fn wan_geo_default_deny_surfaces_nonzero_rpo_lag_and_backfills_after_policy_registration() {
    let dir = TempDirGuard::new("deny_lag_backfill");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let us_ckpt = dir.0.join("us_wan.twnc");
    let us_out_log = dir.0.join("us_outbound");
    let eu_ckpt = dir.0.join("eu_wan.twnc");
    let eu_out_log = dir.0.join("eu_outbound");

    let db_a = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let db_b = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("eu_db")).with_region_id("eu-west-1")).unwrap(),
    );

    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(eu.clone())
                .with_compression(WanCompression::Lz4)
                .with_checkpoint(&eu_ckpt, None)
                .with_outbound_log_dir(&eu_out_log),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let eu_addr = mesh_b.local_addr().unwrap().to_string();

    let start_mesh_a = |db: &Arc<TrajectDb>| {
        let m = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(db),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us.clone())
                    .with_compression(WanCompression::Lz4)
                    .with_checkpoint(&us_ckpt, None)
                    .with_outbound_log_dir(&us_out_log),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        m.add_peer(eu.clone(), eu_addr.clone(), WanAuthConfig::default())
            .unwrap();
        db.attach_wan_mesh(Arc::clone(&m)).unwrap();
        m
    };

    let mesh_a = start_mesh_a(&db_a);
    mesh_b
        .add_peer(
            us.clone(),
            mesh_a.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

    // Ingest 3 spans for an unregistered tenant before enabling `geo_default_deny_unregistered = true`
    // and before starting the background replicator.
    db_a.ingest_spans(vec![
        make_span(Some("late-policy-co"), "early_1", 1),
        make_span(Some("late-policy-co"), "early_2", 2),
        make_span(Some("late-policy-co"), "early_3", 3),
    ])
    .expect("insert early spans");

    // Enable fail-closed default-deny on both nodes.
    db_a.set_geo_default_deny_unregistered(true).unwrap();
    db_b.set_geo_default_deny_unregistered(true).unwrap();

    // Direct unregistered writes are now blocked fail-closed.
    assert!(
        db_a.ingest_spans(vec![make_span(Some("blocked-co"), "must_fail", 4)])
            .is_err(),
        "unregistered write must fail closed when geo_default_deny_unregistered = true"
    );

    // Scan peer `eu-west-1` while unregistered: records MUST be held durably, not shipped.
    assert_eq!(
        mesh_a.stream().enqueue_batches_for_peer(&eu, true).unwrap(),
        0
    );
    assert_eq!(
        db_b.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0),
        "filtered unregistered tenant records must not reach peer"
    );
    let status_filtered = db_a.geo_replication_status().unwrap();
    let max_lag_filtered = status_filtered
        .get("max_rpo_lag_ms")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    assert!(
        max_lag_filtered > 0,
        "max_rpo_lag_ms must be > 0 while unregistered records are withheld, got {max_lag_filtered} (status={status_filtered:?})"
    );
    let eu_peer = status_filtered
        .get("peers")
        .and_then(|v| v.as_array())
        .and_then(|arr| {
            arr.iter()
                .find(|p| p.get("peer_region").and_then(|r| r.as_str()) == Some("eu-west-1"))
        })
        .expect("eu peer");
    assert!(
        eu_peer
            .get("records_filtered_residency")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            >= 3
    );

    // RESTART #1 (before policy registration): held-back records and nonzero lag MUST survive restart!
    mesh_a.shutdown();
    let mesh_a_restarted = start_mesh_a(&db_a);
    let status_after_restart = db_a.geo_replication_status().unwrap();
    assert!(
        status_after_restart
            .get("max_rpo_lag_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            > 0,
        "held-back unregistered lag must survive restart (status={status_after_restart:?})"
    );

    // Register residency policy allowing `late-policy-co` across US <-> EU.
    let policy =
        GeoResidencyPolicy::active_active("late-policy-co", us.clone(), vec![eu.clone()]).unwrap();
    db_a.set_geo_residency_policy(policy.clone()).unwrap();
    db_b.set_geo_residency_policy(policy).unwrap();

    // Enqueue the replay batch on A (persisting its durable inflight range + batch_seq=1),
    // then RESTART #2 BEFORE peer B receives or ACKs batch_seq=1!
    let replayed_batches = mesh_a_restarted
        .stream()
        .enqueue_batches_for_peer(&eu, true)
        .unwrap();
    assert_eq!(replayed_batches, 1, "expected 1 replayed batch enqueued");
    assert_eq!(
        mesh_a_restarted
            .stream()
            .peek_pending_batch(&eu)
            .unwrap()
            .expect("pending replay batch")
            .batch_seq,
        1
    );

    mesh_a_restarted.shutdown();
    let mesh_a_final = start_mesh_a(&db_a);
    // Rebuilt inflight batch MUST retain batch_seq = 1 (zero peer sequence gap!).
    let rebuilt = mesh_a_final
        .stream()
        .peek_pending_batch(&eu)
        .unwrap()
        .expect("replayed batch range must survive restart before peer ACK");
    assert_eq!(rebuilt.batch_seq, 1);
    assert_eq!(rebuilt.record_count, 3);

    // Now start background replicator and verify Peer B receives all 3 earlier spans cleanly and lag returns to 0!
    let mut bg_a = mesh_a_final
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();
    wait_until(
        Duration::from_secs(5),
        "earlier filtered records backfill to EU peer after restart & policy registration",
        || {
            db_b.query("SELECT COUNT(*) FROM spans WHERE project_id = 'late-policy-co'")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(3)
        },
    );
    wait_until(
        Duration::from_secs(5),
        "max_rpo_lag_ms returns to 0 after backfill completes",
        || {
            db_a.geo_replication_status()
                .ok()
                .and_then(|st| st.get("max_rpo_lag_ms").and_then(|v| v.as_u64()))
                == Some(0)
        },
    );
    let final_lag = mesh_a_final.lag_report_for(&eu).unwrap().unwrap();
    assert_eq!(final_lag.high_water_acked_seq, 1);

    bg_a.stop();
    mesh_a_final.shutdown();
    mesh_b.shutdown();
}

#[test]
fn wan_geo_strict_policy_denied_span_never_replayed_after_policy_drop() {
    let dir = TempDirGuard::new("strict_never_replay");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let db_a = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let db_b = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("eu_db")).with_region_id("eu-west-1")).unwrap(),
    );

    let strict =
        GeoResidencyPolicy::strict_pinned("sovereign-bank", us.clone(), vec![us.clone()]).unwrap();
    let global =
        GeoResidencyPolicy::active_active("global-ok", us.clone(), vec![eu.clone()]).unwrap();
    db_a.set_geo_residency_policy(strict.clone()).unwrap();
    db_a.set_geo_residency_policy(global.clone()).unwrap();
    db_b.set_geo_residency_policy(strict).unwrap();
    db_b.set_geo_residency_policy(global).unwrap();

    let mesh_a = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_a),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_a
        .add_peer(
            eu.clone(),
            mesh_b.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

    let mut bg_a = mesh_a
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();

    // Write 2 STRICT-pinned spans + 1 allowed control span.
    db_a.ingest_spans(vec![
        make_span(Some("sovereign-bank"), "strict_secret_1", 1),
        make_span(Some("sovereign-bank"), "strict_secret_2", 2),
        make_span(Some("global-ok"), "control_before_drop", 3),
    ])
    .unwrap();

    wait_until(Duration::from_secs(5), "control span reaches EU", || {
        db_b.query("SELECT COUNT(*) FROM spans WHERE project_id = 'global-ok'")
            .ok()
            .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
            == Some(1)
    });
    assert_eq!(
        db_b.query("SELECT COUNT(*) FROM spans WHERE project_id = 'sovereign-bank'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "STRICT-pinned spans must not leave US"
    );

    // Drop the STRICT policy on both nodes (or replace with ActiveActive) and write a NEW span.
    db_a.delete_geo_residency_policy("sovereign-bank").unwrap();
    db_b.delete_geo_residency_policy("sovereign-bank").unwrap();
    db_a.ingest_spans(vec![make_span(
        Some("sovereign-bank"),
        "post_drop_allowed",
        4,
    )])
    .unwrap();

    wait_until(
        Duration::from_secs(5),
        "post-drop span replicates to EU",
        || {
            db_b.query("SELECT COUNT(*) FROM spans WHERE name = 'post_drop_allowed'")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(1)
        },
    );

    // Earlier STRICT-denied spans MUST NEVER be replayed after policy drop!
    let eu_names: Vec<String> = db_b
        .query("SELECT name FROM spans WHERE project_id = 'sovereign-bank' ORDER BY name")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        eu_names,
        vec!["post_drop_allowed"],
        "STRICT policy-denied spans must NEVER replay after policy is dropped"
    );

    bg_a.stop();
    mesh_a.shutdown();
    mesh_b.shutdown();
}

fn ok_ack(batch_seq: u64, applied_records: u64) -> WanBatchAck {
    WanBatchAck {
        accepted: true,
        duplicate: false,
        batch_seq,
        applied_records,
        conflicts_resolved: 0,
        violations_blocked: 0,
        high_water_seq: batch_seq,
        ack_timestamp_ns: now_unix_nanos(),
        error: None,
        blocked_tenants: Vec::new(),
    }
}

fn decode_batch_records(wire_frame: &[u8]) -> Vec<WanWalRecord> {
    let (_hdr, raw) = decode_wan_frame(wire_frame, None, false).expect("decode TWAN01 frame");
    let text = std::str::from_utf8(&raw).expect("utf8 batch payload");
    let val = json::parse(text).expect("parse batch json");
    val.get("records")
        .and_then(|v| v.as_array())
        .expect("records array")
        .iter()
        .map(|item| WanWalRecord::from_json(item).expect("parse WanWalRecord"))
        .collect()
}

/// Mirror of v1.12.0 (`fb0a000a`) `extract_canonical_span_tenant`.
fn v112_extract_canonical_span_tenant(span: &Span) -> Result<String, String> {
    let mut found = std::collections::BTreeSet::new();
    for (k, val) in &span.attributes {
        let is_std = k.eq_ignore_ascii_case("project_id")
            || k.eq_ignore_ascii_case("tenant_id")
            || k.eq_ignore_ascii_case("org_id")
            || k.eq_ignore_ascii_case("workspace_id");
        if !is_std {
            continue;
        }
        match val {
            JsonValue::Null => {}
            JsonValue::String(s) if !s.trim().is_empty() => {
                found.insert(s.trim().to_ascii_lowercase());
            }
            JsonValue::String(_) => {}
            JsonValue::Int(i) => {
                found.insert(i.to_string());
            }
            _ => return Err(format!("unsupported tenant attribute '{k}'")),
        }
    }
    if found.len() > 1 {
        return Err("conflicting standard tenant attributes".into());
    }
    let Some(canon) = found.into_iter().next() else {
        return Err("missing required standard tenant scope attribute".into());
    };
    let scope = span.tenant_scope().trim().to_ascii_lowercase();
    if scope.is_empty() || scope != canon {
        return Err(format!("tenant_scope '{scope}' != '{canon}'"));
    }
    Ok(canon)
}

#[test]
fn wan_geo_held_unregistered_does_not_force_resync_past_retention_cap() {
    let dir = TempDirGuard::new("held_no_resync");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("reg-co", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg.set_default_deny_unregistered(false).unwrap();

    let stream = WanReplicationStream::new(
        Arc::clone(&db),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone())
            .with_checkpoint(dir.0.join("wan.twnc"), None)
            .with_outbound_log_dir(dir.0.join("outbound"))
            .with_max_retained_bytes(4096),
    )
    .unwrap();
    stream.register_peer(eu.clone()).unwrap();

    // Enqueue 1 unregistered span, then flip to default_deny_unregistered = true.
    let unreg_span = make_span(Some("unreg-co"), "held_unreg_1", 1);
    stream.enqueue_local_spans(&[unreg_span]).unwrap();
    reg.set_default_deny_unregistered(true).unwrap();

    // Hold `unreg-co` in the decoupled holdback store (no batch emitted).
    assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 0);
    let rep0 = stream.lag_report(&eu).unwrap().unwrap();
    assert_eq!(rep0.state, "streaming");
    assert_eq!(rep0.records_held_unregistered, 1);
    assert!(rep0.lag_ms > 0);
    assert!(rep0.lag_bytes > 0);

    // Stream ~20 KiB of registered `reg-co` traffic (> 5x max_retained_bytes=4096).
    let mut reg_shipped = 0u64;
    for i in 0..20u64 {
        let mut s = make_span(Some("reg-co"), &format!("reg_{i}"), 10 + i);
        s.attributes
            .insert("payload".into(), JsonValue::String("x".repeat(1024)));
        stream.enqueue_local_spans(&[s]).unwrap();
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
        let b = stream.peek_pending_batch(&eu).unwrap().expect("reg batch");
        assert_eq!(b.record_count, 1);
        stream
            .ack_pending_batch(&eu, b.batch_seq, &ok_ack(b.batch_seq, b.record_count))
            .unwrap();
        reg_shipped += b.record_count;
        let rep = stream.lag_report(&eu).unwrap().unwrap();
        assert_eq!(
            rep.state, "streaming",
            "held unregistered record must never force needs_resync at iter {i}"
        );
    }
    assert_eq!(reg_shipped, 20);

    // Now register `unreg-co` and verify the held record backfills cleanly despite main log truncation!
    reg.upsert_policy(GeoResidencyPolicy::active_active("unreg-co", us, vec![eu.clone()]).unwrap())
        .unwrap();
    assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
    let backfill = stream
        .peek_pending_batch(&eu)
        .unwrap()
        .expect("backfill batch for unreg-co");
    let recs = decode_batch_records(&backfill.wire_frame);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].tenant_id, "unreg-co");
    stream
        .ack_pending_batch(
            &eu,
            backfill.batch_seq,
            &ok_ack(backfill.batch_seq, backfill.record_count),
        )
        .unwrap();
    let final_rep = stream.lag_report(&eu).unwrap().unwrap();
    assert_eq!(final_rep.state, "streaming");
    assert_eq!(final_rep.records_held_unregistered, 0);
}

#[test]
fn wan_geo_tenantless_span_does_not_wedge_policy_enforcing_peer() {
    let dir = TempDirGuard::new("tenantless_no_wedge");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    // Node A has default config (no policies -> accepts tenantless spans).
    // Node B ALREADY enforces a residency policy (rejects unscoped spans).
    let db_a = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let db_b = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("eu_db")).with_region_id("eu-west-1")).unwrap(),
    );
    db_b.set_geo_residency_policy(
        GeoResidencyPolicy::active_active("global-co", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    let mesh_a = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_a),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_a
        .add_peer(
            eu.clone(),
            mesh_b.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

    let mut bg_a = mesh_a
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();

    // Ingest a tenantless span followed by a properly tagged span on Node A.
    db_a.ingest_spans(vec![
        make_span(None, "unscoped_probe", 1),
        make_span(Some("global-co"), "tagged_after_unscoped", 2),
    ])
    .unwrap();

    // The tagged span MUST arrive on Node B (proving the tenantless span did NOT wedge the stream!),
    // while the unscoped span is blocked on Node B.
    wait_until(
        Duration::from_secs(5),
        "tagged span reaches policy-enforcing EU peer without head-of-line wedge",
        || {
            db_b.query("SELECT COUNT(*) FROM spans WHERE name = 'tagged_after_unscoped'")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(1)
        },
    );
    assert_eq!(
        db_b.query("SELECT COUNT(*) FROM spans WHERE name = 'unscoped_probe'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "policy-enforcing peer must reject unscoped span"
    );

    bg_a.stop();
    mesh_a.shutdown();
    mesh_b.shutdown();
}

#[test]
fn wan_geo_custom_oidc_tenant_column_enforces_strict_residency() {
    let dir = TempDirGuard::new("oidc_strict");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let mut cfg_a = DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1");
    cfg_a.oidc_config = Some(OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["HS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: Some("test-hs256-secret-32-bytes-minimum!".into()),
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: "customer_org".into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: None,
    });
    let db_a = Arc::new(TrajectDb::open(cfg_a).unwrap());
    let db_b = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("eu_db")).with_region_id("eu-west-1")).unwrap(),
    );

    // Pin `eu-vault` strictly to US while keeping `geo_default_deny_unregistered = false`.
    db_a.set_geo_residency_policy(
        GeoResidencyPolicy::strict_pinned("eu-vault", us.clone(), vec![us.clone()]).unwrap(),
    )
    .unwrap();

    let mesh_a = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_a),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_a
        .add_peer(
            eu.clone(),
            mesh_b.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

    let mut bg_a = mesh_a
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();

    // 1. Mismatched provenance: unregistered `project_id` + STRICT tenant in custom OIDC column.
    let mut smuggled = make_span(Some("unregistered-decoy"), "smuggled_oidc_strict", 1);
    smuggled
        .attributes
        .insert("customer_org".into(), JsonValue::String("eu-vault".into()));

    // 2. Custom-OIDC-column-only STRICT span.
    let mut oidc_only = make_span(None, "oidc_only_strict", 2);
    oidc_only
        .attributes
        .insert("customer_org".into(), JsonValue::String("eu-vault".into()));

    // 3. Control span (unregistered tenant with no STRICT OIDC column -> allowed under default-allow).
    let control = make_span(Some("open-control"), "open_control_span", 3);

    db_a.ingest_spans(vec![smuggled, oidc_only, control])
        .unwrap();

    wait_until(
        Duration::from_secs(5),
        "control span replicates to EU",
        || {
            db_b.query("SELECT COUNT(*) FROM spans WHERE name = 'open_control_span'")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(1)
        },
    );

    // NEITHER the smuggled span NOR the custom-OIDC-column STRICT span may ever reach EU!
    assert_eq!(
        db_b.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(1),
        "only open_control_span may reach EU; custom OIDC STRICT spans must never leak"
    );

    bg_a.stop();
    mesh_a.shutdown();
    mesh_b.shutdown();
}

fn encode_batch_records(records: &[WanWalRecord]) -> Vec<u8> {
    let mut root = BTreeMap::new();
    root.insert(
        "records".into(),
        JsonValue::Array(records.iter().map(|r| r.to_json()).collect()),
    );
    JsonValue::Object(root).to_canonical_string().into_bytes()
}

#[test]
fn wan_geo_default_oidc_replicates_ordinary_spans_with_user_id_ne_project_id() {
    let dir = TempDirGuard::new("default_oidc_user_ne_proj");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    // Default OIDC config uses `tenant_rls_column = "user_id"`. Ordinary spans commonly have
    // `user_id != project_id` and MUST replicate cleanly (never treated as a tenant conflict!).
    let default_oidc = OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["HS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: Some("test-hs256-secret-32-bytes-minimum!".into()),
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: "user_id".into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: None,
    };

    let mut cfg_a = DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1");
    cfg_a.oidc_config = Some(default_oidc.clone());
    let mut cfg_b = DbConfig::new(dir.0.join("eu_db")).with_region_id("eu-west-1");
    cfg_b.oidc_config = Some(default_oidc);

    let db_a = Arc::new(TrajectDb::open(cfg_a).unwrap());
    let db_b = Arc::new(TrajectDb::open(cfg_b).unwrap());

    let mesh_a = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_a),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_a
        .add_peer(
            eu.clone(),
            mesh_b.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

    let mut bg_a = mesh_a
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();

    // Ordinary spans where `user_id != project_id`.
    let mut sp1 = make_span(Some("acme-proj"), "oidc_ordinary_1", 1);
    sp1.user_id = "alice".into();
    let mut sp2 = make_span(Some("acme-proj"), "oidc_ordinary_2", 2);
    sp2.user_id = "bob".into();
    db_a.ingest_spans(vec![sp1, sp2]).unwrap();

    wait_until(
        Duration::from_secs(5),
        "ordinary spans with user_id != project_id replicate under default OIDC config",
        || {
            db_b.query("SELECT COUNT(*) FROM spans WHERE project_id = 'acme-proj'")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(2)
        },
    );

    let st_ok = db_a.geo_replication_status().unwrap();
    assert_eq!(
        st_ok
            .get("enqueue_dropped_records")
            .and_then(|v| v.as_u64()),
        Some(0),
        "ordinary spans must not be dropped at enqueue"
    );

    // Conflicting built-in tenant attributes MUST still be dropped AND counted in
    // `enqueue_dropped_records` (never silently dropped with zero accounting!).
    let mut bad_span = make_span(Some("proj-a"), "conflicting_std_tenants", 3);
    bad_span
        .attributes
        .insert("tenant_id".into(), JsonValue::String("proj-b".into()));
    db_a.ingest_spans(vec![bad_span]).unwrap();

    let st_after_bad = db_a.geo_replication_status().unwrap();
    assert!(
        st_after_bad
            .get("enqueue_dropped_records")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            >= 1,
        "dropped span must increment enqueue_dropped_records (status={st_after_bad:?})"
    );

    bg_a.stop();
    mesh_a.shutdown();
    mesh_b.shutdown();
}

#[test]
fn wan_geo_receiver_quarantines_mismatched_record_and_applies_valid_records_in_mixed_batch() {
    let dir = TempDirGuard::new("receiver_quarantine_mixed");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::strict_pinned("eu-bank", eu.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("global-saas", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();

    let us_db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let us_stream = WanReplicationStream::new(
        Arc::clone(&us_db),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone()),
    )
    .unwrap();

    let now_ns = now_unix_nanos();
    let valid_1 = WanWalRecord {
        lsn: 1,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns,
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 1,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(make_span(Some("global-saas"), "valid_before_bad", 1)),
        },
    };
    // Forged/mismatched record: WAL record claims `global-saas`, span carries `eu-bank`.
    let bad_mismatch = WanWalRecord {
        lsn: 2,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns,
            hlc_logical: 1,
            region_id: eu.clone(),
            lsn: 2,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(make_span(Some("eu-bank"), "forged_mismatch", 2)),
        },
    };
    let valid_2 = WanWalRecord {
        lsn: 3,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns,
            hlc_logical: 2,
            region_id: eu.clone(),
            lsn: 3,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(make_span(Some("global-saas"), "valid_after_bad", 3)),
        },
    };

    let meta1 = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: eu.clone(),
        target_region: us.clone(),
        batch_seq: 1,
        min_lsn: 1,
        max_lsn: 3,
        timestamp_ns: now_ns,
    };
    let (wire1, _, _) = encode_wan_frame(
        &meta1,
        &encode_batch_records(&[valid_1, bad_mismatch, valid_2]),
        WanCompression::None,
        None,
    )
    .unwrap();

    // Mixed batch MUST quarantine `bad_mismatch`, apply BOTH valid records, and ACK batch_seq = 1!
    let ack1 = us_stream
        .apply_incoming_frame(&wire1, true)
        .expect("mixed batch with one mismatched record must quarantine per record and ACK");
    assert!(ack1.accepted);
    assert_eq!(ack1.applied_records, 2);
    assert!(ack1.violations_blocked >= 1);
    assert_eq!(ack1.high_water_seq, 1);

    let names1: Vec<String> = us_db
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(names1, vec!["valid_after_bad", "valid_before_bad"]);

    // Subsequent batch_seq = 2 MUST apply and advance cleanly (proving stream did not wedge!).
    let valid_3 = WanWalRecord {
        lsn: 4,
        tenant_id: "global-saas".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns + 1_000,
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 4,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(make_span(Some("global-saas"), "valid_next_batch", 4)),
        },
    };
    let meta2 = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: eu,
        target_region: us,
        batch_seq: 2,
        min_lsn: 4,
        max_lsn: 4,
        timestamp_ns: now_ns + 1_000,
    };
    let (wire2, _, _) = encode_wan_frame(
        &meta2,
        &encode_batch_records(&[valid_3]),
        WanCompression::None,
        None,
    )
    .unwrap();
    let ack2 = us_stream.apply_incoming_frame(&wire2, true).unwrap();
    assert!(ack2.accepted);
    assert_eq!(ack2.applied_records, 1);
    assert_eq!(ack2.high_water_seq, 2);
    assert_eq!(
        us_db
            .query("SELECT COUNT(*) FROM spans WHERE name = 'valid_next_batch'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(1)
    );
}

#[test]
fn wan_geo_unregistered_tenant_holdback_does_not_block_registered_tenant_replication() {
    let dir = TempDirGuard::new("per_tenant_holdback");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let db_a = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let db_b = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("eu_db")).with_region_id("eu-west-1")).unwrap(),
    );

    let reg_policy =
        GeoResidencyPolicy::active_active("reg-fast", us.clone(), vec![eu.clone()]).unwrap();
    db_a.set_geo_residency_policy(reg_policy.clone()).unwrap();
    db_b.set_geo_residency_policy(reg_policy).unwrap();

    let mesh_a = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_a),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(us.clone())
                .with_compression(WanCompression::Lz4)
                .with_checkpoint(dir.0.join("us_wan.twnc"), None)
                .with_outbound_log_dir(dir.0.join("us_outbound")),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(eu.clone())
                .with_compression(WanCompression::Lz4)
                .with_checkpoint(dir.0.join("eu_wan.twnc"), None)
                .with_outbound_log_dir(dir.0.join("eu_outbound")),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_a
        .add_peer(
            eu.clone(),
            mesh_b.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

    // 1. Ingest 2 spans for unregistered tenant `unreg-hold` BEFORE enabling default-deny.
    db_a.ingest_spans(vec![
        make_span(Some("unreg-hold"), "unreg_1", 1),
        make_span(Some("unreg-hold"), "unreg_2", 2),
    ])
    .unwrap();

    // 2. Enable default-deny on both nodes, then write spans for registered tenant `reg-fast`!
    db_a.set_geo_default_deny_unregistered(true).unwrap();
    db_b.set_geo_default_deny_unregistered(true).unwrap();
    db_a.ingest_spans(vec![
        make_span(Some("reg-fast"), "reg_1", 3),
        make_span(Some("reg-fast"), "reg_2", 4),
    ])
    .unwrap();

    let mut bg_a = mesh_a
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();

    // 3. Registered tenant `reg-fast` MUST replicate immediately without being blocked behind `unreg-hold`!
    wait_until(
        Duration::from_secs(5),
        "registered tenant replicates while unregistered tenant is held back",
        || {
            db_b.query("SELECT COUNT(*) FROM spans WHERE project_id = 'reg-fast'")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(2)
        },
    );
    assert_eq!(
        db_b.query("SELECT COUNT(*) FROM spans WHERE project_id = 'unreg-hold'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "unregistered tenant must stay held back while policy is absent"
    );
    assert!(
        db_a.geo_replication_status()
            .unwrap()
            .get("max_rpo_lag_ms")
            .and_then(|v| v.as_u64())
            .unwrap_or(0)
            > 0,
        "max_rpo_lag_ms must remain > 0 while unreg-hold is still withheld"
    );

    // 4. Write ANOTHER registered tenant span while `unreg-hold` is still unregistered -> STILL ships!
    db_a.ingest_spans(vec![make_span(Some("reg-fast"), "reg_3", 5)])
        .unwrap();
    wait_until(
        Duration::from_secs(5),
        "subsequent registered tenant span also replicates continuously",
        || {
            db_b.query("SELECT COUNT(*) FROM spans WHERE project_id = 'reg-fast'")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(3)
        },
    );

    // 5. Register policy for `unreg-hold` on receiver first so the live background replicator
    //    never races ahead of receiver authorization -> held records backfill cleanly and lag clears to 0!
    let unreg_policy =
        GeoResidencyPolicy::active_active("unreg-hold", us, vec![eu]).unwrap();
    db_b.set_geo_residency_policy(unreg_policy.clone()).unwrap();
    db_a.set_geo_residency_policy(unreg_policy).unwrap();

    wait_until(
        Duration::from_secs(5),
        "unregistered tenant records backfill cleanly after policy registration",
        || {
            db_b.query("SELECT COUNT(*) FROM spans WHERE project_id = 'unreg-hold'")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(2)
        },
    );
    wait_until(
        Duration::from_secs(5),
        "max_rpo_lag_ms returns to 0 after per-tenant backfill completes",
        || {
            db_a.geo_replication_status()
                .ok()
                .and_then(|st| st.get("max_rpo_lag_ms").and_then(|v| v.as_u64()))
                == Some(0)
        },
    );

    bg_a.stop();
    mesh_a.shutdown();
    mesh_b.shutdown();
}

#[test]
fn wan_geo_custom_oidc_column_cannot_override_strict_project_id_sender_or_receiver() {
    let dir = TempDirGuard::new("oidc_strict_no_override");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let oidc_cfg = OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: "customer_org".into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    };

    // (a) Sender half: US has customer_org OIDC column, strict_pinned('eu-vault', US, [US]), default_deny=false.
    let mut cfg_a = DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1");
    cfg_a.oidc_config = Some(oidc_cfg.clone());
    let db_a = Arc::new(TrajectDb::open(cfg_a).unwrap());
    let db_b = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("eu_db")).with_region_id("eu-west-1")).unwrap(),
    );
    db_a.set_geo_residency_policy(
        GeoResidencyPolicy::strict_pinned("eu-vault", us.clone(), vec![us.clone()]).unwrap(),
    )
    .unwrap();

    let mesh_a = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_a),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_a
        .add_peer(
            eu.clone(),
            mesh_b.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

    let mut bg_a = mesh_a
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();

    let mut pinned = make_span(Some("eu-vault"), "pinned_with_custom_col", 1);
    pinned
        .attributes
        .insert("customer_org".into(), JsonValue::String("open-co".into()));
    let control = make_span(Some("open-control"), "control_ok", 2);
    db_a.ingest_spans(vec![pinned.clone(), control]).unwrap();

    wait_until(
        Duration::from_secs(5),
        "control span reaches EU",
        || {
            db_b.query("SELECT COUNT(*) FROM spans WHERE name = 'control_ok'")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(1)
        },
    );
    assert_eq!(
        db_b.query("SELECT COUNT(*) FROM spans WHERE project_id = 'eu-vault'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "STRICT-pinned project_id=eu-vault must NEVER leave its region when customer_org=open-co"
    );
    bg_a.stop();
    mesh_a.shutdown();
    mesh_b.shutdown();

    // (b) Receiver half: EU stream has customer_org OIDC column and strict_pinned('eu-vault', US, [US]).
    let mut cfg_rx = DbConfig::new(dir.0.join("eu_rx_db")).with_region_id("eu-west-1");
    cfg_rx.oidc_config = Some(oidc_cfg);
    let rx_db = Arc::new(TrajectDb::open(cfg_rx).unwrap());
    let rx_reg = Arc::new(GeoResidencyRegistry::new());
    rx_reg
        .upsert_policy(GeoResidencyPolicy::strict_pinned("eu-vault", us.clone(), vec![us.clone()]).unwrap())
        .unwrap();
    let rx_stream = WanReplicationStream::new(
        Arc::clone(&rx_db),
        rx_reg,
        WanStreamConfig::new(eu.clone()),
    )
    .unwrap();

    let now_ns = now_unix_nanos();
    let forged = WanWalRecord {
        lsn: 1,
        tenant_id: "open-co".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns,
            hlc_logical: 0,
            region_id: us.clone(),
            lsn: 1,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(pinned),
        },
    };
    let meta = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: us,
        target_region: eu,
        batch_seq: 1,
        min_lsn: 1,
        max_lsn: 1,
        timestamp_ns: now_ns,
    };
    let (wire, _, _) = encode_wan_frame(
        &meta,
        &encode_batch_records(&[forged]),
        WanCompression::None,
        None,
    )
    .unwrap();
    let _ = rx_stream.apply_incoming_frame(&wire, true);
    assert_eq!(
        rx_db
            .query("SELECT COUNT(*) FROM spans WHERE project_id = 'eu-vault'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0),
        "receiver must never store a STRICT-pinned eu-vault span claiming tenant_id=open-co"
    );
}

#[test]
fn wan_geo_twnc01_cursor_rolls_back_cleanly_to_v112() {
    let dir = TempDirGuard::new("twnc01_rollback_v112");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let ckpt = dir.0.join("wan.twnc");
    let log_dir = dir.0.join("outbound");

    let db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("reg-co", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    reg.set_default_deny_unregistered(false).unwrap();

    {
        let stream = WanReplicationStream::new(
            Arc::clone(&db),
            Arc::clone(&reg),
            WanStreamConfig::new(us.clone())
                .with_checkpoint(&ckpt, None)
                .with_outbound_log_dir(&log_dir),
        )
        .unwrap();
        stream.register_peer(eu.clone()).unwrap();

        // 3 unregistered spans, then deny=true, then 5 registered spans shipped and acked.
        stream
            .enqueue_local_spans(&[
                make_span(Some("unreg-co"), "h1", 1),
                make_span(Some("unreg-co"), "h2", 2),
                make_span(Some("unreg-co"), "h3", 3),
            ])
            .unwrap();
        reg.set_default_deny_unregistered(true).unwrap();
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 0);

        for i in 0..5u64 {
            stream
                .enqueue_local_spans(&[make_span(Some("reg-co"), &format!("r{i}"), 10 + i)])
                .unwrap();
            assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
            let b = stream.peek_pending_batch(&eu).unwrap().unwrap();
            stream
                .ack_pending_batch(&eu, b.batch_seq, &ok_ack(b.batch_seq, b.record_count))
                .unwrap();
        }

        // Register unreg-co policy and enqueue so the replay batch is in flight.
        reg.upsert_policy(
            GeoResidencyPolicy::active_active("unreg-co", us.clone(), vec![eu.clone()]).unwrap(),
        )
        .unwrap();
        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
    }

    // v1.12.0 fixture: decode TWNC01 cursor strictly under fb0a000a schema & restore_inflight rules.
    let store = WanCheckpointStore::open(&ckpt, None).unwrap();
    let cursor = store.outbound_cursor(&eu).expect("outbound cursor present");
    let raw_json = cursor.to_json();
    assert!(
        raw_json.get("held_unregistered_seqs").is_none(),
        "TWNC01 must not emit v2 held_unregistered_seqs field"
    );
    let mut log = WanOutboundLog::open_dir(&log_dir, None, 1, 0).unwrap();
    let (first, next) = (log.first_seq(), log.next_seq());
    let resume = cursor.acked_seq + 1;
    assert!(
        resume >= first && resume <= next,
        "v1.12.0 resume {resume} must fall in log {first}..{next}"
    );
    let mut expected = resume;
    let mut delivered = Vec::new();
    for b in &cursor.inflight {
        assert_eq!(
            b.start_seq, expected,
            "v1.12.0 restore_inflight requires contiguous start_seq == expected"
        );
        assert!(b.end_seq >= b.start_seq && b.end_seq < next);
        let count = (b.end_seq - b.start_seq + 1) as usize;
        let entries = log.read_from(b.start_seq, count).unwrap();
        assert_eq!(entries.len(), count);
        delivered.extend(entries);
        expected = b.end_seq + 1;
    }
    assert_eq!(delivered.len(), 3, "v1.12.0 must still deliver all 3 held records");
    assert!(delivered.iter().all(|e| e.record.tenant_id == "unreg-co"));
}

#[test]
fn wan_geo_held_store_is_bounded_reopens_cleanly_and_ticks_in_o1() {
    let dir = TempDirGuard::new("held_bounded_o1");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let ckpt = dir.0.join("wan.twnc");
    let log_dir = dir.0.join("outbound");

    let db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.set_default_deny_unregistered(false).unwrap();

    let cap = 16usize;
    {
        let stream = WanReplicationStream::new(
            Arc::clone(&db),
            Arc::clone(&reg),
            WanStreamConfig::new(us.clone())
                .with_checkpoint(&ckpt, None)
                .with_outbound_log_dir(&log_dir)
                .with_max_held_records(cap),
        )
        .unwrap();
        stream.register_peer(eu.clone()).unwrap();

        let spans: Vec<Span> = (0..64u64)
            .map(|i| make_span(Some("unreg-flood"), &format!("u_{i}"), i))
            .collect();
        stream.enqueue_local_spans(&spans).unwrap();
        reg.set_default_deny_unregistered(true).unwrap();

        assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 0);
        let (retained, overflow, reads_before) =
            stream.held_store_stats(&eu).unwrap().unwrap();
        assert_eq!(retained, cap);
        assert_eq!(overflow, (64 - cap) as u64);

        // Steady-state ticks must not re-read the held store from disk.
        for _ in 0..10 {
            assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 0);
        }
        let (_, _, reads_after) = stream.held_store_stats(&eu).unwrap().unwrap();
        assert_eq!(
            reads_after, reads_before,
            "steady-state enqueue ticks must do zero held-store disk reads"
        );
    }

    // Reopen checkpoint + outbound log + holdback store cleanly.
    let reopened = WanReplicationStream::new(
        Arc::clone(&db),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone())
            .with_checkpoint(&ckpt, None)
            .with_outbound_log_dir(&log_dir)
            .with_max_held_records(cap),
    )
    .unwrap();
    reopened.register_peer(eu.clone()).unwrap();
    let rep = reopened.lag_report(&eu).unwrap().unwrap();
    assert_eq!(rep.state, "streaming");
    assert_eq!(rep.records_held_unregistered, cap as u64);
    assert_eq!(rep.records_held_overflow_dropped, (64 - cap) as u64);
    assert!(rep.lag_ms > 0);

    // Retained held records remain backfillable after reopen.
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("unreg-flood", us, vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    assert_eq!(reopened.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
    let b = reopened.peek_pending_batch(&eu).unwrap().unwrap();
    assert_eq!(b.record_count, cap as u64);
}

#[test]
fn wan_geo_unprobed_peer_receives_only_v112_compatible_records() {
    let dir = TempDirGuard::new("v112_rx_compat");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let mut cfg = DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1");
    cfg.oidc_config = Some(OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: "customer_org".into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    });
    let db = Arc::new(TrajectDb::open(cfg).unwrap());
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.set_default_deny_unregistered(false).unwrap();

    let stream = WanReplicationStream::new(
        Arc::clone(&db),
        Arc::clone(&reg),
        WanStreamConfig::new(us),
    )
    .unwrap();
    stream.register_peer(eu.clone()).unwrap();

    // 1. Tenantless span
    let tenantless = make_span(None, "no_tenant", 1);
    // 2. user_id-only span (no standard tenant attr)
    let mut user_only = make_span(None, "user_only", 2);
    user_only.user_id = "alice".into();
    // 3. custom-column-only span
    let mut custom_only = make_span(None, "custom_only", 3);
    custom_only
        .attributes
        .insert("customer_org".into(), JsonValue::String("acme".into()));
    // 4. standard project_id=a + custom customer_org=b
    let mut std_and_custom = make_span(Some("a"), "std_and_custom", 4);
    std_and_custom
        .attributes
        .insert("customer_org".into(), JsonValue::String("b".into()));

    stream
        .enqueue_local_spans(&[tenantless, user_only, custom_only, std_and_custom])
        .unwrap();

    // Peer has NOT advertised WAN_CAP_EXTENDED_TENANTS yet!
    let _ = stream.enqueue_batches_for_peer(&eu, true).unwrap();
    let batch = stream
        .peek_pending_batch(&eu)
        .unwrap()
        .expect("standard span batch expected");
    let recs = decode_batch_records(&batch.wire_frame);
    assert_eq!(recs.len(), 1, "only standard-tenant span may be emitted to unprobed peer");
    for rec in &recs {
        let WanRecordOp::SpanUpsert { span } = &rec.op else {
            continue;
        };
        let v112_tenant = v112_extract_canonical_span_tenant(span)
            .expect("v1.12.0 receiver must accept every record emitted to unprobed peer");
        assert_eq!(v112_tenant, rec.tenant_id);
    }
}

#[test]
fn wan_geo_receiver_with_custom_oidc_accepts_allowed_std_tenant_from_non_oidc_sender() {
    let dir = TempDirGuard::new("b1_non_oidc_to_oidc");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let db_a = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let mut cfg_b = DbConfig::new(dir.0.join("eu_db")).with_region_id("eu-west-1");
    cfg_b.oidc_config = Some(OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: "customer_org".into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    });
    let db_b = Arc::new(TrajectDb::open(cfg_b).unwrap());

    let policy = GeoResidencyPolicy::active_active("acme", us.clone(), vec![eu.clone()]).unwrap();
    db_a.set_geo_residency_policy(policy.clone()).unwrap();
    db_b.set_geo_residency_policy(policy).unwrap();

    let mesh_a = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_a),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_a
        .add_peer(
            eu,
            mesh_b.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

    let mut bg_a = mesh_a
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();

    let mut span = make_span(Some("acme"), "acme_from_non_oidc", 1);
    span.attributes
        .insert("customer_org".into(), JsonValue::String("acme-eu".into()));
    db_a.ingest_spans(vec![span]).unwrap();

    wait_until(
        Duration::from_secs(5),
        "allowed standard-tenant span arrives on receiver with custom OIDC column",
        || {
            db_b.query("SELECT COUNT(*) FROM spans WHERE name = 'acme_from_non_oidc'")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(1)
        },
    );

    bg_a.stop();
    mesh_a.shutdown();
    mesh_b.shutdown();
}

#[test]
fn wan_geo_sender_oidc_enable_does_not_strip_queued_registered_tenant() {
    let dir = TempDirGuard::new("b2_oidc_enable_queued");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("acme", us.clone(), vec![eu.clone()]).unwrap(),
    )
    .unwrap();
    let stream = WanReplicationStream::new(
        Arc::clone(&db),
        Arc::clone(&reg),
        WanStreamConfig::new(us)
            .with_checkpoint(dir.0.join("wan.twnc"), None)
            .with_outbound_log_dir(dir.0.join("outbound")),
    )
    .unwrap();
    stream.register_peer(eu.clone()).unwrap();

    let mut span = make_span(Some("acme"), "acme_queued_before_oidc", 1);
    span.attributes
        .insert("customer_org".into(), JsonValue::String("acme-eu".into()));
    stream.enqueue_local_spans(&[span]).unwrap();

    // Enable OIDC with tenant_rls_column=customer_org AFTER enqueue.
    db.configure_oidc(OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: "customer_org".into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    })
    .unwrap();

    assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
    let b = stream.peek_pending_batch(&eu).unwrap().expect("pending batch");
    assert_eq!(b.record_count, 1);
    let rep = stream.lag_report(&eu).unwrap().unwrap();
    assert_eq!(rep.records_filtered_residency, 0);
}

#[test]
fn wan_geo_one_region_rollback_to_v112_downgrades_caps_without_wedging() {
    let dir = TempDirGuard::new("a5_one_region_rollback_v112");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let oidc_custom = OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: "customer_org".into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    };
    let mut oidc_user_id = oidc_custom.clone();
    oidc_user_id.tenant_rls_column = "user_id".into();

    let mut cfg_us = DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1");
    cfg_us.oidc_config = Some(oidc_custom);
    let db_us = Arc::new(TrajectDb::open(cfg_us).unwrap());

    // Head EU receiver backing the mock peer server when `rolled_back_to_v112 == false`.
    let db_eu_head = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("eu_db")).with_region_id("eu-west-1")).unwrap(),
    );
    let reg_eu_head = Arc::new(GeoResidencyRegistry::new());
    reg_eu_head.set_default_deny_unregistered(false).unwrap();
    let stream_eu_head = Arc::new(
        WanReplicationStream::new(
            Arc::clone(&db_eu_head),
            Arc::clone(&reg_eu_head),
            WanStreamConfig::new(eu.clone()),
        )
        .unwrap(),
    );

    let rolled_back_to_v112 = Arc::new(AtomicBool::new(false));
    let stop_srv = Arc::new(AtomicBool::new(false));
    let v112_nacks = Arc::new(AtomicUsize::new(0));
    let v112_accepted_names: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock peer");
    listener.set_nonblocking(true).unwrap();
    let peer_addr = listener.local_addr().unwrap();

    let srv_rb = Arc::clone(&rolled_back_to_v112);
    let srv_stop = Arc::clone(&stop_srv);
    let srv_nacks = Arc::clone(&v112_nacks);
    let srv_names = Arc::clone(&v112_accepted_names);
    let srv_head = Arc::clone(&stream_eu_head);
    let srv_eu = eu.clone();
    let srv_handle = std::thread::spawn(move || {
        let mut v112_hwm = 0u64;
        while !srv_stop.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut tcp, _)) => {
                    let _ = tcp.set_nonblocking(false);
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(2)));
                    let Ok((hdr, raw_payload)) = read_wan_frame_from_stream(&mut tcp, None, false)
                    else {
                        continue;
                    };
                    let (ack, advertise_caps) = if srv_rb.load(Ordering::Acquire) {
                        // Strict v1.12.0 receiver behavior: reject any batch containing a span
                        // without a matching standard tenant attribute, and omit `wan_caps`.
                        let text = std::str::from_utf8(&raw_payload).unwrap();
                        let val = json::parse(text).unwrap();
                        let recs: Vec<WanWalRecord> = val
                            .get("records")
                            .and_then(|v| v.as_array())
                            .unwrap()
                            .iter()
                            .map(|item| WanWalRecord::from_json(item).unwrap())
                            .collect();
                        let mut err_reason: Option<String> = None;
                        let mut batch_names = Vec::new();
                        for rec in &recs {
                            if let WanRecordOp::SpanUpsert { span } = &rec.op {
                                match v112_extract_canonical_span_tenant(span) {
                                    Ok(t) if t == rec.tenant_id => {
                                        batch_names.push(span.name.clone());
                                    }
                                    Ok(t) => {
                                        err_reason = Some(format!(
                                            "geo_residency_violation: span tenant '{t}' != '{}'",
                                            rec.tenant_id
                                        ));
                                        break;
                                    }
                                    Err(e) => {
                                        err_reason = Some(format!("geo_residency_violation: {e}"));
                                        break;
                                    }
                                }
                            }
                        }
                        if let Some(reason) = err_reason {
                            srv_nacks.fetch_add(1, Ordering::Relaxed);
                            (
                                WanBatchAck {
                                    accepted: false,
                                    duplicate: false,
                                    batch_seq: hdr.batch_seq,
                                    applied_records: 0,
                                    conflicts_resolved: 0,
                                    violations_blocked: 1,
                                    high_water_seq: 0,
                                    ack_timestamp_ns: now_unix_nanos(),
                                    error: Some(reason),
                                    blocked_tenants: Vec::new(),
                                },
                                false,
                            )
                        } else {
                            v112_hwm = v112_hwm.max(hdr.batch_seq);
                            srv_names.lock().unwrap().extend(batch_names);
                            (
                                WanBatchAck {
                                    accepted: true,
                                    duplicate: false,
                                    batch_seq: hdr.batch_seq,
                                    applied_records: recs.len() as u64,
                                    conflicts_resolved: 0,
                                    violations_blocked: 0,
                                    high_water_seq: v112_hwm,
                                    ack_timestamp_ns: now_unix_nanos(),
                                    error: None,
                                    blocked_tenants: Vec::new(),
                                },
                                false,
                            )
                        }
                    } else {
                        let ack = srv_head
                            .apply_decoded_batch(&hdr, &raw_payload, false)
                            .unwrap_or_else(|e| WanBatchAck {
                                accepted: false,
                                duplicate: false,
                                batch_seq: hdr.batch_seq,
                                applied_records: 0,
                                conflicts_resolved: 0,
                                violations_blocked: 1,
                                high_water_seq: 0,
                                ack_timestamp_ns: now_unix_nanos(),
                                error: Some(e.to_string()),
                                blocked_tenants: Vec::new(),
                            });
                        (ack, true)
                    };

                    let ack_meta = WanFrameMeta {
                        msg_type: WanFrameType::BatchAck,
                        source_region: srv_eu.clone(),
                        target_region: hdr.source_region.clone(),
                        batch_seq: hdr.batch_seq,
                        min_lsn: hdr.min_lsn,
                        max_lsn: hdr.max_lsn,
                        timestamp_ns: now_unix_nanos(),
                    };
                    let mut ack_json = ack.to_json();
                    if advertise_caps
                        && let JsonValue::Object(ref mut m) = ack_json
                    {
                        m.insert("wan_caps".into(), JsonValue::Int(1));
                    }
                    let ack_bytes = ack_json.to_canonical_string().into_bytes();
                    let (wire, _, _) = encode_wan_frame(
                        &ack_meta,
                        &ack_bytes,
                        WanCompression::None,
                        None,
                    )
                    .unwrap();
                    let _ = tcp.write_all(&wire);
                    let _ = tcp.flush();
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let mesh_us = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_us),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(us.clone())
                .with_compression(WanCompression::Lz4)
                .with_checkpoint(dir.0.join("us.twnc"), None)
                .with_outbound_log_dir(dir.0.join("us_out")),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_us
        .add_peer(eu.clone(), peer_addr.to_string(), WanAuthConfig::default())
        .unwrap();
    db_us.attach_wan_mesh(Arc::clone(&mesh_us)).unwrap();

    // Phase 1: EU is on head and advertises `wan_caps`. US learns extended-tenant support and
    // ships both a standard-tenant span and a tenantless span.
    db_us
        .ingest_spans(vec![
            make_span(Some("std-co"), "head_std_0", 1),
            make_span(None, "head_tenantless_0", 2),
        ])
        .unwrap();
    mesh_us.sync_peer(&eu).expect("initial head sync succeeds");
    assert_eq!(
        db_eu_head
            .query("SELECT COUNT(*) FROM spans")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2),
        "head EU must receive both standard and tenantless spans"
    );

    // Phase 2a: EU rolls back to v1.12.0 while US stays running!
    rolled_back_to_v112.store(true, Ordering::Release);
    let mut rb_custom = make_span(None, "rb_custom_only", 3);
    rb_custom
        .attributes
        .insert("customer_org".into(), JsonValue::String("acme-custom".into()));
    db_us
        .ingest_spans(vec![
            make_span(None, "rb_tenantless", 4),
            rb_custom,
            make_span(Some("std-co"), "rb_std_1", 5),
        ])
        .unwrap();
    // US must downgrade capabilities on the v1.12.0 NACK, defer extended records to `p.held`,
    // and immediately resend the v1.12.0-compatible batch without wedging!
    mesh_us
        .sync_peer(&eu)
        .expect("sync_peer must recover from one-region rollback without wedging");
    assert_eq!(
        *v112_accepted_names.lock().unwrap(),
        vec!["rb_std_1".to_string()],
        "v1.12.0 receiver must accept rb_std_1 and never store extended spans"
    );
    let (held_after_2a, _, _) = mesh_us.stream().held_store_stats(&eu).unwrap().unwrap();
    assert_eq!(
        held_after_2a, 2,
        "rb_tenantless and rb_custom_only must be deferred in held store"
    );

    // Phase 2b: Subsequent batches (including a user_id-only span) MUST NOT even trigger a NACK!
    let nacks_before_2b = v112_nacks.load(Ordering::Relaxed);
    db_us.configure_oidc(oidc_user_id).unwrap();
    let mut rb_user = make_span(None, "rb_user_only", 6);
    rb_user.user_id = "alice".into();
    db_us
        .ingest_spans(vec![
            rb_user,
            make_span(None, "rb_tenantless_2", 7),
            make_span(Some("std-co"), "rb_std_2", 8),
        ])
        .unwrap();
    mesh_us
        .sync_peer(&eu)
        .expect("subsequent sync after rollback must succeed cleanly");
    assert_eq!(
        v112_nacks.load(Ordering::Relaxed),
        nacks_before_2b,
        "after capability downgrade, sender must stop emitting extended records to v1.12.0 peer"
    );
    assert_eq!(
        *v112_accepted_names.lock().unwrap(),
        vec!["rb_std_1".to_string(), "rb_std_2".to_string()]
    );
    let (held_after_2b, _, _) = mesh_us.stream().held_store_stats(&eu).unwrap().unwrap();
    assert_eq!(held_after_2b, 4);

    // Phase 3: EU upgrades back to head; next sync re-discovers `wan_caps` and backfills all 4
    // previously deferred extended spans!
    rolled_back_to_v112.store(false, Ordering::Release);
    db_us
        .ingest_spans(vec![make_span(Some("std-co"), "rf_std_3", 9)])
        .unwrap();
    mesh_us
        .sync_peer(&eu)
        .expect("sync after EU rolls forward to head must backfill deferred extended records");
    let head_names: Vec<String> = db_eu_head
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        head_names,
        vec![
            "head_std_0",
            "head_tenantless_0",
            "rb_custom_only",
            "rb_tenantless",
            "rb_tenantless_2",
            "rb_user_only",
            "rf_std_3",
        ]
    );
    let (held_final, _, _) = mesh_us.stream().held_store_stats(&eu).unwrap().unwrap();
    assert_eq!(held_final, 0);

    stop_srv.store(true, Ordering::Release);
    let _ = TcpStream::connect_timeout(&peer_addr, Duration::from_millis(50));
    let _ = srv_handle.join();
    mesh_us.shutdown();
}

#[test]
fn wan_geo_single_region_custom_oidc_column_delivers_without_silent_drop() {
    let dir = TempDirGuard::new("b1_single_region_oidc_col");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let make_oidc = |col: &str| OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: col.into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    };

    // Part 1: Sender has `--oidc-tenant-column customer_org`, receiver has NO OIDC column.
    // Both regions enforce `default_deny = true` + `active_active("acme-eu", US, [EU])`.
    {
        let mut cfg_a = DbConfig::new(dir.0.join("us_db_1")).with_region_id("us-east-1");
        cfg_a.oidc_config = Some(make_oidc("customer_org"));
        let db_a = Arc::new(TrajectDb::open(cfg_a).unwrap());
        let db_b = Arc::new(
            TrajectDb::open(DbConfig::new(dir.0.join("eu_db_1")).with_region_id("eu-west-1"))
                .unwrap(),
        );

        let policy =
            GeoResidencyPolicy::active_active("acme-eu", us.clone(), vec![eu.clone()]).unwrap();
        db_a.set_geo_residency_policy(policy.clone()).unwrap();
        db_b.set_geo_residency_policy(policy).unwrap();
        db_a.set_geo_default_deny_unregistered(true).unwrap();
        db_b.set_geo_default_deny_unregistered(true).unwrap();

        let mesh_a = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a
            .add_peer(
                eu.clone(),
                mesh_b.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

        let mut bg_a = mesh_a
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();

        let mut custom_only = make_span(None, "custom_only_to_no_oidc", 1);
        let trace_id = custom_only.trace_id;
        custom_only
            .attributes
            .insert("customer_org".into(), JsonValue::String("acme-eu".into()));
        db_a.ingest_spans(vec![custom_only]).unwrap();

        wait_until(
            Duration::from_secs(5),
            "custom-OIDC-only span arrives on non-OIDC receiver without silent drop",
            || {
                db_b.query("SELECT COUNT(*) FROM spans WHERE name = 'custom_only_to_no_oidc'")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1)
            },
        );
        assert_eq!(
            mesh_b.stream().inbound_records_quarantined(),
            0,
            "allowed custom-only span must not be quarantined"
        );
        let stored = db_b.get_trace_spans(&trace_id).unwrap();
        assert_eq!(stored.len(), 1);
        assert!(
            !stored[0].attributes.contains_key("_geo_tenant_col"),
            "internal wire column metadata must be stripped before storage"
        );

        bg_a.stop();
        mesh_a.shutdown();
        mesh_b.shutdown();
    }

    // Part 2: Sender has `customer_org`, receiver has a DIFFERENT column `org_unit`.
    // Allowed custom-only and user_id-only spans arrive, while a span carrying a STRICT-pinned
    // value in the receiver's own `org_unit` column is still blocked fail-closed!
    {
        let mut cfg_c = DbConfig::new(dir.0.join("us_db_2")).with_region_id("us-east-1");
        cfg_c.oidc_config = Some(make_oidc("customer_org"));
        let mut cfg_d = DbConfig::new(dir.0.join("eu_db_2")).with_region_id("eu-west-1");
        cfg_d.oidc_config = Some(make_oidc("org_unit"));
        let db_c = Arc::new(TrajectDb::open(cfg_c).unwrap());
        let db_d = Arc::new(TrajectDb::open(cfg_d).unwrap());

        let aa =
            GeoResidencyPolicy::active_active("acme-eu", us.clone(), vec![eu.clone()]).unwrap();
        let strict =
            GeoResidencyPolicy::strict_pinned("eu-secret", us.clone(), vec![us.clone()]).unwrap();
        db_c.set_geo_residency_policy(aa.clone()).unwrap();
        db_d.set_geo_residency_policy(aa).unwrap();
        db_c.set_geo_residency_policy(strict.clone()).unwrap();
        db_d.set_geo_residency_policy(strict).unwrap();

        let mesh_c = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_c),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_d = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_d),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_c
            .add_peer(
                eu.clone(),
                mesh_d.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_c.attach_wan_mesh(Arc::clone(&mesh_c)).unwrap();
        db_d.attach_wan_mesh(Arc::clone(&mesh_d)).unwrap();

        let mut bg_c = mesh_c
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();

        let mut allowed_custom = make_span(None, "custom_only_to_diff_oidc", 1);
        allowed_custom
            .attributes
            .insert("customer_org".into(), JsonValue::String("acme-eu".into()));
        let mut blocked_rx_oidc = make_span(None, "blocked_by_rx_oidc", 2);
        blocked_rx_oidc
            .attributes
            .insert("customer_org".into(), JsonValue::String("acme-eu".into()));
        blocked_rx_oidc
            .attributes
            .insert("org_unit".into(), JsonValue::String("eu-secret".into()));
        let control = make_span(Some("acme-eu"), "control_after_diff_oidc", 3);
        db_c.ingest_spans(vec![allowed_custom, blocked_rx_oidc, control])
            .unwrap();

        wait_until(
            Duration::from_secs(5),
            "allowed custom-only and control spans arrive on differently-configured OIDC receiver",
            || {
                let custom_ok = db_d
                    .query("SELECT COUNT(*) FROM spans WHERE name = 'custom_only_to_diff_oidc'")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1);
                let control_ok = db_d
                    .query("SELECT COUNT(*) FROM spans WHERE name = 'control_after_diff_oidc'")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1);
                custom_ok && control_ok
            },
        );
        assert_eq!(
            db_d.query("SELECT COUNT(*) FROM spans WHERE name = 'custom_only_to_diff_oidc'")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(1),
            "custom-only span must arrive even when receiver configures a different OIDC column"
        );
        assert_eq!(
            db_d.query("SELECT COUNT(*) FROM spans WHERE name = 'blocked_by_rx_oidc'")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(0),
            "receiver's own STRICT OIDC column policy must still block eu-secret"
        );

        // Also verify a user_id-only span carrying an unrelated non-denied `org_unit` attribute
        // is accepted rather than silently dropped by the receiver's `org_unit` column.
        let mut uid_span = make_span(None, "user_id_with_unrelated_rx_col", 4);
        uid_span.user_id = "acme-eu".into();
        uid_span
            .attributes
            .insert("org_unit".into(), JsonValue::String("harmless-tag".into()));
        let now_ns = now_unix_nanos();
        let uid_rec = WanWalRecord {
            lsn: 99,
            tenant_id: "acme-eu".into(),
            stamp: LwwStamp {
                hlc_ts_ns: now_ns,
                hlc_logical: 0,
                region_id: us.clone(),
                lsn: 99,
                is_deleted: false,
            },
            vector_clock: RegionVectorClock::new(),
            op: WanRecordOp::SpanUpsert {
                span: Box::new(uid_span),
            },
        };
        let meta = WanFrameMeta {
            msg_type: WanFrameType::WalBatch,
            source_region: us,
            target_region: eu,
            batch_seq: 999,
            min_lsn: 99,
            max_lsn: 99,
            timestamp_ns: now_ns,
        };
        let (wire, _, _) = encode_wan_frame(
            &meta,
            &encode_batch_records(&[uid_rec]),
            WanCompression::None,
            None,
        )
        .unwrap();
        let ack = mesh_d.stream().apply_incoming_frame(&wire, true).unwrap();
        assert!(ack.accepted);
        assert_eq!(ack.applied_records, 1);
        assert_eq!(
            db_d.query("SELECT COUNT(*) FROM spans WHERE name = 'user_id_with_unrelated_rx_col'")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(1)
        );

        bg_c.stop();
        mesh_c.shutdown();
        mesh_d.shutdown();
    }
}

#[test]
fn wan_geo_full_held_store_does_not_overflow_twnc01_or_block_inbound_and_other_peers() {
    let dir = TempDirGuard::new("b3_full_held_no_wedge");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();
    let ap = RegionId::new("ap-south-1").unwrap();
    let ckpt = dir.0.join("wan.twnc");
    let log_dir = dir.0.join("outbound");

    let db = Arc::new(
        TrajectDb::open(DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1")).unwrap(),
    );
    let reg = Arc::new(GeoResidencyRegistry::new());
    reg.upsert_policy(
        GeoResidencyPolicy::active_active("reg-co", us.clone(), vec![eu.clone(), ap.clone()])
            .unwrap(),
    )
    .unwrap();
    reg.set_default_deny_unregistered(false).unwrap();

    // Enforce a strict 4 KiB TWNC01 ceiling through the real `seal_state_file` production path
    // while retaining 2,048 held records per peer (4,096 total held entries across 2 peers, which
    // would exceed both 4 KiB and 16 KiB if stored inside TWNC01).
    let ckpt_cap: usize = 4096;
    let held_cap: usize = 2048;
    let flood_total: u64 = 2560;
    let stream = WanReplicationStream::new(
        Arc::clone(&db),
        Arc::clone(&reg),
        WanStreamConfig::new(us.clone())
            .with_checkpoint(&ckpt, None)
            .with_outbound_log_dir(&log_dir)
            .with_max_checkpoint_bytes(ckpt_cap)
            .with_max_held_records(held_cap)
            .with_max_held_bytes(4 * 1024 * 1024),
    )
    .unwrap();
    stream.register_peer(eu.clone()).unwrap();
    stream.register_peer(ap.clone()).unwrap();

    let unreg_flood: Vec<Span> = (0..flood_total)
        .map(|i| make_span(Some("unreg-flood"), &format!("uf_{i}"), i))
        .collect();
    stream.enqueue_local_spans(&unreg_flood).unwrap();
    reg.set_default_deny_unregistered(true).unwrap();

    // Fill both peers' held stores past `held_cap` (each peer retains 2,048 records and drops 512).
    assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 0);
    assert_eq!(stream.enqueue_batches_for_peer(&ap, true).unwrap(), 0);
    let (eu_retained, eu_overflow, _) = stream.held_store_stats(&eu).unwrap().unwrap();
    let (ap_retained, ap_overflow, _) = stream.held_store_stats(&ap).unwrap().unwrap();
    assert_eq!(eu_retained, held_cap);
    assert_eq!(ap_retained, held_cap);
    assert_eq!(eu_overflow, flood_total - held_cap as u64);
    assert_eq!(ap_overflow, flood_total - held_cap as u64);

    // Each peer's decoupled TWLH01 spill file is far larger than the 4 KiB TWNC01 cap, yet
    // TWNC01 itself stays tiny (< 2 KiB) and never hits `PayloadTooLarge`.
    let eu_held_size = fs::metadata(dir.0.join("wan.twnc.held.eu-west-1.twlh"))
        .expect("eu TWLH01 file")
        .len();
    let ap_held_size = fs::metadata(dir.0.join("wan.twnc.held.ap-south-1.twlh"))
        .expect("ap TWLH01 file")
        .len();
    assert!(
        eu_held_size > ckpt_cap as u64 && ap_held_size > ckpt_cap as u64,
        "decoupled TWLH01 files must hold far more than the 4 KiB TWNC01 cap (eu={eu_held_size}, ap={ap_held_size})"
    );
    let ckpt_size = fs::metadata(&ckpt).unwrap().len();
    assert!(
        ckpt_size < 2048,
        "TWNC01 must stay well under the 4 KiB cap even with 4,096 held records across 2 peers (got {ckpt_size} bytes)"
    );

    // Outbound registered traffic must still enqueue, ship, and ACK cleanly on BOTH peers.
    stream
        .enqueue_local_spans(&[make_span(Some("reg-co"), "reg_ok", 10_000)])
        .unwrap();
    assert_eq!(stream.enqueue_batches_for_peer(&eu, true).unwrap(), 1);
    assert_eq!(stream.enqueue_batches_for_peer(&ap, true).unwrap(), 1);
    let b_eu = stream.peek_pending_batch(&eu).unwrap().expect("eu batch");
    let b_ap = stream.peek_pending_batch(&ap).unwrap().expect("ap batch");
    assert_eq!(b_eu.record_count, 1);
    assert_eq!(b_ap.record_count, 1);
    stream
        .ack_pending_batch(&eu, b_eu.batch_seq, &ok_ack(b_eu.batch_seq, 1))
        .unwrap();
    stream
        .ack_pending_batch(&ap, b_ap.batch_seq, &ok_ack(b_ap.batch_seq, 1))
        .unwrap();

    // Inbound apply must still succeed and persist TWNC01 cleanly within the 4 KiB cap.
    let now_ns = now_unix_nanos();
    let inbound_rec = WanWalRecord {
        lsn: 1,
        tenant_id: "reg-co".into(),
        stamp: LwwStamp {
            hlc_ts_ns: now_ns,
            hlc_logical: 0,
            region_id: eu.clone(),
            lsn: 1,
            is_deleted: false,
        },
        vector_clock: RegionVectorClock::new(),
        op: WanRecordOp::SpanUpsert {
            span: Box::new(make_span(Some("reg-co"), "inbound_ok", 10_001)),
        },
    };
    let meta = WanFrameMeta {
        msg_type: WanFrameType::WalBatch,
        source_region: eu,
        target_region: us,
        batch_seq: 1,
        min_lsn: 1,
        max_lsn: 1,
        timestamp_ns: now_ns,
    };
    let (wire, _, _) = encode_wan_frame(
        &meta,
        &encode_batch_records(&[inbound_rec]),
        WanCompression::None,
        None,
    )
    .unwrap();
    let ack = stream.apply_incoming_frame(&wire, true).unwrap();
    assert!(ack.accepted);
    assert_eq!(ack.applied_records, 1);

    // Reopen TWNC01 under the same 4 KiB cap to prove durability without overflow.
    let reopened = WanCheckpointStore::open_with_max_bytes(&ckpt, None, ckpt_cap).unwrap();
    assert!(reopened.outbound_cursor(&ap).is_some());
}

#[test]
fn wan_geo_mismatched_oidc_column_unregistered_and_non_tenant_values_deliver_under_default_deny() {
    let dir = TempDirGuard::new("b1_mismatched_oidc_default_deny");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let make_oidc = |col: &str| OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: col.into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    };

    // Part 1: Sender has `customer_org`, receiver has `org_unit`, BOTH enforce `default_deny = true`.
    // Allowed spans with unregistered or non-tenant values in the receiver's `org_unit` column must
    // deliver without NACK-wedging or silent quarantine, while STRICT policies in `org_unit` (even
    // across duplicate case-variant keys) remain blocked fail-closed.
    {
        let mut cfg_a = DbConfig::new(dir.0.join("us_db_1")).with_region_id("us-east-1");
        cfg_a.oidc_config = Some(make_oidc("customer_org"));
        let mut cfg_b = DbConfig::new(dir.0.join("eu_db_1")).with_region_id("eu-west-1");
        cfg_b.oidc_config = Some(make_oidc("org_unit"));
        let db_a = Arc::new(TrajectDb::open(cfg_a).unwrap());
        let db_b = Arc::new(TrajectDb::open(cfg_b).unwrap());

        let aa =
            GeoResidencyPolicy::active_active("acme-eu", us.clone(), vec![eu.clone()]).unwrap();
        let strict =
            GeoResidencyPolicy::strict_pinned("eu-secret", us.clone(), vec![us.clone()]).unwrap();
        for db in [&db_a, &db_b] {
            db.set_geo_residency_policy(aa.clone()).unwrap();
            db.set_geo_residency_policy(strict.clone()).unwrap();
            db.set_geo_default_deny_unregistered(true).unwrap();
        }

        let mesh_a = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a
            .add_peer(
                eu.clone(),
                mesh_b.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

        let mut bg_a = mesh_a
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();

        let mut custom_unreg = make_span(None, "custom_with_unreg_rx_col", 1);
        custom_unreg
            .attributes
            .insert("customer_org".into(), JsonValue::String("acme-eu".into()));
        custom_unreg
            .attributes
            .insert("org_unit".into(), JsonValue::String("harmless-tag".into()));

        let mut custom_freeform = make_span(None, "custom_with_freeform_rx_col", 2);
        custom_freeform
            .attributes
            .insert("customer_org".into(), JsonValue::String("acme-eu".into()));
        custom_freeform
            .attributes
            .insert("org_unit".into(), JsonValue::String("Sales / EMEA".into()));

        let mut custom_bool = make_span(None, "custom_with_bool_rx_col", 3);
        custom_bool
            .attributes
            .insert("customer_org".into(), JsonValue::String("acme-eu".into()));
        custom_bool
            .attributes
            .insert("org_unit".into(), JsonValue::Bool(true));

        let mut custom_strict = make_span(None, "custom_with_strict_rx_col", 4);
        custom_strict
            .attributes
            .insert("customer_org".into(), JsonValue::String("acme-eu".into()));
        custom_strict
            .attributes
            .insert("org_unit".into(), JsonValue::String("eu-secret".into()));

        let mut custom_dup_strict = make_span(None, "custom_with_dup_case_strict_rx_col", 5);
        custom_dup_strict
            .attributes
            .insert("customer_org".into(), JsonValue::String("acme-eu".into()));
        custom_dup_strict
            .attributes
            .insert("org_unit".into(), JsonValue::String("harmless-tag".into()));
        custom_dup_strict
            .attributes
            .insert("ORG_UNIT".into(), JsonValue::String("eu-secret".into()));

        let mut std_unreg = make_span(Some("acme-eu"), "std_with_unreg_rx_col", 6);
        std_unreg
            .attributes
            .insert("org_unit".into(), JsonValue::String("harmless-tag".into()));

        db_a.ingest_spans(vec![
            custom_unreg,
            custom_freeform,
            custom_bool,
            custom_strict,
            custom_dup_strict,
            std_unreg,
        ])
        .unwrap();

        wait_until(
            Duration::from_secs(5),
            "all 4 allowed spans arrive on mismatched-OIDC receiver under default_deny=true",
            || {
                db_b.query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(4)
            },
        );
        let arrived: Vec<String> = db_b
            .query("SELECT name FROM spans ORDER BY name")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(
            arrived,
            vec![
                "custom_with_bool_rx_col",
                "custom_with_freeform_rx_col",
                "custom_with_unreg_rx_col",
                "std_with_unreg_rx_col",
            ]
        );
        assert_eq!(
            mesh_b.stream().inbound_records_quarantined(),
            0,
            "non-tenant values in receiver's node-local OIDC column must not be quarantined"
        );

        bg_a.stop();
        mesh_a.shutdown();
        mesh_b.shutdown();
    }

    // Part 2: Non-OIDC sender vs default-OIDC (`user_id`) receiver under `default_deny = true`:
    // email `user_id` values on standard-tenant spans must deliver in BOTH directions without
    // silent quarantine or enqueue drops, and `user_id`-only spans deliver to a non-OIDC receiver.
    {
        let db_us = Arc::new(
            TrajectDb::open(DbConfig::new(dir.0.join("us_db_2")).with_region_id("us-east-1"))
                .unwrap(),
        );
        let mut cfg_eu = DbConfig::new(dir.0.join("eu_db_2")).with_region_id("eu-west-1");
        cfg_eu.oidc_config = Some(make_oidc("user_id"));
        let db_eu = Arc::new(TrajectDb::open(cfg_eu).unwrap());

        let policy =
            GeoResidencyPolicy::active_active("acme", us.clone(), vec![eu.clone()]).unwrap();
        for db in [&db_us, &db_eu] {
            db.set_geo_residency_policy(policy.clone()).unwrap();
            db.set_geo_default_deny_unregistered(true).unwrap();
        }

        let mesh_us = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_us),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_eu = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_eu),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_us
            .add_peer(
                eu.clone(),
                mesh_eu.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        mesh_eu
            .add_peer(
                us,
                mesh_us.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_us.attach_wan_mesh(Arc::clone(&mesh_us)).unwrap();
        db_eu.attach_wan_mesh(Arc::clone(&mesh_eu)).unwrap();

        let mut bg_us = mesh_us
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();
        let mut bg_eu = mesh_eu
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();

        let mut email_from_non_oidc = make_span(Some("acme"), "email_uid_from_non_oidc", 1);
        email_from_non_oidc.user_id = "alice@example.com".into();
        db_us.ingest_spans(vec![email_from_non_oidc]).unwrap();

        wait_until(
            Duration::from_secs(5),
            "email user_id span from non-OIDC sender arrives on default-OIDC receiver",
            || {
                db_eu
                    .query("SELECT COUNT(*) FROM spans WHERE name = 'email_uid_from_non_oidc'")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1)
            },
        );
        assert_eq!(mesh_eu.stream().inbound_records_quarantined(), 0);

        let mut email_from_oidc = make_span(Some("acme"), "email_uid_from_oidc", 2);
        email_from_oidc.user_id = "bob@example.com".into();
        let mut uid_only = make_span(None, "uid_only_from_oidc", 3);
        uid_only.user_id = "acme".into();
        db_eu
            .ingest_spans(vec![email_from_oidc, uid_only])
            .unwrap();

        wait_until(
            Duration::from_secs(5),
            "email user_id and user_id-only spans arrive on non-OIDC receiver under default_deny=true",
            || {
                let a = db_us
                    .query("SELECT COUNT(*) FROM spans WHERE name = 'email_uid_from_oidc'")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1);
                let b = db_us
                    .query("SELECT COUNT(*) FROM spans WHERE name = 'uid_only_from_oidc'")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1);
                a && b
            },
        );
        assert_eq!(mesh_us.stream().inbound_records_quarantined(), 0);

        bg_us.stop();
        bg_eu.stop();
        mesh_us.shutdown();
        mesh_eu.shutdown();
    }
}

#[test]
fn wan_geo_underscore_prefixed_custom_oidc_column_delivers_across_mismatched_receiver() {
    let dir = TempDirGuard::new("wan_underscore_oidc_col");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let make_oidc = |col: &str| OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: col.into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    };

    // Sender uses an underscore-prefixed custom OIDC column `_tenant`, while receiver uses a
    // different custom OIDC column `org_unit`, with `default_deny = true` on both sides.
    let mut cfg_a = DbConfig::new(dir.0.join("us_db")).with_region_id("us-east-1");
    cfg_a.oidc_config = Some(make_oidc("_tenant"));
    let mut cfg_b = DbConfig::new(dir.0.join("eu_db")).with_region_id("eu-west-1");
    cfg_b.oidc_config = Some(make_oidc("org_unit"));
    let db_a = Arc::new(TrajectDb::open(cfg_a).unwrap());
    let db_b = Arc::new(TrajectDb::open(cfg_b).unwrap());

    let aa = GeoResidencyPolicy::active_active("acme-eu", us.clone(), vec![eu.clone()]).unwrap();
    let strict =
        GeoResidencyPolicy::strict_pinned("eu-secret", us.clone(), vec![us.clone()]).unwrap();
    for db in [&db_a, &db_b] {
        db.set_geo_residency_policy(aa.clone()).unwrap();
        db.set_geo_residency_policy(strict.clone()).unwrap();
        db.set_geo_default_deny_unregistered(true).unwrap();
    }

    let mesh_a = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_a),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    let mesh_b = Arc::new(
        WanReplicationMesh::start(
            "127.0.0.1:0",
            Arc::clone(&db_b),
            Arc::new(GeoResidencyRegistry::new()),
            WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
            WanAuthConfig::default(),
        )
        .unwrap(),
    );
    mesh_a
        .add_peer(
            eu,
            mesh_b.local_addr().unwrap().to_string(),
            WanAuthConfig::default(),
        )
        .unwrap();
    db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
    db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

    let mut bg_a = mesh_a
        .spawn_background_replicator(Duration::from_millis(20))
        .unwrap();

    // Allowed span carrying ONLY the sender's `_tenant` custom OIDC attribute (no standard tenant
    // key) plus a harmless value in receiver's `org_unit`.
    let mut allowed = make_span(None, "underscore_oidc_allowed", 1);
    allowed
        .attributes
        .insert("_tenant".into(), JsonValue::String("acme-eu".into()));
    allowed
        .attributes
        .insert("org_unit".into(), JsonValue::String("harmless-tag".into()));

    // Denied span carrying `_tenant = eu-secret` (STRICT-pinned to us-east-1) must never replicate.
    let mut denied = make_span(None, "underscore_oidc_strict_denied", 2);
    denied
        .attributes
        .insert("_tenant".into(), JsonValue::String("eu-secret".into()));

    // Allowed `_tenant` but receiver's `org_unit` carries a STRICT-pinned tenant -> must be blocked.
    let mut denied_rx_col = make_span(None, "underscore_oidc_rx_strict_denied", 3);
    denied_rx_col
        .attributes
        .insert("_tenant".into(), JsonValue::String("acme-eu".into()));
    denied_rx_col
        .attributes
        .insert("org_unit".into(), JsonValue::String("eu-secret".into()));

    db_a.ingest_spans(vec![allowed, denied, denied_rx_col])
        .unwrap();

    wait_until(
        Duration::from_secs(5),
        "underscore-prefixed `_tenant` span delivers across mismatched-OIDC receiver",
        || {
            db_b.query("SELECT COUNT(*) FROM spans WHERE name = 'underscore_oidc_allowed'")
                .ok()
                .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                == Some(1)
        },
    );
    let arrived: Vec<String> = db_b
        .query("SELECT name FROM spans ORDER BY name")
        .unwrap()
        .rows
        .into_iter()
        .map(|r| r[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(arrived, vec!["underscore_oidc_allowed"]);
    assert_eq!(
        mesh_b.stream().inbound_records_quarantined(),
        0,
        "`_tenant` custom OIDC column must declare its wire column and deliver without quarantine"
    );

    bg_a.stop();
    mesh_a.shutdown();
    mesh_b.shutdown();
}

#[test]
fn wan_geo_erasure_propagates_for_custom_oidc_user_id_and_default_spans() {
    let dir = TempDirGuard::new("wan_erasure_ext_tenants");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let make_oidc = |col: &str| OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: col.into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    };

    // Part 1: Custom OIDC (`_tenant`) on sender vs mismatched `org_unit` on receiver under
    // `default_deny = true`: both `purge_user` and `purge_trace` propagate WAN tombstones.
    {
        let mut cfg_a = DbConfig::new(dir.0.join("us_custom")).with_region_id("us-east-1");
        cfg_a.oidc_config = Some(make_oidc("_tenant"));
        let mut cfg_b = DbConfig::new(dir.0.join("eu_custom")).with_region_id("eu-west-1");
        cfg_b.oidc_config = Some(make_oidc("org_unit"));
        let db_a = Arc::new(TrajectDb::open(cfg_a).unwrap());
        let db_b = Arc::new(TrajectDb::open(cfg_b).unwrap());

        let aa =
            GeoResidencyPolicy::active_active("acme-eu", us.clone(), vec![eu.clone()]).unwrap();
        for db in [&db_a, &db_b] {
            db.set_geo_residency_policy(aa.clone()).unwrap();
            db.set_geo_default_deny_unregistered(true).unwrap();
        }

        let mesh_a = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a
            .add_peer(
                eu.clone(),
                mesh_b.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();
        let mut bg_a = mesh_a
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();

        let mut sp_user = make_span(None, "custom_erase_by_user", 1);
        sp_user.user_id = "u_custom_erase".into();
        sp_user
            .attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));

        let mut sp_trace = make_span(None, "custom_erase_by_trace", 2);
        sp_trace.user_id = "u_custom_keep".into();
        sp_trace
            .attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));
        let trace_to_purge = sp_trace.trace_id;

        let mut sp_keep = make_span(None, "custom_survivor", 3);
        sp_keep.user_id = "u_custom_keep".into();
        sp_keep
            .attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));

        db_a.ingest_spans(vec![sp_user, sp_trace, sp_keep]).unwrap();
        wait_until(
            Duration::from_secs(5),
            "all 3 custom-OIDC spans replicate to EU",
            || {
                db_b.query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(3)
            },
        );

        db_a.delete_user_data("u_custom_erase").unwrap();
        db_a.purge_trace(&trace_to_purge).unwrap();
        wait_until(
            Duration::from_secs(5),
            "custom-OIDC user and trace erasures propagate to EU",
            || {
                db_b.query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1)
            },
        );
        let remaining: Vec<String> = db_b
            .query("SELECT name FROM spans ORDER BY name")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(remaining, vec!["custom_survivor"]);

        bg_a.stop();
        mesh_a.shutdown();
        mesh_b.shutdown();
    }

    // Part 2: `user_id`-fallback sender (`tenant_rls_column = "user_id"`) under `default_deny = true`:
    // `purge_user("alice")` must propagate WAN tombstones and remove `alice` from EU.
    {
        let mut cfg_a = DbConfig::new(dir.0.join("us_uid")).with_region_id("us-east-1");
        cfg_a.oidc_config = Some(make_oidc("user_id"));
        let cfg_b = DbConfig::new(dir.0.join("eu_uid")).with_region_id("eu-west-1");
        let db_a = Arc::new(TrajectDb::open(cfg_a).unwrap());
        let db_b = Arc::new(TrajectDb::open(cfg_b).unwrap());

        for tenant in ["alice", "bob"] {
            let pol =
                GeoResidencyPolicy::active_active(tenant, us.clone(), vec![eu.clone()]).unwrap();
            db_a.set_geo_residency_policy(pol.clone()).unwrap();
            db_b.set_geo_residency_policy(pol).unwrap();
        }
        db_a.set_geo_default_deny_unregistered(true).unwrap();
        db_b.set_geo_default_deny_unregistered(true).unwrap();

        let mesh_a = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a
            .add_peer(
                eu.clone(),
                mesh_b.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();
        let mut bg_a = mesh_a
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();

        let mut sp_alice = make_span(None, "uid_alice_erase", 1);
        sp_alice.user_id = "alice".into();
        let mut sp_bob = make_span(None, "uid_bob_keep", 2);
        sp_bob.user_id = "bob".into();
        db_a.ingest_spans(vec![sp_alice, sp_bob]).unwrap();

        wait_until(
            Duration::from_secs(5),
            "user_id-fallback spans replicate to EU",
            || {
                db_b.query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(2)
            },
        );

        db_a.delete_user_data("alice").unwrap();
        wait_until(
            Duration::from_secs(5),
            "user_id-fallback purge_user(alice) propagates to EU",
            || {
                db_b.query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1)
            },
        );
        let remaining: Vec<String> = db_b
            .query("SELECT name FROM spans")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(remaining, vec!["uid_bob_keep"]);

        bg_a.stop();
        mesh_a.shutdown();
        mesh_b.shutdown();
    }

    // Part 3: Unscoped tenantless `"default"` spans under default-allow: `purge_user` propagates.
    {
        let db_a = Arc::new(
            TrajectDb::open(DbConfig::new(dir.0.join("us_def")).with_region_id("us-east-1"))
                .unwrap(),
        );
        let db_b = Arc::new(
            TrajectDb::open(DbConfig::new(dir.0.join("eu_def")).with_region_id("eu-west-1"))
                .unwrap(),
        );
        let mesh_a = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a
            .add_peer(
                eu,
                mesh_b.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();
        let mut bg_a = mesh_a
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();

        let mut sp_erase = make_span(None, "default_erase", 1);
        sp_erase.user_id = "u_default_erase".into();
        let mut sp_keep = make_span(None, "default_keep", 2);
        sp_keep.user_id = "u_default_keep".into();
        db_a.ingest_spans(vec![sp_erase, sp_keep]).unwrap();

        wait_until(
            Duration::from_secs(5),
            "unscoped default spans replicate to EU",
            || {
                db_b.query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(2)
            },
        );

        db_a.delete_user_data("u_default_erase").unwrap();
        wait_until(
            Duration::from_secs(5),
            "unscoped default purge_user propagates to EU",
            || {
                db_b.query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1)
            },
        );
        let remaining: Vec<String> = db_b
            .query("SELECT name FROM spans")
            .unwrap()
            .rows
            .into_iter()
            .map(|r| r[0].as_str().unwrap().to_string())
            .collect();
        assert_eq!(remaining, vec!["default_keep"]);

        bg_a.stop();
        mesh_a.shutdown();
        mesh_b.shutdown();
    }
}

#[test]
fn wan_geo_erasure_scrubs_held_twlh_store_and_prevents_resurrection() {
    let dir = TempDirGuard::new("wan_erasure_scrubs_twlh");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let make_oidc = |col: &str| OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: col.into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    };

    // Part 1: Disk-backed TWLH01 `HeldKind::Unregistered` spill is physically scrubbed on erasure
    // so the erased span never resurrects when the tenant is later registered.
    {
        let ckpt_a = dir.0.join("us_unreg.twnc");
        let held_file_a = dir.0.join("us_unreg.twnc.held.eu-west-1.twlh");
        let db_a = Arc::new(
            TrajectDb::open(DbConfig::new(dir.0.join("us_unreg_db")).with_region_id("us-east-1"))
                .unwrap(),
        );
        let db_b = Arc::new(
            TrajectDb::open(DbConfig::new(dir.0.join("eu_unreg_db")).with_region_id("eu-west-1"))
                .unwrap(),
        );
        let base_pol =
            GeoResidencyPolicy::active_active("existing", us.clone(), vec![eu.clone()]).unwrap();
        for db in [&db_a, &db_b] {
            db.set_geo_residency_policy(base_pol.clone()).unwrap();
            db.set_geo_default_deny_unregistered(true).unwrap();
        }
        let mesh_a = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us.clone())
                    .with_compression(WanCompression::Lz4)
                    .with_checkpoint(ckpt_a, None),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a
            .add_peer(
                eu.clone(),
                mesh_b.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

        // Allow local write on US for `late-co` while keeping `late-co` unregistered for EU
        // replication by initially writing with default_deny=false, then flipping default_deny=true
        // before scanning into batches so both records spill to `.held.eu-west-1.twlh`.
        db_a.set_geo_default_deny_unregistered(false).unwrap();
        let mut sp_erase = make_span(Some("late-co"), "held_unreg_erase_secret", 1);
        sp_erase.user_id = "u_held_erase".into();
        let mut sp_keep = make_span(Some("late-co"), "held_unreg_survivor", 2);
        sp_keep.user_id = "u_held_keep".into();
        db_a.ingest_spans(vec![sp_erase, sp_keep]).unwrap();
        mesh_a.stream().flush_staged_local_spans().unwrap();

        db_a.set_geo_default_deny_unregistered(true).unwrap();
        let _ = mesh_a.stream().enqueue_batches_for_peer(&eu, false).unwrap();
        assert!(
            held_file_a.exists(),
            "held TWLH01 spill file must exist on disk before erasure"
        );
        let before_bytes = std::fs::read(&held_file_a).unwrap();
        assert!(
            before_bytes
                .windows(b"held_unreg_erase_secret".len())
                .any(|w| w == b"held_unreg_erase_secret"),
            "erased span name must be present in plaintext TWLH01 spill before purge"
        );

        // Erase `u_held_erase` on US and flush staged erasure -> scrubs `.twlh` on disk!
        db_a.delete_user_data("u_held_erase").unwrap();
        mesh_a.stream().flush_staged_local_spans().unwrap();
        let after_bytes = std::fs::read(&held_file_a).unwrap();
        assert!(
            !after_bytes
                .windows(b"held_unreg_erase_secret".len())
                .any(|w| w == b"held_unreg_erase_secret"),
            "erased span payload must be physically scrubbed from TWLH01 spill file on disk"
        );
        assert!(
            after_bytes
                .windows(b"held_unreg_survivor".len())
                .any(|w| w == b"held_unreg_survivor"),
            "non-erased held span must remain in TWLH01 spill file"
        );

        // Now register `late-co` active-active policy and start background replication:
        // ONLY the survivor must arrive on EU; the erased span must NEVER resurrect.
        let late_pol =
            GeoResidencyPolicy::active_active("late-co", us.clone(), vec![eu.clone()]).unwrap();
        db_a.set_geo_residency_policy(late_pol.clone()).unwrap();
        db_b.set_geo_residency_policy(late_pol).unwrap();
        let mut bg_a = mesh_a
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();
        wait_until(
            Duration::from_secs(5),
            "survivor held span backfills to EU without resurrecting erased span",
            || {
                db_b.query("SELECT COUNT(*) FROM spans WHERE name = 'held_unreg_survivor'")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1)
            },
        );
        assert_eq!(
            db_b.query("SELECT COUNT(*) FROM spans")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(1),
            "erased held span must never resurrect on EU after policy registration"
        );

        bg_a.stop();
        mesh_a.shutdown();
        mesh_b.shutdown();
    }

    // Part 2: Disk-backed TWLH01 `HeldKind::ExtendedTenantDeferred` spill (`_tenant` span held
    // before peer advertises `WAN_CAP_EXTENDED_TENANTS`) is physically scrubbed on erasure and
    // never resurrects once the peer connects and advertises extended-tenant support.
    {
        let ckpt_a = dir.0.join("us_ext.twnc");
        let held_file_a = dir.0.join("us_ext.twnc.held.eu-west-1.twlh");
        let mut cfg_a = DbConfig::new(dir.0.join("us_ext_db")).with_region_id("us-east-1");
        cfg_a.oidc_config = Some(make_oidc("_tenant"));
        let mut cfg_b = DbConfig::new(dir.0.join("eu_ext_db")).with_region_id("eu-west-1");
        cfg_b.oidc_config = Some(make_oidc("org_unit"));
        let db_a = Arc::new(TrajectDb::open(cfg_a).unwrap());
        let db_b = Arc::new(TrajectDb::open(cfg_b).unwrap());

        let aa =
            GeoResidencyPolicy::active_active("acme-eu", us.clone(), vec![eu.clone()]).unwrap();
        for db in [&db_a, &db_b] {
            db.set_geo_residency_policy(aa.clone()).unwrap();
            db.set_geo_default_deny_unregistered(true).unwrap();
        }
        let mesh_a = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_a),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us)
                    .with_compression(WanCompression::Lz4)
                    .with_checkpoint(ckpt_a, None),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_b = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_b),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_a
            .add_peer(
                eu.clone(),
                mesh_b.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_a.attach_wan_mesh(Arc::clone(&mesh_a)).unwrap();
        db_b.attach_wan_mesh(Arc::clone(&mesh_b)).unwrap();

        // Peer EU has not been probed/acked yet, so `peer_supports_extended_tenants == false`.
        // Scanning spills both `_tenant = acme-eu` spans into `.held.eu-west-1.twlh`.
        let mut sp_erase = make_span(None, "held_ext_erase_secret", 1);
        sp_erase.user_id = "u_ext_erase".into();
        sp_erase
            .attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));
        let mut sp_keep = make_span(None, "held_ext_survivor", 2);
        sp_keep.user_id = "u_ext_keep".into();
        sp_keep
            .attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));
        db_a.ingest_spans(vec![sp_erase, sp_keep]).unwrap();
        mesh_a.stream().flush_staged_local_spans().unwrap();
        let _ = mesh_a.stream().enqueue_batches_for_peer(&eu, false).unwrap();
        assert!(held_file_a.exists(), "deferred extended-tenant TWLH01 spill must exist");
        assert!(
            std::fs::read(&held_file_a)
                .unwrap()
                .windows(b"held_ext_erase_secret".len())
                .any(|w| w == b"held_ext_erase_secret")
        );

        // Erase `u_ext_erase` while still deferred in TWLH01.
        db_a.delete_user_data("u_ext_erase").unwrap();
        mesh_a.stream().flush_staged_local_spans().unwrap();
        let after_bytes = std::fs::read(&held_file_a).unwrap();
        assert!(
            !after_bytes
                .windows(b"held_ext_erase_secret".len())
                .any(|w| w == b"held_ext_erase_secret"),
            "erased deferred extended-tenant span must be physically scrubbed from TWLH01"
        );

        // Start replicator: EU advertises `WAN_CAP_EXTENDED_TENANTS`, releasing remaining held
        // spans. Only `held_ext_survivor` must arrive on EU; erased span must NEVER resurrect.
        let mut bg_a = mesh_a
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();
        wait_until(
            Duration::from_secs(5),
            "survivor deferred extended-tenant span delivers to EU after cap handshake",
            || {
                db_b.query("SELECT COUNT(*) FROM spans WHERE name = 'held_ext_survivor'")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1)
            },
        );
        assert_eq!(
            db_b.query("SELECT COUNT(*) FROM spans")
                .unwrap()
                .rows[0][0]
                .as_i64(),
            Some(1),
            "erased deferred extended-tenant span must never resurrect on EU"
        );

        bg_a.stop();
        mesh_a.shutdown();
        mesh_b.shutdown();
    }
}

#[test]
fn wan_geo_receiver_initiated_erasure_propagates_to_origin_across_mismatched_and_unset_oidc() {
    let dir = TempDirGuard::new("wan_geo_rx_erasure");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let make_oidc = |col: &str| OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: col.into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    };

    // Part 1: Two-way mesh under `default_deny = true`: Origin uses `_tenant`, EU uses a
    // DIFFERENT column `org_unit`, `acme-eu` is `active_active` in [us, eu]. Ingest on Origin ->
    // replicate to EU -> erase (`delete_user_data` and `purge_trace`) ON EU -> tombstones must
    // reach Origin and delete Origin's copies while survivor remains intact on both regions!
    {
        let mut cfg_us = DbConfig::new(dir.0.join("p1_us")).with_region_id("us-east-1");
        cfg_us.oidc_config = Some(make_oidc("_tenant"));
        let mut cfg_eu = DbConfig::new(dir.0.join("p1_eu")).with_region_id("eu-west-1");
        cfg_eu.oidc_config = Some(make_oidc("org_unit"));
        let db_us = Arc::new(TrajectDb::open(cfg_us).unwrap());
        let db_eu = Arc::new(TrajectDb::open(cfg_eu).unwrap());

        let aa =
            GeoResidencyPolicy::active_active("acme-eu", us.clone(), vec![eu.clone()]).unwrap();
        for db in [&db_us, &db_eu] {
            db.set_geo_residency_policy(aa.clone()).unwrap();
            db.set_geo_default_deny_unregistered(true).unwrap();
        }

        let mesh_us = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_us),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_eu = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_eu),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_us
            .add_peer(
                eu.clone(),
                mesh_eu.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        mesh_eu
            .add_peer(
                us.clone(),
                mesh_us.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_us.attach_wan_mesh(Arc::clone(&mesh_us)).unwrap();
        db_eu.attach_wan_mesh(Arc::clone(&mesh_eu)).unwrap();

        let mut bg_us = mesh_us
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();
        let mut bg_eu = mesh_eu
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();

        // Span 1: custom `_tenant = acme-eu` + unrelated `org_unit = decoy-unit`, erased by user on EU.
        let mut sp_user = make_span(None, "rx_erase_user", 1);
        sp_user.user_id = "alice_rx".into();
        sp_user
            .attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));
        sp_user
            .attributes
            .insert("org_unit".into(), JsonValue::String("decoy-unit".into()));

        // Span 2: custom `_tenant = acme-eu`, erased by `purge_trace` on EU.
        let mut sp_trace = make_span(None, "rx_erase_trace", 2);
        let trace_to_purge = sp_trace.trace_id;
        sp_trace
            .attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));

        // Span 3: survivor on both regions.
        let mut sp_keep = make_span(None, "rx_keep_survivor", 3);
        sp_keep.user_id = "bob_keep".into();
        sp_keep
            .attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));

        db_us
            .ingest_spans(vec![sp_user, sp_trace, sp_keep])
            .unwrap();

        wait_until(
            Duration::from_secs(5),
            "all 3 custom-OIDC spans replicate from US origin to mismatched-OIDC EU receiver",
            || {
                db_eu
                    .query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(3)
            },
        );

        // Verify internal provenance attribute is hidden from public JSON serialization.
        let stored_eu = db_eu.get_trace_spans(&trace_to_purge).unwrap();
        assert_eq!(stored_eu.len(), 1);
        let pub_json = stored_eu[0].to_json().to_canonical_string();
        assert!(
            !pub_json.contains("__trajectdb_wan_tenant"),
            "internal WAN provenance attribute must never leak into public JSON: {pub_json}"
        );
        assert!(
            !stored_eu[0].attributes.contains_key("_geo_tenant_col"),
            "wire _geo_tenant_col must remain stripped before storage"
        );

        // Erase BOTH sp_user (by user_id) and sp_trace (by trace_id) ON THE RECEIVER (EU)!
        db_eu.delete_user_data("alice_rx").unwrap();
        db_eu.purge_trace(&trace_to_purge).unwrap();

        wait_until(
            Duration::from_secs(5),
            "EU-initiated erasures propagate back to US origin and delete origin copies",
            || {
                let us_cnt = db_us
                    .query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()));
                let eu_cnt = db_eu
                    .query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()));
                us_cnt == Some(1) && eu_cnt == Some(1)
            },
        );
        assert_eq!(
            db_us
                .query("SELECT name FROM spans")
                .unwrap()
                .rows[0][0]
                .as_str(),
            Some("rx_keep_survivor")
        );
        assert_eq!(
            mesh_us.stream().inbound_records_quarantined(),
            0,
            "origin must not quarantine EU-originated extended-tenant tombstones"
        );

        bg_us.stop();
        bg_eu.stop();
        mesh_us.shutdown();
        mesh_eu.shutdown();
    }

    // Part 2: Two-way mesh under `default_deny = true`: Origin uses `tenant_rls_column = user_id`,
    // EU has NO OIDC config (`None`), `u-alice` is `active_active` in [us, eu]. Ingest on Origin ->
    // replicate to EU -> erase ON EU -> tombstone must reach Origin and delete Origin's copy!
    {
        let mut cfg_us = DbConfig::new(dir.0.join("p2_us")).with_region_id("us-east-1");
        cfg_us.oidc_config = Some(make_oidc("user_id"));
        let cfg_eu = DbConfig::new(dir.0.join("p2_eu")).with_region_id("eu-west-1");
        let db_us = Arc::new(TrajectDb::open(cfg_us).unwrap());
        let db_eu = Arc::new(TrajectDb::open(cfg_eu).unwrap());

        let aa =
            GeoResidencyPolicy::active_active("u-alice", us.clone(), vec![eu.clone()]).unwrap();
        for db in [&db_us, &db_eu] {
            db.set_geo_residency_policy(aa.clone()).unwrap();
            db.set_geo_default_deny_unregistered(true).unwrap();
        }

        let mesh_us = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_us),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        let mesh_eu = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_eu),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        mesh_us
            .add_peer(
                eu.clone(),
                mesh_eu.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        mesh_eu
            .add_peer(
                us.clone(),
                mesh_us.local_addr().unwrap().to_string(),
                WanAuthConfig::default(),
            )
            .unwrap();
        db_us.attach_wan_mesh(Arc::clone(&mesh_us)).unwrap();
        db_eu.attach_wan_mesh(Arc::clone(&mesh_eu)).unwrap();

        let mut bg_us = mesh_us
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();
        let mut bg_eu = mesh_eu
            .spawn_background_replicator(Duration::from_millis(20))
            .unwrap();

        let mut sp_uid = make_span(None, "rx_uid_erase_me", 1);
        sp_uid.user_id = "u-alice".into();
        db_us.ingest_spans(vec![sp_uid]).unwrap();

        wait_until(
            Duration::from_secs(5),
            "user_id-fallback span replicates from US origin to non-OIDC EU receiver",
            || {
                db_eu
                    .query("SELECT COUNT(*) FROM spans WHERE name = 'rx_uid_erase_me'")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                    == Some(1)
            },
        );

        // Erase ON EU (which has NO `tenant_rls_column` configured)!
        db_eu.delete_user_data("u-alice").unwrap();

        wait_until(
            Duration::from_secs(5),
            "EU-initiated user_id-fallback erasure propagates back to US origin",
            || {
                let us_cnt = db_us
                    .query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()));
                let eu_cnt = db_eu
                    .query("SELECT COUNT(*) FROM spans")
                    .ok()
                    .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()));
                us_cnt == Some(0) && eu_cnt == Some(0)
            },
        );
        assert_eq!(
            mesh_us.stream().inbound_records_quarantined(),
            0,
            "origin must not quarantine EU-originated user_id-fallback tombstones"
        );

        bg_us.stop();
        bg_eu.stop();
        mesh_us.shutdown();
        mesh_eu.shutdown();
    }
}

#[test]
fn wan_geo_receiver_erasure_survives_internal_json_roundtrip_flush_and_restart() {
    let dir = TempDirGuard::new("wan_geo_rx_erasure_persist");
    let us = RegionId::new("us-east-1").unwrap();
    let eu = RegionId::new("eu-west-1").unwrap();

    let make_oidc = |col: &str| OidcConfig {
        issuer: "https://idp.example.com".into(),
        audience: "trajectdb".into(),
        allowed_algs: vec!["RS256".into()],
        clock_skew_secs: 60,
        jwks: Vec::new(),
        hs256_secret: None,
        role_claim: "role".into(),
        tenant_claim: "tenant_id".into(),
        tenant_rls_column: col.into(),
        default_role: "reader".into(),
        admin_roles: Vec::new(),
        write_roles: Vec::new(),
        jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".into()),
    };

    // 1. Direct Span::to_internal_json / Span::from_internal_json round-trip preserves
    //    `__trajectdb_wan_tenant`, while public `to_json` hides it and `from_json` strips it.
    {
        let mut sp = make_span(None, "internal_json_roundtrip", 1);
        sp.attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));
        sp.attributes.insert(
            trajectdb::model::ids::ATTR_WAN_TENANT_PROVENANCE.into(),
            JsonValue::String("col:_tenant=acme-eu".into()),
        );
        let pub_val = sp.to_json();
        assert!(
            pub_val
                .get("attributes")
                .and_then(|a| a.get(trajectdb::model::ids::ATTR_WAN_TENANT_PROVENANCE))
                .is_none(),
            "public Span::to_json must hide __trajectdb_wan_tenant"
        );
        let int_val = sp.to_internal_json();
        assert_eq!(
            int_val
                .get("attributes")
                .and_then(|a| a.get(trajectdb::model::ids::ATTR_WAN_TENANT_PROVENANCE))
                .and_then(|v| v.as_str()),
            Some("col:_tenant=acme-eu"),
            "Span::to_internal_json must preserve __trajectdb_wan_tenant"
        );
        let restored = trajectdb::model::span::Span::from_internal_json(&int_val).unwrap();
        assert_eq!(
            restored
                .attributes
                .get(trajectdb::model::ids::ATTR_WAN_TENANT_PROVENANCE)
                .and_then(|v| v.as_str()),
            Some("col:_tenant=acme-eu"),
            "Span::from_internal_json must restore __trajectdb_wan_tenant"
        );
        let public_parsed = trajectdb::model::span::Span::from_json(&int_val).unwrap();
        assert!(
            !public_parsed
                .attributes
                .contains_key(trajectdb::model::ids::ATTR_WAN_TENANT_PROVENANCE),
            "public Span::from_json must strip client-supplied __trajectdb_wan_tenant"
        );
    }

    // 2. End-to-end flush + close + reopen on mismatched-OIDC receiver (`_tenant` -> `org_unit`):
    //    provenance persists through segment flush + DB restart and receiver-initiated erasure
    //    still propagates back to Origin under `default_deny = true`.
    {
        let us_path = dir.0.join("persist_us");
        let eu_path = dir.0.join("persist_eu");

        let mut cfg_us = DbConfig::new(&us_path).with_region_id("us-east-1");
        cfg_us.oidc_config = Some(make_oidc("_tenant"));
        let db_us = Arc::new(TrajectDb::open(cfg_us).unwrap());

        let aa =
            GeoResidencyPolicy::active_active("acme-eu", us.clone(), vec![eu.clone()]).unwrap();
        db_us.set_geo_residency_policy(aa.clone()).unwrap();
        db_us.set_geo_default_deny_unregistered(true).unwrap();

        let mesh_us = Arc::new(
            WanReplicationMesh::start(
                "127.0.0.1:0",
                Arc::clone(&db_us),
                Arc::new(GeoResidencyRegistry::new()),
                WanStreamConfig::new(us.clone()).with_compression(WanCompression::Lz4),
                WanAuthConfig::default(),
            )
            .unwrap(),
        );
        db_us.attach_wan_mesh(Arc::clone(&mesh_us)).unwrap();

        let mut sp_user = make_span(None, "restart_erase_user", 1);
        sp_user.user_id = "alice_restart".into();
        sp_user
            .attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));
        let mut sp_trace = make_span(None, "restart_erase_trace", 2);
        let trace_id_purge = sp_trace.trace_id;
        sp_trace
            .attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));
        let mut sp_keep = make_span(None, "restart_keep", 3);
        sp_keep.user_id = "bob_restart".into();
        sp_keep
            .attributes
            .insert("_tenant".into(), JsonValue::String("acme-eu".into()));

        // Phase A: Replicate from US -> EU, flush EU to disk, then close & drop EU!
        {
            let mut cfg_eu = DbConfig::new(&eu_path).with_region_id("eu-west-1");
            cfg_eu.oidc_config = Some(make_oidc("org_unit"));
            let db_eu = Arc::new(TrajectDb::open(cfg_eu).unwrap());
            db_eu.set_geo_residency_policy(aa.clone()).unwrap();
            db_eu.set_geo_default_deny_unregistered(true).unwrap();

            let mesh_eu = Arc::new(
                WanReplicationMesh::start(
                    "127.0.0.1:0",
                    Arc::clone(&db_eu),
                    Arc::new(GeoResidencyRegistry::new()),
                    WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                    WanAuthConfig::default(),
                )
                .unwrap(),
            );
            mesh_us
                .add_peer(
                    eu.clone(),
                    mesh_eu.local_addr().unwrap().to_string(),
                    WanAuthConfig::default(),
                )
                .unwrap();
            db_eu.attach_wan_mesh(Arc::clone(&mesh_eu)).unwrap();
            let mut bg_us = mesh_us
                .spawn_background_replicator(Duration::from_millis(20))
                .unwrap();

            db_us
                .ingest_spans(vec![sp_user, sp_trace, sp_keep])
                .unwrap();
            wait_until(
                Duration::from_secs(5),
                "spans arrive on EU before flush & restart",
                || {
                    db_eu
                        .query("SELECT COUNT(*) FROM spans")
                        .ok()
                        .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()))
                        == Some(3)
                },
            );
            // Flush EU to immutable `.tseg` segments on disk before shutting down.
            db_eu.flush().unwrap();
            bg_us.stop();
            db_eu.detach_wan_mesh();
            mesh_eu.shutdown();
            drop(mesh_eu);
            drop(db_eu);
        }

        // Phase B: Reopen EU from disk, verify SQL hides `__trajectdb_wan_tenant` while internal
        // stored span retained it across flush+restart, then erase ON RESTARTED EU!
        {
            let mut cfg_eu2 = DbConfig::new(&eu_path).with_region_id("eu-west-1");
            cfg_eu2.oidc_config = Some(make_oidc("org_unit"));
            let db_eu2 = Arc::new(TrajectDb::open(cfg_eu2).unwrap());
            db_eu2.set_geo_residency_policy(aa.clone()).unwrap();
            db_eu2.set_geo_default_deny_unregistered(true).unwrap();

            let stored_after = db_eu2.get_trace_spans(&trace_id_purge).unwrap();
            assert_eq!(stored_after.len(), 1);
            assert_eq!(
                stored_after[0]
                    .attributes
                    .get(trajectdb::model::ids::ATTR_WAN_TENANT_PROVENANCE)
                    .and_then(|v| v.as_str()),
                Some("col:_tenant=acme-eu"),
                "__trajectdb_wan_tenant must survive flush + DB reopen"
            );
            let sql_attrs = db_eu2
                .query("SELECT attributes FROM spans WHERE name = 'restart_erase_trace'")
                .unwrap();
            assert_eq!(sql_attrs.rows.len(), 1);
            assert!(
                !sql_attrs.rows[0][0]
                    .to_canonical_string()
                    .contains("__trajectdb_wan_tenant"),
                "SQL SELECT attributes must not expose __trajectdb_wan_tenant"
            );

            let mesh_eu2 = Arc::new(
                WanReplicationMesh::start(
                    "127.0.0.1:0",
                    Arc::clone(&db_eu2),
                    Arc::new(GeoResidencyRegistry::new()),
                    WanStreamConfig::new(eu.clone()).with_compression(WanCompression::Lz4),
                    WanAuthConfig::default(),
                )
                .unwrap(),
            );
            mesh_eu2
                .add_peer(
                    us.clone(),
                    mesh_us.local_addr().unwrap().to_string(),
                    WanAuthConfig::default(),
                )
                .unwrap();
            db_eu2.attach_wan_mesh(Arc::clone(&mesh_eu2)).unwrap();
            let mut bg_eu2 = mesh_eu2
                .spawn_background_replicator(Duration::from_millis(20))
                .unwrap();

            db_eu2.delete_user_data("alice_restart").unwrap();
            db_eu2.purge_trace(&trace_id_purge).unwrap();

            wait_until(
                Duration::from_secs(5),
                "restarted EU erasures propagate back to US origin and delete origin copies",
                || {
                    let us_cnt = db_us
                        .query("SELECT COUNT(*) FROM spans")
                        .ok()
                        .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()));
                    let eu_cnt = db_eu2
                        .query("SELECT COUNT(*) FROM spans")
                        .ok()
                        .and_then(|r| r.rows.first().and_then(|row| row[0].as_i64()));
                    us_cnt == Some(1) && eu_cnt == Some(1)
                },
            );
            assert_eq!(
                db_us
                    .query("SELECT name FROM spans")
                    .unwrap()
                    .rows[0][0]
                    .as_str(),
                Some("restart_keep")
            );
            assert_eq!(
                mesh_us.stream().inbound_records_quarantined(),
                0,
                "origin must not quarantine tombstones from restarted receiver"
            );

            bg_eu2.stop();
            db_eu2.detach_wan_mesh();
            mesh_eu2.shutdown();
        }
        db_us.detach_wan_mesh();
        mesh_us.shutdown();
    }
}
