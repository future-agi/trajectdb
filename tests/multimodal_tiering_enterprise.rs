//! Comprehensive Phase 3 Integration Test:
//! 1) Multimodal Media (Screenshots, Audio, Video, DOM) + BLAKE3 Dedup + Computer-Use Clicks/Typing + Unified Timeline
//! 2) Cold/Warm/Tape (`.ttape`) Storage Tiering, Offload, Restore & Retention TTL
//! 3) Postgres/ClickHouse Features: Materialized Views, Rich SQL (DISTINCT, BETWEEN, ILIKE, CASE, UNIQ, STDDEV,
//!    TIME_BUCKET, DATE_TRUNC, EXPLAIN ANALYZE, SHOW TABLES, DESCRIBE), Query Cache + `query_log`,
//!    BLAKE3-Verified Hot Backup & Restore, GDPR `DELETE USER` + `VACUUM`, and HTTP API Key Auth.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use trajectdb::codec::base64;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::memory::{MemoryRecord, MemoryTier};
use trajectdb::model::ids::{now_unix_nanos, Hash256, SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::multimodal::{ComputerAction, ComputerActionType, MediaAsset, MediaModality};
use trajectdb::server::http::spawn_server;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::tiering::RetentionPolicy;
use trajectdb::{DbConfig, TrajectDb};

fn http_req_auth(
    addr: &str,
    method: &str,
    path: &str,
    body: &[u8],
    api_key: Option<&str>,
) -> (u16, Vec<u8>) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let auth_hdr = match api_key {
        Some(k) => format!("Authorization: Bearer {k}\r\n"),
        None => String::new(),
    };
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\n{auth_hdr}Content-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]);
    let status: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (status, raw[split + 4..].to_vec())
}

fn upload_media(addr: &str, user: &str, data: &[u8]) -> Hash256 {
    let body = format!(
        r#"{{"trace_id":"{}","user_id":"{user}","mime_type":"application/octet-stream","data_base64":"{}"}}"#,
        TraceId::new_random().to_hex(), base64::base64_encode(data),
    );
    let (status, bytes) = http_req_auth(addr, "POST", "/api/v1/media", body.as_bytes(), None);
    assert_eq!(status, 201);
    let value = json::parse(&String::from_utf8(bytes).unwrap()).unwrap();
    Hash256::from_hex(value.get("blob_hash").unwrap().as_str().unwrap()).unwrap()
}

fn contains_canary(dir: &std::path::Path, canary: &[u8]) -> bool {
    fn visit(dir: &std::path::Path, windows: &std::collections::HashSet<&[u8]>) -> bool {
        fs::read_dir(dir).unwrap().any(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                visit(&path, windows)
            } else {
                fs::read(path).unwrap().windows(64).any(|w| windows.contains(w))
            }
        })
    }
    visit(dir, &canary.windows(64).collect())
}

#[test]
fn purge_uses_wal_order_not_media_event_time() {
    let dir = std::env::temp_dir().join(format!("media_order_{}", SpanId::new_random()));
    let mut cfg = DbConfig::new(&dir);
    cfg.eval_lsm_flush_bytes = 32 * 1024;
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let upload = |tid: TraceId, ts: i64, text: &str| {
        let body = format!(
            r#"{{"trace_id":"{tid}","user_id":"alice","timestamp_ns":{ts},"data_text":"{text}","caption":"{}"}}"#,
            "x".repeat(36 * 1024),
        );
        let (status, raw) = http_req_auth(&srv.addr, "POST", "/api/v1/media", body.as_bytes(), None);
        assert_eq!(status, 201);
        let json = json::parse(std::str::from_utf8(&raw).unwrap()).unwrap();
        assert_eq!(json.get("timestamp_ns").and_then(JsonValue::as_i64), Some(ts));
        Hash256::from_hex(json.get("blob_hash").unwrap().as_str().unwrap()).unwrap()
    };
    let tid = TraceId::new_random();
    let first = upload(tid, i64::MAX, "future user asset");
    assert_eq!(db.get_media_blob(first).unwrap(), b"future user asset");
    db.delete_user_data("alice").unwrap();
    assert!(db.get_media_blob(first).is_err());
    let second = upload(tid, i64::MAX, "future trace asset");
    assert_eq!(db.get_media_blob(second).unwrap(), b"future trace asset");
    db.purge_trace(&tid).unwrap();
    let later = upload(tid, 1, "late arrival");
    for h in [first, second] {
        assert_eq!(http_req_auth(&srv.addr, "GET", &format!("/api/v1/media/{h}"), &[], None).0, 404);
    }
    srv.stop();
    drop(db);
    for _ in 0..2 {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert_eq!(db.stats().unwrap().media_assets_count, 1);
        assert_eq!(db.get_media_blob(later).unwrap(), b"late arrival");
        assert!(db.media_acl().has_entry(&later.to_hex()));
        for h in [first, second] {
            assert!(!db.media_acl().has_entry(&h.to_hex()));
            assert!(db.get_media_blob(h).is_err());
        }
        db.vacuum().unwrap();
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn tape_offload_pins_shared_chunks_across_repack_and_restore() {
    use trajectdb::model::span::ChatMessage;

    let dir = std::env::temp_dir().join(format!("tape_repack_{}", SpanId::new_random()));
    let tape = dir.join("offline.ttape");
    let mut cfg = DbConfig::new(dir.join("data"));
    cfg.copy_allowed_dir = Some(dir.clone());
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let bob = TraceId::new_random();
    let span = |trace_id, user: &str| Span {
        trace_id, span_id: SpanId::new_random(), user_id: user.into(),
        input_messages: vec![ChatMessage::new("user", "shared message")],
        output_text: "shared output".into(),
        tool_result: format!("{user} only"),
        attributes: BTreeMap::from([("detail".into(), JsonValue::String("shared".repeat(1000)))]),
        ..Span::default()
    };
    // Place a private asset before the shared bytes, so pack prefixes must diverge.
    let asset = MediaAsset::from_json(&json::parse(r#"{"user_id":"alice"}"#).unwrap()).unwrap();
    let private = db.put_media_blob(b"private tape prefix", asset).unwrap().blob_hash;
    db.ingest_span(span(bob, "bob")).unwrap();
    let output = db.get_trace_spans(&bob).unwrap()[0].output_blob_ref.unwrap();
    db.archive_to_tape(&tape, None, true).unwrap();
    assert!(db.get_trace_spans(&bob).unwrap().is_empty());
    db.ingest_span(span(TraceId::new_random(), "alice")).unwrap();
    db.delete_user_data("alice").unwrap();
    assert_eq!(db.get_media_blob(output).unwrap(), b"shared output");
    assert!(db.get_media_blob(private).is_err());
    drop(db);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let report = db.vacuum().unwrap();
    assert_eq!(report.get("merkle_reclaim").and_then(JsonValue::as_str), Some("reclaimed_local"));
    assert!(db.get_media_blob(private).is_err());
    db.restore_from_tape(&tape).unwrap();
    drop(db);
    let db = TrajectDb::open(cfg).unwrap();
    let restored = db.get_trace_spans_hydrated(&bob).unwrap().remove(0);
    assert_eq!(restored.output_text, "shared output");
    assert_eq!(restored.tool_result, "bob only");
    assert_eq!(restored.input_messages[0].content, "shared message");
    assert_eq!(restored.attributes["detail"], JsonValue::String("shared".repeat(1000)));
    assert!(db.get_media_blob(private).is_err());
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn legacy_offload_without_inventory_defers_reclaim_until_restore() {
    let dir = std::env::temp_dir().join(format!("legacy_tape_{}", SpanId::new_random()));
    let tape = dir.join("offline.ttape");
    let data = dir.join("data");
    let mut cfg = DbConfig::new(&data);
    cfg.copy_allowed_dir = Some(dir.clone());
    let db = TrajectDb::open(cfg).unwrap();
    let trace_id = TraceId::new_random();
    db.ingest_span(Span {
        trace_id, span_id: SpanId::new_random(), user_id: "bob".into(),
        output_text: "legacy shared".into(), ..Span::default()
    }).unwrap();
    db.archive_to_tape(&tape, None, true).unwrap();
    let inventory = fs::read_dir(&data).unwrap().map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|ext| ext == "refs")).unwrap();
    fs::remove_file(inventory).unwrap();
    let asset = MediaAsset::from_json(&json::parse(r#"{"user_id":"alice"}"#).unwrap()).unwrap();
    let shared = db.put_media_blob(b"legacy shared", asset).unwrap().blob_hash;
    db.delete_user_data("alice").unwrap();
    let report = db.vacuum().unwrap();
    assert_eq!(report.get("merkle_reclaim").and_then(JsonValue::as_str), Some("deferred_tape"));
    assert!(data.join("chunks/purge.pending").exists());
    db.restore_from_tape(&tape).unwrap();
    let report = db.vacuum().unwrap();
    assert_eq!(report.get("merkle_reclaim").and_then(JsonValue::as_str), Some("reclaimed_local"));
    assert_eq!(db.get_media_blob(shared).unwrap(), b"legacy shared");
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn pending_purge_rejects_archived_copies_and_ambiguous_legacy_tiers() {
    use trajectdb::storage::tiering::{StorageTier, TierManager};

    let dir = std::env::temp_dir().join(format!("tape_copy_{}", SpanId::new_random()));
    let data = dir.join("data");
    let tape = dir.join("copy.ttape");
    let mut cfg = DbConfig::new(&data);
    cfg.copy_allowed_dir = Some(dir.clone());
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let trace_id = TraceId::new_random();
    db.ingest_span(Span {
        trace_id, span_id: SpanId::new_random(), user_id: "alice".into(),
        output_text: "private archived output".into(), ..Span::default()
    }).unwrap();
    db.archive_to_tape(&tape, None, false).unwrap();
    let output = db.get_trace_spans(&trace_id).unwrap()[0].output_blob_ref.unwrap();
    let mut record = db.tier_records().unwrap().remove(0);
    assert_eq!(record.tier, StorageTier::Hot);
    drop(db);

    // Simulate an upgrade from a copy-only archive that was labelled as tape.
    record.tier = StorageTier::ArchiveTape;
    let mut tiers = TierManager::open(&data).unwrap();
    tiers.records.insert(record.segment_id, record.clone());
    tiers.save().unwrap();
    let db = TrajectDb::open(cfg.clone()).unwrap();
    assert_eq!(db.tier_records().unwrap()[0].tier, StorageTier::Hot);
    assert_eq!(TierManager::open(&data).unwrap().records[&record.segment_id].tier, StorageTier::Hot);
    db.delete_user_data("alice").unwrap();
    let segment = data.join("segments").join(&record.file_name);
    assert!(data.join("chunks/purge.pending").is_file());
    assert!(db.restore_from_tape(&tape).is_err());
    assert!(!segment.exists());
    assert!(db.get_trace_spans(&trace_id).unwrap().is_empty());
    assert!(db.get_media_blob(output).is_err());
    drop(db);

    // A label already orphaned before upgrade is not proof of an offload.
    tiers.save().unwrap();
    let db = TrajectDb::open(cfg.clone()).unwrap();
    assert_eq!(db.vacuum().unwrap().get("merkle_reclaim").and_then(JsonValue::as_str), Some("deferred_tape"));
    assert!(db.restore_from_tape(&tape).is_err());
    assert!(!segment.exists());
    assert!(db.get_media_blob(output).is_err());
    drop(db);

    // The operator has independent proof this was a copy, not an offload.
    let mut tiers = TierManager::open(&data).unwrap();
    tiers.records.remove(&record.segment_id);
    tiers.save().unwrap();
    let db = TrajectDb::open(cfg).unwrap();
    assert_eq!(db.vacuum().unwrap().get("merkle_reclaim").and_then(JsonValue::as_str), Some("reclaimed_local"));
    assert!(db.restore_from_tape(&tape).is_err());
    assert!(db.get_trace_spans(&trace_id).unwrap().is_empty());
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn failed_tape_pin_does_not_commit_any_tier_transitions() {
    use trajectdb::storage::tiering::StorageTier;

    let dir = std::env::temp_dir().join(format!("tape_pin_failure_{}", SpanId::new_random()));
    let data = dir.join("data");
    let mut cfg = DbConfig::new(&data);
    cfg.copy_allowed_dir = Some(dir.clone());
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let now = now_unix_nanos();
    for age in [400, 350, 250, 150] {
        let start_ns = now - age * 1_000_000_000;
        db.ingest_span(Span {
            trace_id: TraceId::new_random(), span_id: SpanId::new_random(),
            start_ns, end_ns: start_ns + 1, output_text: format!("age {age}"),
            ..Span::default()
        }).unwrap();
        db.flush().unwrap();
    }
    let records = db.tier_records().unwrap();
    assert_eq!(records.len(), 4);
    let inventory = |i: usize| data.join(format!("tape_{}.refs", records[i].segment_id));
    fs::create_dir(inventory(1)).unwrap();
    let assert_hot = |db: &TrajectDb| {
        let records = db.tier_records().unwrap();
        assert_eq!(records.len(), 4);
        for rec in records {
            assert_eq!(rec.tier, StorageTier::Hot);
            assert!(rec.tape_path.is_none() && rec.cold_key.is_none());
            assert!(data.join("segments").join(rec.file_name).is_file());
        }
    };
    assert!(db.archive_to_tape(dir.join("all.ttape"), None, true).is_err());
    assert!(inventory(0).is_file());
    assert_hot(&db);
    let policy = RetentionPolicy {
        warm_after_secs: Some(100), cold_after_secs: Some(200),
        tape_after_secs: Some(300), expire_after_secs: None,
        ..RetentionPolicy::default()
    };
    db.set_retention_policy(policy.clone()).unwrap();
    let cold = InMemoryObjectStore::new();
    assert!(db.apply_retention(Some(&cold), Some(&dir), Some(now)).is_err());
    assert!(!cold.list("cold/").unwrap().is_empty());
    assert_hot(&db);
    db.set_retention_policy(policy).unwrap();
    drop(db);
    let db = TrajectDb::open(cfg).unwrap();
    assert_hot(&db);
    fs::remove_dir(inventory(1)).unwrap();
    let report = db.apply_retention(Some(&cold), Some(&dir), Some(now)).unwrap();
    assert_eq!(report.get("moved_tape").and_then(JsonValue::as_i64), Some(2));
    assert_eq!(report.get("moved_cold").and_then(JsonValue::as_i64), Some(1));
    assert_eq!(report.get("moved_warm").and_then(JsonValue::as_i64), Some(1));
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn vacuum_reclaims_media_bytes_but_preserves_shared_assets() {
    verify_media_reclaim(false);
    verify_media_reclaim(true);
}

// After a local reclaim, the integrity scrub and the signed compliance report
// must both verify the new Merkle generation.
fn verify_reclaimed_generation(db: &TrajectDb) {
    let report = db.verify_integrity().unwrap();
    assert!(report.is_healthy(), "{report:?}");
    assert!(report.chunks_blake3_verified > 0, "{report:?}");
    let bundle = db.verify_compliance().unwrap();
    let key = db.attestation_verifying_key().unwrap();
    trajectdb::security::compliance::verify_compliance_bundle_strict(&bundle, &key).unwrap();
}

fn verify_media_reclaim(fast: bool) {
    use trajectdb::model::span::ChatMessage;
    use trajectdb::query::compaction::RehydrateMode;

    let dir = std::env::temp_dir().join(format!("media_reclaim_{}", SpanId::new_random()));
    let mut cfg = DbConfig::new(&dir);
    if fast {
        cfg.compression_profile = trajectdb::codec::compress::CompressionProfile::Fast;
    }
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let mut rng = trajectdb::model::ids::Rng64::from_seed(731);
    let mut canary = || (0..512).flat_map(|_| rng.next_u64().to_le_bytes()).collect::<Vec<_>>();
    let alice = canary();
    let bob = canary();
    let deleted = upload_media(&srv.addr, "alice", &alice);
    let kept = upload_media(&srv.addr, "bob", &bob);
    let shared = upload_media(&srv.addr, "alice", b"shared");
    assert_eq!(shared, upload_media(&srv.addr, "bob", b"shared"));
    let get = |addr: &str, hash: Hash256| {
        http_req_auth(addr, "GET", &format!("/api/v1/media/{hash}"), &[], None)
    };
    // Bob's span is the span-text positive control, checked in the same run as the canary scan.
    let bob_trace = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: bob_trace,
        span_id: SpanId::new_random(),
        user_id: "bob".into(),
        input_messages: vec![ChatMessage::new("user", "bob question"), ChatMessage::new("user", "bob follow-up")],
        output_text: "bob output".into(),
        ..Span::default()
    })
    .unwrap();
    db.flush().unwrap();
    let bob_head = db.get_trace_spans(&bob_trace).unwrap()[0].context_dag_head.unwrap();
    db.record_compaction_trace_head(&bob_trace.to_hex(), "default", bob_head.0).unwrap();
    assert_eq!(get(&srv.addr, deleted), (200, alice.clone()));
    assert!(db.media_acl().has_entry(&deleted.to_hex()));
    assert!(contains_canary(&dir, &alice));
    db.query("DELETE USER 'alice'").unwrap();
    assert_eq!(get(&srv.addr, deleted).0, 404);
    assert!(!db.media_acl().has_entry(&deleted.to_hex()));
    assert_eq!(get(&srv.addr, shared), (200, b"shared".to_vec()));
    for name in [
        "pack_000001.idx.tmp", ".tmp.compaction_edges.42.1.log", ".purge.pending.tmp.42.2",
        "pack_000001.pak.restore.42.3.tmp", "dag_nodes.log.restore.42.4.tmp",
    ] {
        fs::write(dir.join("chunks").join(name), b"interrupted write").unwrap();
    }
    fs::create_dir(dir.join("chunks/merkle_idx.restore_bak.42")).unwrap();
    let vacuum = db.query("VACUUM").unwrap();
    assert_eq!(vacuum.rows[0][3].as_str(), Some("reclaimed_local"));
    assert!(!dir.join("chunks/purge.pending").exists());
    verify_reclaimed_generation(&db);
    let verify = |db: &TrajectDb, addr: &str| {
        assert_eq!(get(addr, deleted).0, 404);
        assert!(db.read_multimodal_blob(deleted).is_err());
        assert_eq!(get(addr, kept), (200, bob.clone()));
        assert_eq!(get(addr, shared), (200, b"shared".to_vec()));
        let bob_span = db.get_trace_spans_hydrated(&bob_trace).unwrap().remove(0);
        assert_eq!(bob_span.output_text, "bob output");
        assert_eq!(bob_span.input_messages.len(), 2);
        let turns = db
            .rehydrate_trajectory(&bob_trace.to_hex(), "default", RehydrateMode::FullLossless)
            .unwrap()
            .turns;
        assert_eq!(turns.len(), 2, "bob's recorded head must still rehydrate after alice's erasure");
    };
    verify(&db, &srv.addr);
    srv.stop();
    drop(db);
    assert!(!contains_canary(&dir, &alice));
    assert!(contains_canary(&dir, &bob));
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    verify(&db, &srv.addr);
    srv.stop();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

fn upload_image(addr: &str, user: Option<&str>, pixels: &[u8]) -> Hash256 {
    let user = user.map(|u| format!(r#""user_id":"{u}","#)).unwrap_or_default();
    let body = format!(
        r#"{{{user}"width":{},"height":1,"pixel_format":"rgb8","pixels_b64":"{}"}}"#,
        pixels.len() / 3,
        base64::base64_encode(pixels),
    );
    let (status, raw) = http_req_auth(addr, "POST", "/api/v1/media/image", body.as_bytes(), None);
    assert_eq!(status, 201, "{}", String::from_utf8_lossy(&raw));
    let value = json::parse(std::str::from_utf8(&raw).unwrap()).unwrap();
    Hash256::from_hex(value.get("media_hash").unwrap().as_str().unwrap()).unwrap()
}

/// A raw image uploaded with a `user_id` is recorded as that user's media asset, so `DELETE USER`
/// erases it and `VACUUM` reclaims it. The same pixels uploaded by another user, and an image
/// uploaded without an owner (a standalone upload), survive the erasure, the sweep and a reopen.
#[test]
fn delete_user_erases_raw_images_uploaded_with_its_user_id() {
    let dir = std::env::temp_dir().join(format!("image_owner_{}", SpanId::new_random()));
    let cfg = DbConfig::new(&dir);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let mut rng = trajectdb::model::ids::Rng64::from_seed(2041);
    // 384 * 8 bytes = 1,024 rgb8 pixels.
    let mut pixels = || (0..384).flat_map(|_| rng.next_u64().to_le_bytes()).collect::<Vec<_>>();
    let alice_px = pixels();
    let shared_px = pixels();
    let unowned_px = pixels();
    let alice_img = upload_image(&srv.addr, Some("alice"), &alice_px);
    let shared_img = upload_image(&srv.addr, Some("alice"), &shared_px);
    assert_eq!(shared_img, upload_image(&srv.addr, Some("bob"), &shared_px));
    let unowned_img = upload_image(&srv.addr, None, &unowned_px);
    let get = |addr: &str, hash: Hash256| {
        http_req_auth(addr, "GET", &format!("/api/v1/media/image/{hash}"), &[], None).0
    };
    for hash in [alice_img, shared_img, unowned_img] {
        assert_eq!(get(&srv.addr, hash), 200);
    }
    // The byte scans look for the stored frames, not the pixels: an upload stores the pixels
    // encoded (colour transform, filter, compression), so the raw pixels never reach the disk.
    let alice_frame = db.read_multimodal_blob(alice_img).unwrap();
    let shared_frame = db.read_multimodal_blob(shared_img).unwrap();
    assert!(contains_canary(&dir, &alice_frame), "alice's stored image must be on disk before");
    assert!(contains_canary(&dir, &shared_frame));

    db.query("DELETE USER 'alice'").unwrap();
    assert_eq!(get(&srv.addr, alice_img), 404, "alice's image must be erased by DELETE USER");
    assert_eq!(get(&srv.addr, shared_img), 200, "bob's upload of the same pixels must survive");
    assert_eq!(get(&srv.addr, unowned_img), 200, "a standalone upload is not erased");
    let vacuum = db.query("VACUUM").unwrap();
    assert_eq!(vacuum.rows[0][3].as_str(), Some("reclaimed_local"));
    srv.stop();
    drop(db);
    assert!(!contains_canary(&dir, &alice_frame), "VACUUM must remove alice's stored image bytes");
    assert!(contains_canary(&dir, &shared_frame), "bob's stored image must stay on disk");

    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    assert_eq!(db.stats().unwrap().media_assets_count, 1, "only bob's image asset remains");
    assert_ne!(get(&srv.addr, alice_img), 200);
    assert!(!matches!(db.get_raw_image_lossless(&alice_img, 1 << 24), Ok(Some(_))));
    for (hash, px) in [(shared_img, &shared_px), (unowned_img, &unowned_px)] {
        assert_eq!(get(&srv.addr, hash), 200);
        assert_eq!(&db.get_raw_image_lossless(&hash, 1 << 24).unwrap().unwrap().pixels, px);
    }
    srv.stop();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

fn edge_push(addr: &str, user: Option<&str>, chunk: &[u8]) -> Hash256 {
    let hash = Hash256(trajectdb::crypto::blake3::hash(chunk));
    let user = user.map(|u| format!(r#""user_id":"{u}","#)).unwrap_or_default();
    let body = format!(
        r#"{{"mode":"push",{user}"chunks":[{{"hash":"{hash}","data_b64":"{}"}}]}}"#,
        base64::base64_encode(chunk),
    );
    let (status, raw) = http_req_auth(addr, "POST", "/api/v1/edge/sync", body.as_bytes(), None);
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&raw));
    hash
}

/// Chunks pushed through edge sync for a user are erased by `DELETE USER` and reclaimed by
/// `VACUUM`. The same chunk pushed for another user survives until that user is erased, and a
/// chunk pushed without a user (a standalone upload) survives both erasures.
#[test]
fn delete_user_erases_edge_sync_chunks_pushed_for_that_user() {
    let dir = std::env::temp_dir().join(format!("edge_owner_{}", SpanId::new_random()));
    let cfg = DbConfig::new(&dir);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let mut rng = trajectdb::model::ids::Rng64::from_seed(2042);
    let mut canary = || (0..512).flat_map(|_| rng.next_u64().to_le_bytes()).collect::<Vec<_>>();
    let alice = canary();
    let shared = canary();
    let unowned = canary();
    let alice_h = edge_push(&srv.addr, Some("alice"), &alice);
    let shared_h = edge_push(&srv.addr, Some("alice"), &shared);
    assert_eq!(shared_h, edge_push(&srv.addr, Some("bob"), &shared));
    let unowned_h = edge_push(&srv.addr, None, &unowned);
    for (hash, bytes) in [(alice_h, &alice), (shared_h, &shared), (unowned_h, &unowned)] {
        assert_eq!(&db.read_multimodal_blob(hash).unwrap(), bytes);
    }
    assert!(contains_canary(&dir, &alice));

    db.query("DELETE USER 'alice'").unwrap();
    assert!(db.read_multimodal_blob(alice_h).is_err(), "alice's pushed chunk must be erased");
    let vacuum = db.query("VACUUM").unwrap();
    assert_eq!(vacuum.rows[0][3].as_str(), Some("reclaimed_local"));
    let verify = |db: &TrajectDb| {
        assert!(db.read_multimodal_blob(alice_h).is_err());
        assert_eq!(db.read_multimodal_blob(shared_h).unwrap(), shared);
        assert_eq!(db.read_multimodal_blob(unowned_h).unwrap(), unowned);
    };
    verify(&db);
    srv.stop();
    drop(db);
    assert!(!contains_canary(&dir, &alice), "VACUUM must remove alice's pushed bytes");
    assert!(contains_canary(&dir, &shared));

    let db = TrajectDb::open(cfg).unwrap();
    verify(&db);
    // Bob's record kept the shared chunk; erasing bob removes it too.
    db.query("DELETE USER 'bob'").unwrap();
    assert!(db.read_multimodal_blob(shared_h).is_err());
    assert_eq!(db.read_multimodal_blob(unowned_h).unwrap(), unowned);
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn purge_reclaims_interned_spans_and_recorded_heads_across_restart() {
    use trajectdb::crypto::blake3::Blake3Hasher;
    use trajectdb::model::span::ChatMessage;
    use trajectdb::query::compaction::RehydrateMode;
    use trajectdb::storage::merkle_dag::{CompactionEdge, MerkleDagStore};

    let dir = std::env::temp_dir().join(format!("span_reclaim_{}", SpanId::new_random()));
    let mut cfg = DbConfig::new(&dir);
    cfg.max_ram_index_entries = 2;
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let alice = TraceId::new_random();
    let bob = TraceId::new_random();
    let purged = TraceId::new_random();
    let span = |trace_id, user: &str| Span {
        trace_id,
        span_id: SpanId::new_random(),
        user_id: user.into(),
        input_messages: vec![ChatMessage::new("user", "shared prefix"), ChatMessage::new("user", user)],
        output_text: format!("{user} output"),
        tool_args: format!("{user} arguments"),
        tool_result: format!("{user} result"),
        attributes: BTreeMap::from([("detail".into(), JsonValue::String(user.repeat(4096)))]),
        ..Span::default()
    };
    db.ingest_spans(vec![span(alice, "alice"), span(bob, "bob"), span(purged, "third")]).unwrap();
    db.flush().unwrap();
    let mut h = Blake3Hasher::new();
    h.update(&[2]);
    h.update("alice".repeat(4096).as_bytes());
    let attr = Hash256(h.finalize());
    let alice_row = db.get_trace_spans(&alice).unwrap().remove(0);
    let output = alice_row.output_blob_ref.unwrap();
    let checkpoint = db.create_replay_plan(&alice, 0).unwrap().checkpoint;
    assert_eq!(checkpoint.context_dag_head, alice_row.context_dag_head);
    assert_eq!(db.read_multimodal_blob(output).unwrap(), b"alice output");
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    let blob = |addr: &str| http_req_auth(addr, "GET", &format!("/api/v1/blobs/{attr}?raw=1"), &[], None);
    assert_eq!(blob(&srv.addr), (200, "alice".repeat(4096).into_bytes()));
    // Before the erasure the image route reaches the stored output bytes. They are not an
    // image, so it answers with an error, but not 404: the 404 checked after the erasure comes
    // from the erasure mask, not from a missing payload.
    assert_ne!(
        http_req_auth(&srv.addr, "GET", &format!("/api/v1/media/image/{output}"), &[], None).0,
        404
    );
    for tid in [alice, bob, purged] {
        let head = db.get_trace_spans(&tid).unwrap()[0].context_dag_head.unwrap();
        db.record_compaction_trace_head(&tid.to_hex(), "default", head.0).unwrap();
        let before = db.rehydrate_trajectory(&tid.to_hex(), "default", RehydrateMode::FullLossless).unwrap();
        assert_eq!(before.turns.len(), 2);
    }
    let head = db.get_trace_spans(&purged).unwrap()[0].context_dag_head.unwrap();
    db.record_compaction_edge(CompactionEdge::new(
        purged.to_hex(), "default", 1, head.0, vec![head.0], [5; 32], None,
        10, 2, 1, "summary", BTreeMap::new(),
    )).unwrap();
    let pinned = db.put_blob_fastcdc("third".repeat(4096).as_bytes()).unwrap().blob_hash;
    let pixels = vec![42; 32 * 32 * 3];
    let image = db.put_raw_image_lossless(
        32, 32, trajectdb::codec::media::PixelFormat::Rgb8, &pixels, None,
    ).unwrap().media_hash;
    db.query("DELETE USER 'alice'").unwrap();
    db.query(&format!("PURGE TRACE '{}'", purged.to_hex())).unwrap();
    let check = |db: &TrajectDb, addr: &str| {
        assert!(db.read_multimodal_blob(output).is_err());
        assert_eq!(blob(addr).0, 404);
        for tid in [alice, purged] {
            if let Ok(result) = db.rehydrate_trajectory(&tid.to_hex(), "default", RehydrateMode::FullLossless) {
                assert!(result.turns.is_empty());
            }
        }
        let kept = db.get_trace_spans_hydrated(&bob).unwrap().remove(0);
        assert_eq!(kept.output_text, "bob output");
        assert_eq!(kept.input_messages.len(), 2);
        assert_eq!(kept.attributes["detail"], JsonValue::String("bob".repeat(4096)));
        let bob_turns = db.rehydrate_trajectory(&bob.to_hex(), "default", RehydrateMode::FullLossless).unwrap().turns;
        assert_eq!(bob_turns.len(), 2, "bob's recorded head must still rehydrate after the erasures");
        assert_eq!(db.get_blob_fastcdc(&pinned, 65536).unwrap().unwrap(), "third".repeat(4096).as_bytes());
        assert_eq!(db.get_raw_image_lossless(&image, 1024).unwrap().unwrap().pixels, pixels);
        // Positive control for the image route: a stored image is still served to the same admin.
        assert_eq!(http_req_auth(addr, "GET", &format!("/api/v1/media/image/{image}"), &[], None).0, 200);
        assert_eq!(http_req_auth(addr, "GET", &format!("/api/v1/media/image/{output}"), &[], None).0, 404);
        assert!(db.reconstruct_messages(head).is_err());
    };
    check(&db, &srv.addr);
    srv.stop();
    drop(db);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let vacuum = db.query("VACUUM").unwrap();
    assert_eq!(vacuum.rows[0][3].as_str(), Some("reclaimed_local"));
    verify_reclaimed_generation(&db);
    drop(db);
    {
        let store = MerkleDagStore::open(dir.join("chunks")).unwrap();
        assert!(store.get_dag_node(head).unwrap().is_none());
        assert!(store.get_dag_node(checkpoint.context_dag_head.unwrap()).unwrap().is_none());
        assert!(store.trace_head(&purged.to_hex(), "default").unwrap().is_none());
        assert!(store.trace_head(&bob.to_hex(), "default").unwrap().is_some());
        assert_eq!(store.compaction_edge_count(), 0);
        for hash in [output, attr, alice_row.tool_args_ref.unwrap(), alice_row.tool_result_ref.unwrap()] {
            assert!(store.read_blob(hash).is_err());
        }
    }
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
    check(&db, &srv.addr);
    srv.stop();
    drop(db);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn deleting_one_user_preserves_other_compactions_on_the_same_trace() {
    use trajectdb::model::span::ChatMessage;
    use trajectdb::storage::merkle_dag::{CompactionEdge, MerkleDagStore};

    let dir = std::env::temp_dir().join(format!("shared_trace_{}", SpanId::new_random()));
    let db = TrajectDb::open(DbConfig::new(&dir)).unwrap();
    let trace_id = TraceId::new_random();
    for user in ["alice", "bob"] {
        db.ingest_span(Span {
            trace_id,
            span_id: SpanId::new_random(),
            user_id: user.into(),
            input_messages: vec![ChatMessage::new("user", user)],
            ..Span::default()
        }).unwrap();
        db.flush().unwrap();
    }
    let rows = db.get_trace_spans(&trace_id).unwrap();
    let head = |user: &str| rows.iter().find(|s| s.user_id == user).unwrap().context_dag_head.unwrap();
    let alice = head("alice");
    let bob = head("bob");
    let trace = trace_id.to_hex();
    db.record_compaction_trace_head(&trace, "default", bob.0).unwrap();
    db.record_compaction_edge(CompactionEdge::new(
        trace.clone(), "default", 1, bob.0, vec![bob.0], [5; 32], None,
        10, 2, 1, "summary", BTreeMap::new(),
    )).unwrap();
    db.delete_user_data("alice").unwrap();
    assert!(db.reconstruct_messages(alice).is_err());
    assert_eq!(db.reconstruct_messages(bob).unwrap().len(), 1);
    db.vacuum().unwrap();
    drop(db);
    let store = MerkleDagStore::open(dir.join("chunks")).unwrap();
    assert_eq!(store.trace_head(&trace, "default").unwrap(), Some(bob.0));
    assert_eq!(store.compaction_edges_for_trace(&trace, "default").unwrap().len(), 1);
    assert!(store.get_dag_node(alice).unwrap().is_none());
    drop(store);
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn vacuum_defers_pinned_or_shared_storage_and_retries_local_packs() {
    use std::sync::Arc;
    use trajectdb::storage::stateless_ingest::StatelessS3Config;

    let root = std::env::temp_dir().join(format!("reclaim_modes_{}", SpanId::new_random()));
    for mode in ["branch", "remote", "stateless"] {
        let mut cfg = DbConfig::new(root.join(mode));
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        match mode {
            "remote" => {
                cfg.cold_store = Some(store);
                cfg.object_store_primary = true;
                cfg.object_store_prefix = "packs_test".into();
            }
            "stateless" => {
                cfg = cfg.with_stateless_s3(store, StatelessS3Config::new("inline_test", root.join("cache")));
            }
            _ => {}
        }
        let db = TrajectDb::open(cfg).unwrap();
        let srv = spawn_server(db.clone(), "127.0.0.1:0", 2).unwrap();
        let deleted = upload_media(&srv.addr, "alice", b"removed");
        let kept = upload_media(&srv.addr, "bob", b"survivor");
        srv.stop();
        if mode == "branch" {
            db.create_branch("pin", None, "tenant", "pin").unwrap();
        }
        db.delete_user_data("alice").unwrap();
        let report = db.vacuum().unwrap();
        let state = report.get("merkle_reclaim").and_then(JsonValue::as_str);
        match mode {
            "branch" => {
                assert_eq!(state, Some("deferred_branch"));
                db.drop_branch("pin", "tenant").unwrap();
                let retry = db.vacuum().unwrap();
                assert_eq!(retry.get("merkle_reclaim").and_then(JsonValue::as_str), Some("reclaimed_local"));
            }
            "remote" => {
                assert_eq!(state, Some("deferred_remote"));
                db.vacuum().unwrap();
            }
            _ => assert_eq!(state, Some("reclaimed_local")),
        }
        assert!(db.get_media_blob(deleted).is_err());
        assert_eq!(db.get_media_blob(kept).unwrap(), b"survivor");
    }
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn interrupted_chunk_publication_recovers_the_previous_generation() {
    let dir = std::env::temp_dir().join(format!("reclaim_recover_{}", SpanId::new_random()));
    let cfg = DbConfig::new(&dir);
    let db = TrajectDb::open(cfg.clone()).unwrap();
    let keep = db.intern_multimodal_blob(b"independent upload").unwrap();
    db.flush().unwrap();
    drop(db);

    // Simulate a stop after retiring the old directory but before installing the new one.
    let work = dir.join(".chunks-repack");
    fs::create_dir_all(work.join("new")).unwrap();
    fs::write(work.join("repack-v1"), []).unwrap();
    fs::rename(dir.join("chunks"), work.join("old")).unwrap();
    let db = TrajectDb::open(cfg.clone()).unwrap();
    assert_eq!(db.read_multimodal_blob(keep).unwrap(), b"independent upload");
    assert!(!work.exists());
    drop(db);
    // Before either rename, and after publication but before cleanup, chunks
    // is authoritative; never roll a partially written or old generation over it.
    for leftover in ["new", "old"] {
        fs::create_dir_all(work.join(leftover)).unwrap();
        fs::write(work.join("repack-v1"), []).unwrap();
        fs::write(work.join(leftover).join("pack_000001.pak"), b"obsolete").unwrap();
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert_eq!(db.get_media_blob(keep).unwrap(), b"independent upload");
        assert!(!work.exists());
    }
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn follower_purge_rechecks_reused_content_at_vacuum() {
    let root = std::env::temp_dir().join(format!("reclaim_wal_{}", SpanId::new_random()));
    let leader = TrajectDb::open(DbConfig::new(root.join("leader"))).unwrap();
    let cfg = DbConfig::new(root.join("follower"));
    let follower = TrajectDb::open(cfg.clone()).unwrap();
    let tid = TraceId::new_random();
    leader.ingest_span(Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        user_id: "alice".into(),
        output_text: "reused later".into(),
        tool_result: "only once".into(),
        ..Span::default()
    }).unwrap();
    let before = leader.wal_last_lsn();
    follower.apply_replicated_wal_entries(leader.wal_entries_since(0, 100).unwrap()).unwrap();
    let row = follower.get_trace_spans(&tid).unwrap().remove(0);
    let shared = row.output_blob_ref.unwrap();
    let erased = row.tool_result_ref.unwrap();
    assert_eq!(follower.read_multimodal_blob(erased).unwrap(), b"only once");
    leader.delete_user_data("alice").unwrap();
    let lagging = TrajectDb::open(DbConfig::new(root.join("lagging"))).unwrap();
    lagging.apply_replicated_wal_entries(leader.wal_entries_since(0, 1).unwrap()).unwrap();
    assert!(lagging.read_multimodal_blob(erased).is_err());
    assert_eq!(lagging.last_replicated_lsn(), before);
    lagging.apply_replicated_wal_entries(leader.wal_entries_since(before, 100).unwrap()).unwrap();
    assert!(lagging.get_trace_spans(&tid).unwrap().is_empty());
    drop(lagging);
    leader.vacuum().unwrap();
    let archived = TrajectDb::open(DbConfig::new(root.join("archived"))).unwrap();
    archived.apply_replicated_wal_entries(leader.wal_entries_since(0, 100).unwrap()).unwrap();
    assert!(archived.last_replicated_lsn() > before);
    assert!(archived.get_trace_spans(&tid).unwrap().is_empty());
    assert!(archived.read_multimodal_blob(erased).is_err());
    drop(archived);
    follower.apply_replicated_wal_entries(leader.wal_entries_since(before, 100).unwrap()).unwrap();
    assert!(follower.read_multimodal_blob(erased).is_err());
    drop(follower);
    let follower = TrajectDb::open(cfg).unwrap();
    assert!(follower.get_trace_spans(&tid).unwrap().is_empty());
    follower.ingest_span(Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        user_id: "bob".into(),
        output_text: "reused later".into(),
        ..Span::default()
    }).unwrap();
    assert_eq!(follower.read_multimodal_blob(shared).unwrap(), b"reused later");
    follower.import_keyed_tables_json("[]").unwrap();
    assert!(follower.read_multimodal_blob(erased).is_err());
    assert_eq!(follower.read_multimodal_blob(shared).unwrap(), b"reused later");
    follower.vacuum().unwrap();
    assert_eq!(follower.read_multimodal_blob(shared).unwrap(), b"reused later");
    assert!(follower.read_multimodal_blob(erased).is_err());
    drop(follower);
    drop(leader);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn test_multimodal_computer_use_cold_tape_and_enterprise_sql() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_phase3_{}",
        SpanId::new_random().to_hex()
    ));
    let data_dir = base.join("data");
    let _ = fs::remove_dir_all(&base);

    let db = TrajectDb::open(DbConfig::new(&data_dir)).expect("open db");
    let base_ns = 1_735_000_000_000_000_000u64;

    // =========================================================================
    // 1. MULTIMODAL MEDIA (SCREENSHOTS + AUDIO + VIDEO) & COMPUTER-USE CLICKS
    // =========================================================================
    let tid = TraceId::new_random();
    let sid_llm = SpanId::new_random();
    let sid_tool = SpanId::new_random();
    db.ingest_spans(vec![
        Span {
            trace_id: tid,
            span_id: sid_llm,
            user_id: "u_keep_me".into(),
            conversation_id: "conv_cu_1".into(),
            agent_name: "OperatorAgent".into(),
            name: "plan_browser_checkout".into(),
            kind: SpanKind::Llm,
            model: "claude-4-sonnet".into(),
            start_ns: base_ns,
            end_ns: base_ns + 200_000_000,
            status: SpanStatus::Ok,
            input_tokens: 1200,
            output_tokens: 180,
            cost_usd: 0.025,
            step_index: 0,
            ..Span::default()
        },
        Span {
            trace_id: tid,
            span_id: sid_tool,
            parent_span_id: Some(sid_llm),
            user_id: "u_keep_me".into(),
            conversation_id: "conv_cu_1".into(),
            agent_name: "OperatorAgent".into(),
            name: "gui_click_approve".into(),
            kind: SpanKind::Tool,
            tool_name: "computer_use".into(),
            model: "gpt-4o".into(),
            start_ns: base_ns + 250_000_000,
            end_ns: base_ns + 400_000_000,
            status: SpanStatus::Ok,
            input_tokens: 600,
            output_tokens: 90,
            cost_usd: 0.008,
            step_index: 1,
            ..Span::default()
        },
    ])
    .unwrap();

    // Store two identical PNG screenshots -> MUST deduplicate to exact same BLAKE3 blob_hash!
    let fake_png = b"\x89PNG\r\n\x1a\nSCREENSHOT_FRAME_PIXELS_1920x1080".repeat(25);
    let shot_before = db
        .put_media_blob(
            &fake_png,
            MediaAsset {
                asset_id: "shot_before".into(),
                trace_id: tid,
                span_id: Some(sid_tool),
                user_id: "u_keep_me".into(),
                step_index: 1,
                timestamp_ns: base_ns + 260_000_000,
                modality: MediaModality::Screenshot,
                mime_type: "image/png".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(1920),
                height: Some(1080),
                duration_ms: None,
                sample_rate_hz: None,
                fps: None,
                codec: "png".into(),
                transcript: String::new(),
                caption: "Banking portal showing Approve Wire Transfer button".into(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
                rls_stamp: None,
            },
        )
        .unwrap();
    let shot_dup = db
        .put_media_blob(
            &fake_png,
            MediaAsset {
                asset_id: "shot_after_static".into(),
                trace_id: tid,
                span_id: Some(sid_tool),
                user_id: "u_keep_me".into(),
                step_index: 2,
                timestamp_ns: base_ns + 350_000_000,
                modality: MediaModality::Screenshot,
                mime_type: "image/png".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(1920),
                height: Some(1080),
                duration_ms: None,
                sample_rate_hz: None,
                fps: None,
                codec: "png".into(),
                transcript: String::new(),
                caption: "Static confirmation view".into(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
                rls_stamp: None,
            },
        )
        .unwrap();
    assert_eq!(
        shot_before.blob_hash, shot_dup.blob_hash,
        "identical screenshots must deduplicate to exact BLAKE3 hash"
    );
    assert_eq!(db.get_media_blob(shot_before.blob_hash).unwrap(), fake_png);

    // Store voice audio clip + video recording linked to same trace
    let audio_bytes = b"RIFF_PCM_VOICE_AUDIO_48KHZ_CLIP".repeat(10);
    let audio_asset = db
        .put_media_blob(
            &audio_bytes,
            MediaAsset {
                asset_id: "voice_cmd_1".into(),
                trace_id: tid,
                span_id: Some(sid_llm),
                user_id: "u_keep_me".into(),
                step_index: 0,
                timestamp_ns: base_ns + 10_000_000,
                modality: MediaModality::AudioChunk,
                mime_type: "audio/wav".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: None,
                height: None,
                duration_ms: Some(3200),
                sample_rate_hz: Some(48000),
                fps: None,
                codec: "pcm_s16le".into(),
                transcript: "Please approve wire transfer invoice 9842 immediately".into(),
                caption: "User voice instruction".into(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
                rls_stamp: None,
            },
        )
        .unwrap();
    let video_bytes = b"FTYP_MP4_H265_SCREEN_RECORDING_CLIP".repeat(15);
    let _video_asset = db
        .put_media_blob(
            &video_bytes,
            MediaAsset {
                asset_id: "vid_session_1".into(),
                trace_id: tid,
                span_id: Some(sid_tool),
                user_id: "u_keep_me".into(),
                step_index: 2,
                timestamp_ns: base_ns + 380_000_000,
                modality: MediaModality::VideoClip,
                mime_type: "video/mp4".into(),
                blob_hash: Hash256::ZERO,
                byte_len: 0,
                width: Some(1920),
                height: Some(1080),
                duration_ms: Some(12500),
                sample_rate_hz: None,
                fps: Some(30.0),
                codec: "h265".into(),
                transcript: String::new(),
                caption: "Full screen video capture of checkout flow".into(),
                storage_tier: "HOT".into(),
                attributes: BTreeMap::new(),
                rls_stamp: None,
            },
        )
        .unwrap();

    // Record linked computer-use GUI click + text input
    db.put_computer_action(ComputerAction {
        action_id: "act_click_approve".into(),
        trace_id: tid,
        span_id: Some(sid_tool),
        user_id: "u_keep_me".into(),
        step_index: 1,
        timestamp_ns: base_ns + 300_000_000,
        action_type: ComputerActionType::Click,
        x: Some(640),
        y: Some(420),
        end_x: None,
        end_y: None,
        button: "left".into(),
        text_input: String::new(),
        key_combo: String::new(),
        scroll_dx: 0,
        scroll_dy: 0,
        target_selector: "#approve-wire-btn".into(),
        app_name: "Chromium".into(),
        window_title: "Treasury Portal".into(),
        url: "https://bank.internal/wires/9842".into(),
        viewport_w: Some(1920),
        viewport_h: Some(1080),
        before_media_id: Some(shot_before.asset_id.clone()),
        after_media_id: Some(shot_dup.asset_id.clone()),
        audio_media_id: Some(audio_asset.asset_id.clone()),
        latency_ms: 24.5,
        succeeded: true,
        attributes: BTreeMap::new(),
        rls_stamp: None,
    })
    .unwrap();

    // Verify full-text search finds spoken audio transcript & click selector!
    let voice_hits = db.search_fulltext("invoice 9842", 5).unwrap();
    assert!(!voice_hits.is_empty(), "audio transcript must be searchable via BM25");
    let click_hits = db.search_fulltext("approve-wire-btn", 5).unwrap();
    assert!(!click_hits.is_empty(), "computer-use selector must be searchable via BM25");

    // Verify SHOW TIMELINE reconstructs unified chronological multimodal timeline!
    let tl = db
        .query(&format!("SHOW TIMELINE '{}'", tid.to_hex()))
        .expect("SHOW TIMELINE");
    assert_eq!(tl.rows.len(), 7, "2 spans + 4 media assets + 1 computer action = 7 timeline events");
    // Ensure timestamps are monotonically non-decreasing
    for win in tl.rows.windows(2) {
        assert!(win[0][0].as_i64().unwrap() <= win[1][0].as_i64().unwrap());
    }

    // Query SQL tables media_assets & computer_actions
    let ma_res = db
        .query("SELECT asset_id, modality, byte_len FROM media_assets WHERE modality = 'AUDIO_CHUNK'")
        .unwrap();
    assert_eq!(ma_res.rows.len(), 1);
    let cu_res = db
        .query("SELECT action_id, x, y, before_media_id FROM computer_actions WHERE action_type = 'CLICK'")
        .unwrap();
    assert_eq!(cu_res.rows.len(), 1);
    assert_eq!(cu_res.rows[0][3].as_str(), Some("shot_before"));

    // =========================================================================
    // 2. POSTGRES & CLICKHOUSE SQL FEATURES + MATERIALIZED VIEWS + QUERY CACHE
    // =========================================================================
    // Add spans for a second user (`u_forget_me`) to test GDPR deletion later too
    let forget_tid = TraceId::new_random();
    db.ingest_span(Span {
        trace_id: forget_tid,
        span_id: SpanId::new_random(),
        user_id: "u_forget_me".into(),
        conversation_id: "conv_forget".into(),
        agent_name: "OperatorAgent".into(),
        name: "sensitive_call".into(),
        kind: SpanKind::Llm,
        model: "claude-4-sonnet".into(),
        start_ns: base_ns + 500_000_000,
        end_ns: base_ns + 650_000_000,
        status: SpanStatus::Ok,
        cost_usd: 0.050,
        ..Span::default()
    })
    .unwrap();
    db.put_memory(MemoryRecord {
        memory_id: "mem_forget".into(),
        tier: MemoryTier::Episodic,
        agent_name: "OperatorAgent".into(),
        user_id: "u_forget_me".into(),
        conversation_id: "conv_forget".into(),
        content: "Private user address 123 Secret St".into(),
        edges: Vec::new(),
        confidence: 0.9,
        salience: 0.8,
        valid_from_ns: base_ns,
        valid_until_ns: None,
        recorded_ns: base_ns,
        superseded_by: None,
        source_trace_id: Some(forget_tid),
        source_span_id: None,
        tags: Vec::new(),
        attributes: BTreeMap::new(),
    })
    .unwrap();
    db.flush().unwrap();

    // DISTINCT, ILIKE, BETWEEN, CASE WHEN, COALESCE, COUNT(DISTINCT), UNIQ, STDDEV, TIME_BUCKET, DATE_TRUNC, OFFSET
    let r_dist = db
        .query("SELECT DISTINCT model FROM spans ORDER BY model ASC")
        .unwrap();
    assert_eq!(r_dist.rows.len(), 2);
    assert_eq!(r_dist.rows[0][0].as_str(), Some("claude-4-sonnet"));
    assert_eq!(r_dist.rows[1][0].as_str(), Some("gpt-4o"));

    let r_ilike = db
        .query("SELECT name FROM spans WHERE model ILIKE '%CLAUDE%' AND cost_usd BETWEEN 0.01 AND 0.06 ORDER BY cost_usd DESC LIMIT 1 OFFSET 1")
        .unwrap();
    assert_eq!(r_ilike.rows.len(), 1);
    assert_eq!(r_ilike.rows[0][0].as_str(), Some("plan_browser_checkout"));

    let r_case = db
        .query("SELECT name, CASE WHEN cost_usd >= 0.02 THEN 'HIGH' ELSE 'LOW' END AS bucket, UPPER(SUBSTR(model, 1, 6)) AS mprefix, ROUND(cost_usd, 2) AS rcost FROM spans ORDER BY cost_usd DESC")
        .unwrap();
    assert_eq!(r_case.rows[0][1].as_str(), Some("HIGH"));
    assert_eq!(r_case.rows[2][1].as_str(), Some("LOW"));
    assert_eq!(r_case.rows[0][2].as_str(), Some("CLAUDE"));

    let r_stats = db
        .query("SELECT COUNT(DISTINCT user_id) AS uniq_users, UNIQ(model) AS uniq_models, STDDEV(cost_usd) AS sd_cost, VAR(cost_usd) AS var_cost FROM spans")
        .unwrap();
    assert_eq!(r_stats.rows[0][0].as_i64(), Some(2));
    assert_eq!(r_stats.rows[0][1].as_i64(), Some(2));
    assert!(r_stats.rows[0][2].as_f64().unwrap() > 0.0);

    let r_tb = db
        .query("SELECT DATE_TRUNC('hour', start_ns) AS hr, TIME_BUCKET(60000, start_ns) AS min_bkt FROM spans LIMIT 1")
        .unwrap();
    assert!(r_tb.rows[0][0].as_i64().unwrap() > 0);
    assert!(r_tb.rows[0][1].as_i64().unwrap() > 0);

    // SHOW TABLES, DESCRIBE, EXPLAIN ANALYZE
    let tables = db.query("SHOW TABLES").unwrap();
    assert!(tables.rows.len() >= 18);
    let desc = db.query("DESCRIBE media_assets").unwrap();
    assert!(desc.rows.len() >= 6);
    let ea = db
        .query("EXPLAIN ANALYZE SELECT model, COUNT(*) FROM spans GROUP BY model")
        .unwrap();
    assert!(ea.text_output.unwrap().contains("ActualExecution:"));

    // Materialized View lifecycle: CREATE -> QUERY -> SHOW VIEWS -> REFRESH -> DROP
    let mv_create = db
        .query("CREATE MATERIALIZED VIEW mv_model_spend AS SELECT model, COUNT(*) AS calls, SUM(cost_usd) AS spend FROM spans GROUP BY model")
        .unwrap();
    assert_eq!(mv_create.rows[0][1].as_str(), Some("CREATED"));
    let mv_q = db
        .query("SELECT model, calls, spend FROM mv_model_spend ORDER BY spend DESC")
        .unwrap();
    assert_eq!(mv_q.rows.len(), 2);
    assert_eq!(mv_q.rows[0][0].as_str(), Some("claude-4-sonnet"));
    assert_eq!(mv_q.rows[0][1].as_i64(), Some(2));
    assert_eq!(db.query("SHOW VIEWS").unwrap().rows.len(), 1);
    let mv_ref = db
        .query("REFRESH MATERIALIZED VIEW mv_model_spend")
        .unwrap();
    assert_eq!(mv_ref.rows[0][1].as_str(), Some("REFRESHED"));

    // Query Result Cache + `query_log` verification!
    let q_cache_sql = "SELECT model, SUM(cost_usd) FROM spans GROUP BY model";
    let _ = db.query(q_cache_sql).unwrap();
    let hits_before = db.stats().unwrap().query_cache_hits;
    let _ = db.query(q_cache_sql).unwrap();
    let hits_after = db.stats().unwrap().query_cache_hits;
    assert!(
        hits_after > hits_before,
        "repeat SELECT must hit automatic query result cache"
    );
    let qlog = db
        .query("SELECT sql, cache_hit FROM query_log WHERE cache_hit = true")
        .unwrap();
    assert!(!qlog.rows.is_empty());

    // Drop materialized view
    db.query("DROP MATERIALIZED VIEW mv_model_spend").unwrap();
    assert_eq!(db.query("SHOW VIEWS").unwrap().rows.len(), 0);

    // =========================================================================
    // 3. COLD / SEQUENTIAL `.ttape` ARCHIVE, OFFLOAD, RESTORE & RETENTION TTL
    // =========================================================================
    let tiers_before = db.query("SHOW TIERS").unwrap();
    assert!(!tiers_before.rows.is_empty());
    assert_eq!(tiers_before.rows[0][2].as_str(), Some("HOT"));

    let backups_dir = data_dir.join("backups");
    fs::create_dir_all(&backups_dir).unwrap();
    let tape_file = backups_dir.join("archive_2026.ttape");
    let arch_sql = format!("ARCHIVE TO TAPE '{}' OFFLOAD", tape_file.display());
    let arch_res = db.query(&arch_sql).unwrap();
    assert_eq!(arch_res.rows[0][4], JsonValue::Bool(true));
    assert!(tape_file.exists());

    // After OFFLOAD, hot spans = 0 and tier = ARCHIVE_TAPE!
    let hot_after_offload = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(hot_after_offload.rows[0][0].as_i64(), Some(0));
    let tiers_tape = db.query("SELECT tier FROM storage_tiers").unwrap();
    assert_eq!(tiers_tape.rows[0][0].as_str(), Some("ARCHIVE_TAPE"));

    // RESTORE FROM TAPE -> verifies BLAKE3 hashes & restores all 3 spans back to HOT!
    let rest_sql = format!("RESTORE FROM TAPE '{}'", tape_file.display());
    let rest_res = db.query(&rest_sql).unwrap();
    assert_eq!(rest_res.rows[0][3], JsonValue::Bool(true));
    let hot_after_restore = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(hot_after_restore.rows[0][0].as_i64(), Some(3));

    // Verify RetentionPolicy Cold ObjectStore offload
    let cold_store = InMemoryObjectStore::new();
    db.set_retention_policy(RetentionPolicy {
        policy_id: "test_cold_30d".into(),
        warm_after_secs: Some(60),
        cold_after_secs: Some(3600),
        tape_after_secs: None,
        expire_after_secs: None,
        keep_eval_scores_forever: true,
        rules: Vec::new(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    let future_ns = base_ns + 7200 * 1_000_000_000; // 2 hours later -> qualifies for Cold!
    let ret_out = db
        .apply_retention(Some(&cold_store), None, Some(future_ns))
        .unwrap();
    assert_eq!(ret_out.get("moved_cold").and_then(|v| v.as_i64()), Some(1));
    assert!(!cold_store.list("cold/").unwrap().is_empty());

    // Restore from tape again so we have active hot spans for Backup & GDPR tests!
    db.restore_from_tape(&tape_file).unwrap();
    assert_eq!(db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(), Some(3));

    // =========================================================================
    // 4. BLAKE3-VERIFIED HOT BACKUP & RESTORE
    // =========================================================================
    let bkp_dir = backups_dir.join("hot_backup");
    let bkp_res = db
        .query(&format!("BACKUP TO '{}'", bkp_dir.display()))
        .unwrap();
    assert!(bkp_res.rows[0][1].as_i64().unwrap() >= 3);

    let restored_dir = base.join("restored_db");
    TrajectDb::restore_from_backup(&bkp_dir, &restored_dir).expect("verified backup restore");
    let db_restored = TrajectDb::open_path(&restored_dir).expect("open restored db");
    assert_eq!(
        db_restored.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(3)
    );
    drop(db_restored);

    // =========================================================================
    // 5. GDPR RIGHT-TO-BE-FORGOTTEN (`DELETE USER`) + `VACUUM`
    // =========================================================================
    let gdpr = db.query("DELETE USER 'u_forget_me'").unwrap();
    assert_eq!(gdpr.rows[0][1].as_i64(), Some(1), "1 span purged");
    assert_eq!(gdpr.rows[0][3].as_i64(), Some(1), "1 memory purged");
    let vac = db.query("VACUUM").unwrap();
    assert_eq!(vac.rows[0][2], JsonValue::Bool(true));
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE user_id = 'u_forget_me'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM memories WHERE user_id = 'u_forget_me'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(0)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans WHERE user_id = 'u_keep_me'")
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );
    drop(db);

    // =========================================================================
    // 6. HTTP API KEY AUTH + LIVE MULTIMODAL UPLOAD/DOWNLOAD + TIMELINE ROUTES
    // =========================================================================
    let auth_dir = base.join("auth_db");
    let mut cfg = DbConfig::new(&auth_dir);
    cfg.api_keys = vec!["trj_live_secret_2026".into()];
    let auth_db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server(auth_db, "127.0.0.1:0", 4).unwrap();
    let addr = srv.addr.clone();

    // K8s healthz stays open; API requires Bearer token
    let (st, _) = http_req_auth(&addr, "GET", "/healthz", &[], None);
    assert_eq!(st, 200);
    let (st, _) = http_req_auth(&addr, "GET", "/api/v1/stats", &[], None);
    assert_eq!(st, 401);
    let (st, _) = http_req_auth(&addr, "GET", "/api/v1/stats", &[], Some("wrong_key"));
    assert_eq!(st, 401);
    let (st, _) = http_req_auth(
        &addr,
        "GET",
        "/api/v1/stats",
        &[],
        Some("trj_live_secret_2026"),
    );
    assert_eq!(st, 200);

    // Upload raw PNG via POST /api/v1/media -> download raw binary via GET /api/v1/media/<hash>
    let b64 = base64::base64_encode(b"LIVE_HTTP_SCREENSHOT_BYTES");
    let tid_http = TraceId::new_random().to_hex();
    let media_body = format!(
        r#"{{"asset_id":"http_shot_1","trace_id":"{tid_http}","modality":"SCREENSHOT","mime_type":"image/png","data_base64":"{b64}","caption":"Login screen"}}"#
    );
    let (st, resp_bytes) = http_req_auth(
        &addr,
        "POST",
        "/api/v1/media",
        media_body.as_bytes(),
        Some("trj_live_secret_2026"),
    );
    assert_eq!(st, 201);
    let mv = json::parse(&String::from_utf8_lossy(&resp_bytes)).unwrap();
    let hash_hex = mv.get("blob_hash").and_then(|x| x.as_str()).unwrap();
    let (st, raw_dl) = http_req_auth(
        &addr,
        "GET",
        &format!("/api/v1/media/{hash_hex}"),
        &[],
        Some("trj_live_secret_2026"),
    );
    assert_eq!(st, 200);
    assert_eq!(raw_dl, b"LIVE_HTTP_SCREENSHOT_BYTES");

    // Record computer-use action & fetch live timeline!
    let cu_body = format!(
        r#"{{"action_id":"http_click_1","trace_id":"{tid_http}","action_type":"CLICK","x":120,"y":88,"before_media_id":"http_shot_1"}}"#
    );
    let (st, _) = http_req_auth(
        &addr,
        "POST",
        "/api/v1/computer-use",
        cu_body.as_bytes(),
        Some("trj_live_secret_2026"),
    );
    assert_eq!(st, 201);
    let (st, tl_bytes) = http_req_auth(
        &addr,
        "GET",
        &format!("/api/v1/traces/{tid_http}/timeline"),
        &[],
        Some("trj_live_secret_2026"),
    );
    assert_eq!(st, 200);
    let tl_arr = json::parse(&String::from_utf8_lossy(&tl_bytes)).unwrap();
    assert_eq!(tl_arr.as_array().unwrap().len(), 2);

    srv.stop();
    let _ = fs::remove_dir_all(&base);
}
