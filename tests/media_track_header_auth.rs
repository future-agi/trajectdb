//! HTTP authorization for media chunk appends, voice turns referencing
//! `audio_track_id`, and media track re-POSTs must read only the track header
//! rather than scanning and JSON-decoding every earlier chunk ref.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::multimodal::media_chunk_ref_decode_count;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{DbConfig, SpanId, TrajectDb};

const ADMIN_KEY: &str = "admin-master-key";

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra314_{label}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn http(addr: &str, method: &str, path: &str, key: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         X-Api-Key: {key}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = head
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, String::from_utf8_lossy(&raw[split + 4..]).to_string())
}

fn add_tenant_role(db: &TrajectDb, role_name: &str, api_key: &str, rls_val: &str) {
    db.create_role(RoleDef {
        role_name: role_name.into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(api_key.into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: format!("pol_{role_name}"),
        role_name: role_name.into(),
        table_name: "*".into(),
        filter_column: "project_id".into(),
        filter_value: rls_val.into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
}

fn run_constant_decode_check(label: &str, write_key: &str, project_attr: Option<&str>) {
    let dir = temp_dir(label);
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    let db = TrajectDb::open(cfg).unwrap();
    add_tenant_role(&db, "tenant_a", "key-tenant-a", "tenant_a");
    add_tenant_role(&db, "tenant_b", "key-tenant-b", "tenant_b");

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    let attrs = match project_attr {
        Some(p) => format!(r#","attributes":{{"project_id":"{p}"}}"#),
        None => String::new(),
    };
    let track_body = format!(
        r#"{{"track_id":"call-1","modality":"AUDIO","codec":"opus","user_id":"u1"{attrs}}}"#
    );
    let (st, b) = http(&addr, "POST", "/api/v1/media/tracks", write_key, &track_body);
    assert_eq!(st, 201, "create track ({label}): {b}");

    let payload = b"ABCD";
    let payload_b64 = base64_encode(payload);

    // 1. Append 2,000 chunks via HTTP; measure decode_bin calls in first 1,000 vs second 1,000.
    let c0 = media_chunk_ref_decode_count();
    for i in 0u64..1000 {
        let body = format!(
            r#"{{"start_ms":{},"end_ms":{},"data_b64":"{payload_b64}"}}"#,
            i * 100,
            (i + 1) * 100
        );
        let (st, b) = http(
            &addr,
            "POST",
            "/api/v1/media/tracks/call-1/chunks",
            write_key,
            &body,
        );
        assert_eq!(st, 201, "append {i} ({label}): {b}");
    }
    let c1 = media_chunk_ref_decode_count();
    for i in 1000u64..2000 {
        let body = format!(
            r#"{{"start_ms":{},"end_ms":{},"data_b64":"{payload_b64}"}}"#,
            i * 100,
            (i + 1) * 100
        );
        let (st, b) = http(
            &addr,
            "POST",
            "/api/v1/media/tracks/call-1/chunks",
            write_key,
            &body,
        );
        assert_eq!(st, 201, "append {i} ({label}): {b}");
    }
    let c2 = media_chunk_ref_decode_count();
    let d1 = c1 - c0;
    let d2 = c2 - c1;
    assert_eq!(d1, 0, "{label}: expected 0 chunk decodes on appends 1..1000, got {d1}");
    assert_eq!(d2, 0, "{label}: expected 0 chunk decodes on appends 1001..2000, got {d2}");

    // 2. Batch of 100 voice turns referencing audio_track_id="call-1".
    let mut turns = Vec::with_capacity(100);
    for i in 0..100 {
        turns.push(format!(
            r#"{{"turn_id":"vt-{i}","session_id":"sess-1","audio_track_id":"call-1","spoken_text":"hi"{attrs}}}"#
        ));
    }
    let batch_body = format!("[{}]", turns.join(","));
    let before_turns = media_chunk_ref_decode_count();
    let (st, b) = http(&addr, "POST", "/api/v1/voice/turns", write_key, &batch_body);
    assert_eq!(st, 201, "voice turn batch ({label}): {b}");
    let after_turns = media_chunk_ref_decode_count();
    assert_eq!(
        after_turns - before_turns,
        0,
        "{label}: voice turns must not decode media chunks"
    );

    // 3. Re-POST existing track as owner.
    let before_repost = media_chunk_ref_decode_count();
    let (st, b) = http(&addr, "POST", "/api/v1/media/tracks", write_key, &track_body);
    assert_eq!(st, 201, "repost track ({label}): {b}");
    let after_repost = media_chunk_ref_decode_count();
    assert_eq!(
        after_repost - before_repost,
        0,
        "{label}: track re-POST must not decode media chunks"
    );

    // 4. Positive controls:
    // - Append to unknown track returns 404.
    let (st, _) = http(
        &addr,
        "POST",
        "/api/v1/media/tracks/no-such-track/chunks",
        write_key,
        &format!(r#"{{"start_ms":0,"end_ms":100,"data_b64":"{payload_b64}"}}"#),
    );
    assert_eq!(st, 404, "{label}: unknown track append must return 404");

    // - Cross-tenant voice turn referencing call-1 is rejected (403); absent track is accepted (201).
    let foreign_turn = r#"{"turn_id":"vt-foreign","session_id":"sess-b","audio_track_id":"call-1","spoken_text":"x","attributes":{"project_id":"tenant_b"}}"#;
    let (st, _) = http(&addr, "POST", "/api/v1/voice/turns", "key-tenant-b", foreign_turn);
    assert_eq!(st, 403, "{label}: foreign tenant voice turn on call-1 must be 403");

    let absent_turn = format!(
        r#"{{"turn_id":"vt-absent","session_id":"sess-1","audio_track_id":"no-such-track","spoken_text":"ok"{attrs}}}"#
    );
    let (st, b) = http(&addr, "POST", "/api/v1/voice/turns", write_key, &absent_turn);
    assert_eq!(st, 201, "{label}: voice turn with absent track should be 201: {b}");

    // - Hydrated admin slice returns all 2,000 chunks in order AND increments the decode counter by 2,000.
    let before_slice = media_chunk_ref_decode_count();
    let (st, b) = http(
        &addr,
        "GET",
        "/api/v1/media/tracks/call-1/slice?start_ms=0&end_ms=200000&format=json",
        ADMIN_KEY,
        "",
    );
    assert_eq!(st, 200, "{label}: slice failed: {b}");
    let after_slice = media_chunk_ref_decode_count();
    assert_eq!(
        after_slice - before_slice,
        2000,
        "{label}: hydrated slice must decode all 2,000 chunk refs"
    );
    let v = json::parse(&b).unwrap();
    let chunks = v.get("chunks").and_then(|c| c.as_array()).unwrap();
    assert_eq!(chunks.len(), 2000);
    for (idx, c) in chunks.iter().enumerate() {
        assert_eq!(
            c.get("meta").and_then(|m| m.get("chunk_index")).and_then(|x| x.as_i64()),
            Some(idx as i64)
        );
        assert_eq!(
            c.get("data_b64").and_then(|x| x.as_str()),
            Some(payload_b64.as_str())
        );
    }

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn header_only_auth_for_superuser_and_tenant() {
    // Run sequentially in one test so the process-global decode counter has no concurrent noise.
    run_constant_decode_check("superuser", ADMIN_KEY, None);
    run_constant_decode_check("tenant_rls", "key-tenant-a", Some("tenant_a"));
}
