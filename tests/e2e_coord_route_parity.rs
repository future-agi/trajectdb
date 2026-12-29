//! Coordinator REST route parity across static and Multi-Raft clusters:
//! GET /api/v1/query, GET /ping (main + --health-bind), blobs, media/image, media/<hash>,
//! media/tracks/<id>/chunks+slice, dictionaries/<name>/rows, datasets, robotics/plans,
//! and route-parity audit against documented endpoints.

use super::cluster_http_common::*;

use std::process::{Command, Stdio};
use std::time::Duration;
use trajectdb::codec::json;

fn b64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 63) as usize] as char);
        out.push(TABLE[((n >> 12) & 63) as usize] as char);
        out.push(if chunk.len() > 1 { TABLE[((n >> 6) & 63) as usize] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[(n & 63) as usize] as char } else { '=' });
    }
    out
}

fn spawn_coord_with_health(
    shards: &[String],
    health_addr: &str,
    extra: &[&str],
) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let spec = shards
        .iter()
        .enumerate()
        .map(|(i, a)| format!("{i}=http://{a}"))
        .collect::<Vec<_>>()
        .join(",");
    let mut args: Vec<String> = vec![
        "coordinator".into(),
        "--bind".into(),
        addr.clone(),
        "--health-bind".into(),
        health_addr.into(),
        "--shards".into(),
        spec,
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coordinator");
    wait_ready(&addr, Duration::from_secs(30));
    (ChildGuard(child), addr)
}

#[test]
fn static_cluster_route_parity_and_end_to_end() {
    let dir = make_temp_dir("tdb_static");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let health1 = format!("127.0.0.1:{}", free_port());
    let health2 = format!("127.0.0.1:{}", free_port());
    let (_c1, coord1) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health1, &[]);
    let (_c2, coord2) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health2, &[]);

    // 1. GET /api/v1/query matches POST, and INSERT on GET is rejected.
    let (st_post, body_post) =
        http_request(&coord1, "POST", "/api/v1/query", r#"{"query":"SELECT 1"}"#);
    assert_eq!(st_post, 200, "POST query failed: {body_post}");
    let (st_get, body_get) =
        http_request(&coord1, "GET", "/api/v1/query?query=SELECT%201", "");
    assert_eq!(st_get, 200, "GET query failed: {body_get}");
    assert_eq!(query_rows(&body_get), query_rows(&body_post));

    let (st_ins, body_ins) = http_request(
        &coord1,
        "GET",
        "/api/v1/query?query=INSERT%20INTO%20spans%20(trace_id,span_id,name)%20VALUES%20('00000000000000000000000000000001','0000000000000001','bad')",
        "",
    );
    assert!(
        st_ins == 403 || st_ins == 405,
        "GET INSERT must be rejected 403/405, got {st_ins}: {body_ins}"
    );
    let (_, cnt_body) = http_request(
        &coord1,
        "POST",
        "/api/v1/query",
        r#"{"query":"SELECT count() AS c FROM spans"}"#,
    );
    assert_eq!(query_rows(&cnt_body), vec![vec!["0".to_string()]]);

    // 2. GET /ping on both main listener and --health-bind returns 200 Ok.\n.
    for addr in [&coord1, &health1] {
        let (st, _, bytes) = http_raw(addr, "GET", "/ping", &[], &[]);
        assert_eq!(st, 200, "GET /ping on {addr} failed");
        assert_eq!(String::from_utf8_lossy(&bytes), "Ok.\n");
    }

    // 3. Blobs, lossless image, media asset round-trip from both coordinators.
    let raw_blob = b"hello-fastcdc-blob-tdb";
    let blob_req = format!(r#"{{"data_b64":"{}"}}"#, b64_encode(raw_blob));
    let (st, resp) = http_request(&coord1, "POST", "/api/v1/blobs", &blob_req);
    assert!((200..300).contains(&st), "POST /api/v1/blobs: {st} {resp}");
    let blob_doc = json::parse(&resp).unwrap();
    let blob_hash = blob_doc
        .get("blob_hash")
        .or_else(|| blob_doc.get("hash"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing blob_hash in {resp}"))
        .to_string();
    for c in [&coord1, &coord2] {
        let (st_r, _, bytes_r) = http_raw(
            c,
            "GET",
            &format!("/api/v1/blobs/{blob_hash}?raw=1"),
            &[],
            &[],
        );
        assert_eq!(st_r, 200, "GET blob raw on {c}");
        assert_eq!(bytes_r, raw_blob);
    }

    let img_req = format!(
        r#"{{"width":2,"height":1,"pixel_format":"rgb8","pixels_b64":"{}"}}"#,
        b64_encode(&[10, 20, 30, 40, 50, 60])
    );
    let (st, resp) = http_request(&coord1, "POST", "/api/v1/media/image", &img_req);
    assert!((200..300).contains(&st), "POST /api/v1/media/image: {st} {resp}");
    let img_doc = json::parse(&resp).unwrap();
    let img_hash = img_doc
        .get("media_hash")
        .or_else(|| img_doc.get("hash"))
        .or_else(|| img_doc.get("blake3_hex"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing image hash in {resp}"))
        .to_string();
    for c in [&coord1, &coord2] {
        let (st_r, _, bytes_r) =
            http_raw(c, "GET", &format!("/api/v1/media/image/{img_hash}"), &[], &[]);
        let img_body = String::from_utf8_lossy(&bytes_r).into_owned();
        assert_eq!(st_r, 200, "GET media/image on {c}: {img_body}");
        // The read must return the stored pixels bit-exactly, not just a 200.
        let img_back = json::parse(&img_body).unwrap();
        assert_eq!(
            img_back.get("pixels_b64").and_then(|v| v.as_str()),
            Some(b64_encode(&[10, 20, 30, 40, 50, 60]).as_str()),
            "media/image pixels differ on {c}: {img_body}"
        );
        assert_eq!(img_back.get("width").and_then(|v| v.as_u64()), Some(2));
        assert_eq!(img_back.get("height").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(
            img_back.get("pixel_format").and_then(|v| v.as_str()),
            Some("rgb8"),
            "media/image pixel format on {c}: {img_body}"
        );
    }

    let media_req = format!(
        r#"{{"trace_id":"0123456789abcdef0123456789abcdef","modality":"audio","mime_type":"audio/wav","data_base64":"{}"}}"#,
        b64_encode(b"RIFFWAVE")
    );
    let (st, resp) = http_request(&coord1, "POST", "/api/v1/media", &media_req);
    assert!((200..300).contains(&st), "POST /api/v1/media: {st} {resp}");
    let media_doc = json::parse(&resp).unwrap();
    let media_hash = media_doc
        .get("blob_hash")
        .or_else(|| media_doc.get("media_hash"))
        .or_else(|| media_doc.get("hash"))
        .or_else(|| media_doc.get("blake3_hex"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing media hash in {resp}"))
        .to_string();
    for c in [&coord1, &coord2] {
        let (st_r, _, bytes_r) =
            http_raw(c, "GET", &format!("/api/v1/media/{media_hash}"), &[], &[]);
        assert_eq!(st_r, 200, "GET media on {c}");
        assert_eq!(bytes_r, b"RIFFWAVE");
    }

    // 4. Media track create + 2 chunk appends + slice.
    let track_req = r#"{"trace_id":"0123456789abcdef0123456789abcdef","track_id":"trk_tdb","modality":"audio","codec":"pcm16","sample_rate_hz":16000}"#;
    let (st, resp) = http_request(&coord1, "POST", "/api/v1/media/tracks", track_req);
    assert!((200..300).contains(&st), "POST track: {st} {resp}");
    for (idx, (s, e)) in [(0, 100), (100, 200)].iter().enumerate() {
        let chunk_req = format!(
            r#"{{"start_ms":{s},"end_ms":{e},"data_b64":"{}"}}"#,
            b64_encode(&[idx as u8; 16])
        );
        let (st, resp) = http_request(
            &coord1,
            "POST",
            "/api/v1/media/tracks/trk_tdb/chunks",
            &chunk_req,
        );
        assert!((200..300).contains(&st), "POST chunk {idx}: {st} {resp}");
    }
    let (st, slice_resp) = http_request(
        &coord1,
        "GET",
        "/api/v1/media/tracks/trk_tdb/slice?start_ms=0&end_ms=500&format=json",
        "",
    );
    assert_eq!(st, 200, "GET slice: {slice_resp}");
    let chunks = json::parse(&slice_resp)
        .unwrap()
        .get("chunks")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    assert_eq!(chunks, 2, "expected 2 chunks in slice: {slice_resp}");

    // 5. Dictionary upsert across keys -> dictGet works across coordinator.
    let (st, resp) = http_request(
        &coord1,
        "POST",
        "/api/v1/query",
        r#"{"query":"CREATE DICTIONARY tdb_dict (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())"}"#,
    );
    assert_eq!(st, 200, "CREATE DICTIONARY: {resp}");
    let dict_req = r#"{"rows":[{"key":"k_alpha","value":"v_alpha"},{"key":"k_beta","value":"v_beta"}]}"#;
    let (st, resp) = http_request(&coord1, "POST", "/api/v1/dictionaries/tdb_dict/rows", dict_req);
    assert!((200..300).contains(&st), "POST dict rows: {st} {resp}");
    let (st, resp) = http_request(
        &coord1,
        "POST",
        "/api/v1/query",
        r#"{"query":"SELECT dictGet('tdb_dict', 'value', 'k_alpha') AS a, dictGet('tdb_dict', 'value', 'k_beta') AS b"}"#,
    );
    assert_eq!(st, 200, "dictGet query: {resp}");
    assert_eq!(
        query_rows(&resp),
        vec![vec!["v_alpha".to_string(), "v_beta".to_string()]]
    );

    // 6. Datasets + robotics plans.
    let (st, resp) = http_request(
        &coord1,
        "POST",
        "/api/v1/datasets",
        r#"{"name":"ds_tdb","trace_ids":["0123456789abcdef0123456789abcdef"]}"#,
    );
    assert!((200..300).contains(&st), "POST /api/v1/datasets: {st} {resp}");
    let (st, resp) = http_request(&coord1, "GET", "/api/v1/datasets/ds_tdb", "");
    assert_eq!(st, 200, "GET /api/v1/datasets/ds_tdb: {resp}");
    assert!(resp.contains("ds_tdb"), "missing dataset name: {resp}");
    let (st, resp) = http_request(&coord1, "GET", "/api/v1/datasets/ds_tdb?user=alice", "");
    assert_eq!(st, 200, "GET /api/v1/datasets/ds_tdb?user=alice failed: {resp}");

    let (st, resp) = http_request(
        &coord1,
        "POST",
        "/api/v1/robotics/plans",
        r#"{"trace_id":"0123456789abcdef0123456789abcdef","plan_id":"plan_1","steps":["pick","place"]}"#,
    );
    assert!((200..300).contains(&st), "POST /api/v1/robotics/plans: {st} {resp}");

    // 7. Route-parity audit: none of the documented routes may return "coordinator route not found".
    let documented: [(&str, &str, &str); 20] = [
        ("GET", "/ping", ""),
        ("GET", "/healthz", ""),
        ("GET", "/readyz", ""),
        ("GET", "/api/v1/query?query=SELECT%201", ""),
        ("POST", "/api/v1/query", r#"{"query":"SELECT 1"}"#),
        ("POST", "/api/v1/blobs", "{}"),
        ("GET", "/api/v1/blobs/0000", ""),
        ("POST", "/api/v1/media/image", "{}"),
        ("GET", "/api/v1/media/image/0000", ""),
        ("POST", "/api/v1/media", "{}"),
        ("GET", "/api/v1/media/0000", ""),
        ("GET", "/api/v1/media/tracks", ""),
        ("POST", "/api/v1/media/tracks/x/chunks", "{}"),
        ("GET", "/api/v1/media/tracks/x/slice", ""),
        ("POST", "/api/v1/dictionaries/d/rows", "{}"),
        ("POST", "/api/v1/robotics/plans", "{}"),
        ("POST", "/api/v1/datasets", "{}"),
        ("GET", "/api/v1/datasets/x", ""),
        ("POST", "/api/v1/experiments", "{}"),
        ("GET", "/api/v1/experiments/pareto", ""),
    ];
    for (method, path, body) in documented {
        let (st, resp) = http_request(&coord1, method, path, body);
        assert!(
            !resp.contains("coordinator route not found"),
            "route {method} {path} returned coordinator 404: {st} {resp}"
        );
    }

    // 8. Positive controls: unknown route still returns 404, /healthz & /readyz & /api/v1/traces/<id>.
    let (st, resp) = http_request(&coord1, "GET", "/api/v1/no-such-route", "");
    assert_eq!(st, 404, "expected 404 for unknown route: {resp}");
    assert!(resp.contains("coordinator route not found"));
    let (st, _) = http_request(&health1, "GET", "/healthz", "");
    assert_eq!(st, 200);
    let (st, _) = http_request(&health1, "GET", "/readyz", "");
    assert_eq!(st, 200);
    let (st, resp) = http_request(
        &coord1,
        "GET",
        "/api/v1/traces/0123456789abcdef0123456789abcdef",
        "",
    );
    assert!(!resp.contains("coordinator route not found"), "traces/<id>: {st} {resp}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn multiraft_cluster_replicates_new_routes_to_all_replicas() {
    let dir = make_temp_dir("tdb_mr");
    let http0 = format!("127.0.0.1:{}", free_port());
    let http1 = format!("127.0.0.1:{}", free_port());
    let raft0 = format!("127.0.0.1:{}", free_port());
    let raft1 = format!("127.0.0.1:{}", free_port());
    let peers = format!("1={raft0},2={raft1}");
    let bin = env!("CARGO_BIN_EXE_trajectdb");

    let _n0 = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--bind",
                &http0,
                "--data",
                dir.join("r0").to_str().unwrap(),
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                "1",
                "--multi-raft-bind",
                &raft0,
                "--multi-raft-peers",
                &peers,
                "--multi-raft-heartbeat-ms",
                "50",
                "--multi-raft-election-timeout-ms",
                "180",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr node 1"),
    );
    let _n1 = ChildGuard(
        Command::new(bin)
            .args([
                "serve",
                "--bind",
                &http1,
                "--data",
                dir.join("r1").to_str().unwrap(),
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                "2",
                "--multi-raft-bind",
                &raft1,
                "--multi-raft-peers",
                &peers,
                "--multi-raft-heartbeat-ms",
                "50",
                "--multi-raft-election-timeout-ms",
                "180",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr node 2"),
    );
    wait_ready(&http0, Duration::from_secs(30));
    wait_ready(&http1, Duration::from_secs(30));

    let coord_addr = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{http0}|{raft0}+2@http://{http1}|{raft1}");
    let _coord = ChildGuard(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord_addr,
                "--multi-raft-shards",
                &mr_spec,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn mr coordinator"),
    );
    wait_ready(&coord_addr, Duration::from_secs(30));

    // Retry briefly until Raft leader is elected for shard 0.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut blob_hash = String::new();
    let blob_req = format!(r#"{{"data_b64":"{}"}}"#, b64_encode(b"mr-blob-tdb"));
    while std::time::Instant::now() < deadline {
        let (st, resp) = http_request(&coord_addr, "POST", "/api/v1/blobs", &blob_req);
        if (200..300).contains(&st) {
            let doc = json::parse(&resp).unwrap();
            blob_hash = doc
                .get("blob_hash")
                .or_else(|| doc.get("hash"))
                .and_then(|v| v.as_str())
                .unwrap()
                .to_string();
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert!(!blob_hash.is_empty(), "Multi-Raft POST /api/v1/blobs never succeeded");

    let (st, resp) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/datasets",
        r#"{"name":"mr_ds","trace_ids":["0123456789abcdef0123456789abcdef"]}"#,
    );
    assert!((200..300).contains(&st), "MR POST datasets: {st} {resp}");

    // Acceptance check 7 also covers lossless images and track chunks: each must reach every
    // replica of the group through the quorum, not one replica.
    let mr_pixels = [7u8, 8, 9, 10, 11, 12];
    let img_req = format!(
        r#"{{"width":2,"height":1,"pixel_format":"rgb8","pixels_b64":"{}"}}"#,
        b64_encode(&mr_pixels)
    );
    let (st, resp) = http_request(&coord_addr, "POST", "/api/v1/media/image", &img_req);
    assert!((200..300).contains(&st), "MR POST media/image: {st} {resp}");
    let img_doc = json::parse(&resp).unwrap();
    let mr_img_hash = img_doc
        .get("media_hash")
        .or_else(|| img_doc.get("hash"))
        .or_else(|| img_doc.get("blake3_hex"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing image hash in {resp}"))
        .to_string();
    let (st, resp) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/media/tracks",
        r#"{"trace_id":"0123456789abcdef0123456789abcdef","track_id":"trk_mr_tdb","modality":"audio","codec":"pcm16","sample_rate_hz":16000}"#,
    );
    assert!((200..300).contains(&st), "MR POST track: {st} {resp}");
    for (idx, (s, e)) in [(0, 100), (100, 200)].iter().enumerate() {
        let chunk_req = format!(
            r#"{{"start_ms":{s},"end_ms":{e},"data_b64":"{}"}}"#,
            b64_encode(&[idx as u8 + 1; 16])
        );
        let (st, resp) = http_request(
            &coord_addr,
            "POST",
            "/api/v1/media/tracks/trk_mr_tdb/chunks",
            &chunk_req,
        );
        assert!((200..300).contains(&st), "MR POST chunk {idx}: {st} {resp}");
    }

    // The media asset, the dictionary rows and the robotics plan of checks 3, 5 and 6 must
    // reach every replica too.
    let media_req = format!(
        r#"{{"trace_id":"0123456789abcdef0123456789abcdef","modality":"audio","mime_type":"audio/wav","data_base64":"{}"}}"#,
        b64_encode(b"MR-RIFFWAVE")
    );
    let (st, resp) = http_request(&coord_addr, "POST", "/api/v1/media", &media_req);
    assert!((200..300).contains(&st), "MR POST /api/v1/media: {st} {resp}");
    let media_doc = json::parse(&resp).unwrap();
    let mr_media_hash = media_doc
        .get("blob_hash")
        .or_else(|| media_doc.get("media_hash"))
        .or_else(|| media_doc.get("hash"))
        .or_else(|| media_doc.get("blake3_hex"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("missing media hash in {resp}"))
        .to_string();
    let (st, resp) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/query",
        r#"{"query":"CREATE DICTIONARY tdb_mr_dict (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())"}"#,
    );
    assert_eq!(st, 200, "MR CREATE DICTIONARY: {resp}");
    let (st, resp) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/dictionaries/tdb_mr_dict/rows",
        r#"{"rows":[{"key":"k_alpha","value":"v_alpha"},{"key":"k_beta","value":"v_beta"}]}"#,
    );
    assert!((200..300).contains(&st), "MR POST dict rows: {st} {resp}");
    let (st, resp) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/robotics/plans",
        r#"{"trace_id":"0123456789abcdef0123456789abcdef","plan_id":"plan_mr_tdb","steps":["pick","place"]}"#,
    );
    assert!((200..300).contains(&st), "MR POST /api/v1/robotics/plans: {st} {resp}");
    let dict_sql = r#"{"query":"SELECT dictGet('tdb_mr_dict', 'value', 'k_alpha') AS a, dictGet('tdb_mr_dict', 'value', 'k_beta') AS b"}"#;
    let plan_sql = r#"{"query":"SELECT count() AS c FROM plans WHERE plan_id = 'plan_mr_tdb'"}"#;
    let want_dict = vec![vec!["v_alpha".to_string(), "v_beta".to_string()]];
    let want_plan = vec![vec!["1".to_string()]];

    // Multi-Raft acknowledges once the leader has applied the entry; followers apply it
    // asynchronously (docs/interfaces/http-rest-api.md:531). Poll each replica until both
    // entries are visible. Only 404 (not applied yet) is retried; any other status fails at once.
    let repl_deadline = std::time::Instant::now() + Duration::from_secs(15);
    for rep_addr in [&http0, &http1] {
        let (st_b, bytes_b, st_d, body_d) = loop {
            let (st_b, _, bytes_b) = http_raw(
                rep_addr,
                "GET",
                &format!("/api/v1/blobs/{blob_hash}?raw=1"),
                &[],
                &[],
            );
            let (st_d, body_d) = http_request(rep_addr, "GET", "/api/v1/datasets/mr_ds", "");
            let pending = st_b == 404 || st_d == 404;
            if !pending || std::time::Instant::now() >= repl_deadline {
                break (st_b, bytes_b, st_d, body_d);
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(st_b, 200, "replica {rep_addr} missing blob");
        assert_eq!(bytes_b, b"mr-blob-tdb");
        assert_eq!(st_d, 200, "replica {rep_addr} missing dataset: {body_d}");
        assert!(body_d.contains("mr_ds"), "replica {rep_addr} returned wrong dataset: {body_d}");

        // Image and the track's two chunks: poll until applied (404 or fewer chunks means the
        // follower has not applied the entry yet), then require exact content.
        let (st_i, body_i, slice_chunks, body_s) = loop {
            let (st_i, body_i) =
                http_request(rep_addr, "GET", &format!("/api/v1/media/image/{mr_img_hash}"), "");
            let (st_s, body_s) = http_request(
                rep_addr,
                "GET",
                "/api/v1/media/tracks/trk_mr_tdb/slice?start_ms=0&end_ms=500&format=json",
                "",
            );
            let slice_chunks = if st_s == 200 {
                json::parse(&body_s)
                    .ok()
                    .and_then(|v| v.get("chunks").and_then(|c| c.as_array()).map(|a| a.len()))
                    .unwrap_or(0)
            } else {
                0
            };
            let pending = st_i == 404 || st_s == 404 || (st_s == 200 && slice_chunks < 2);
            if !pending || std::time::Instant::now() >= repl_deadline {
                break (st_i, body_i, slice_chunks, body_s);
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(st_i, 200, "replica {rep_addr} missing image: {body_i}");
        assert_eq!(
            json::parse(&body_i)
                .unwrap()
                .get("pixels_b64")
                .and_then(|v| v.as_str()),
            Some(b64_encode(&mr_pixels).as_str()),
            "replica {rep_addr} image pixels differ: {body_i}"
        );
        assert_eq!(
            slice_chunks, 2,
            "replica {rep_addr} must hold both chunks of the track: {body_s}"
        );

        // Media asset bytes, both dictionary rows through dictGet, and the plan: poll until the
        // follower has applied them, then require exact content.
        let (st_m, bytes_m, dict_rows, body_q, plan_rows, body_p) = loop {
            let (st_m, _, bytes_m) =
                http_raw(rep_addr, "GET", &format!("/api/v1/media/{mr_media_hash}"), &[], &[]);
            let (st_q, body_q) = http_request(rep_addr, "POST", "/api/v1/query", dict_sql);
            let dict_rows = if st_q == 200 { query_rows(&body_q) } else { Vec::new() };
            let (st_p, body_p) = http_request(rep_addr, "POST", "/api/v1/query", plan_sql);
            let plan_rows = if st_p == 200 { query_rows(&body_p) } else { Vec::new() };
            let applied = st_m == 200 && dict_rows == want_dict && plan_rows == want_plan;
            if applied || std::time::Instant::now() >= repl_deadline {
                break (st_m, bytes_m, dict_rows, body_q, plan_rows, body_p);
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(st_m, 200, "replica {rep_addr} missing media asset");
        assert_eq!(bytes_m, b"MR-RIFFWAVE", "replica {rep_addr} media asset bytes differ");
        assert_eq!(
            dict_rows, want_dict,
            "replica {rep_addr} must hold both dictionary rows: {body_q}"
        );
        assert_eq!(
            plan_rows, want_plan,
            "replica {rep_addr} must hold the robotics plan: {body_p}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

fn media_track_count(addr: &str) -> usize {
    let (st, resp) = http_request(addr, "GET", "/api/v1/media/tracks", "");
    assert_eq!(st, 200, "GET /api/v1/media/tracks on {addr}: {resp}");
    json::parse(&resp)
        .unwrap()
        .as_array()
        .map(|a| a.len())
        .unwrap_or_else(|| panic!("GET /api/v1/media/tracks on {addr} is not an array: {resp}"))
}

/// list reads gather every shard instead of shard 0, and dataset promote runs on the
/// shard that owns the dataset name, so GET by name sees the promoted version.
#[test]
fn list_reads_gather_all_shards_and_promote_follows_dataset_name() {
    let dir = make_temp_dir("tdb_lists");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health, &[]);

    // Tracks are written keyed by trace ID, so distinct trace IDs spread over both shards.
    let n = 16usize;
    for i in 1..=n {
        let tid = format!("{:032x}", (i as u128) * 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef_u128);
        let body = format!(
            r#"{{"trace_id":"{tid}","track_id":"trk_list_{i}","modality":"audio","codec":"pcm16","sample_rate_hz":16000}}"#
        );
        let (st, resp) = http_request(&coord, "POST", "/api/v1/media/tracks", &body);
        assert!((200..300).contains(&st), "POST track {i}: {st} {resp}");
    }
    let on0 = media_track_count(&a0);
    let on1 = media_track_count(&a1);
    assert_eq!(on0 + on1, n, "every track must be stored on exactly one shard");
    assert!(
        on0 > 0 && on1 > 0,
        "fixture must spread tracks over both shards: {on0}/{on1}"
    );
    assert_eq!(
        media_track_count(&coord),
        n,
        "the coordinator must list the tracks of every shard"
    );

    // Promote real traces: each trace ID promoted below gets a span through the coordinator
    // first, so no promotion names a trace that no shard holds.
    let mut promoted = vec!["0123456789abcdef0123456789abcdef".to_string()];
    promoted.extend((0..8u64).map(|i| format!("{:032x}", 0x7000 + i)));
    let span_rows = promoted
        .iter()
        .enumerate()
        .map(|(k, tid)| {
            format!(
                r#"{{"trace_id":"{tid}","span_id":"{:016x}","name":"tdb_promote_{k}","kind":"llm"}}"#,
                0x3340 + k
            )
        })
        .collect::<Vec<_>>()
        .join(",");
    let (st, resp) = http_request(
        &coord,
        "POST",
        "/api/v1/spans/batch",
        &format!(r#"{{"spans":[{span_rows}]}}"#),
    );
    assert!((200..300).contains(&st), "ingest the traces to promote: {st} {resp}");
    let (st, resp) = http_request(
        &coord,
        "POST",
        "/api/v1/query",
        r#"{"query":"SELECT count() AS c FROM spans"}"#,
    );
    assert_eq!(st, 200, "count the traces to promote: {resp}");
    assert_eq!(
        query_rows(&resp),
        vec![vec![promoted.len().to_string()]],
        "every trace to promote must be stored before the promotions"
    );

    // Several names so that some are owned by a shard other than the first one.
    for i in 0..8 {
        let name = format!("ds_promote_{i}");
        let (st, resp) = http_request(
            &coord,
            "POST",
            "/api/v1/datasets",
            &format!(r#"{{"name":"{name}","items":[]}}"#),
        );
        assert!((200..300).contains(&st), "create {name}: {st} {resp}");
        let (st, resp) = http_request(
            &coord,
            "POST",
            "/api/v1/datasets/promote",
            &format!(r#"{{"name":"{name}","trace_ids":["0123456789abcdef0123456789abcdef"]}}"#),
        );
        assert!((200..300).contains(&st), "promote {name}: {st} {resp}");
        let (st, resp) = http_request(&coord, "GET", &format!("/api/v1/datasets/{name}"), "");
        assert_eq!(st, 200, "GET dataset {name}: {resp}");
        let doc = json::parse(&resp).unwrap();
        assert_eq!(
            doc.get("version").and_then(|v| v.as_u64()),
            Some(2),
            "{name}: promote must extend the version created by POST /api/v1/datasets: {resp}"
        );
        assert_eq!(
            doc.get("item_count").and_then(|v| v.as_u64()),
            Some(1),
            "{name}: the promoted trace must be in the latest version: {resp}"
        );
    }

    // The shard handler reads only `name` and promotes a body without it into `golden`. A body
    // that names its target only as `dataset_name` must therefore be routed by `golden` too:
    // routing it by `dataset_name` would grow a `golden` dataset on whichever shard owns that
    // alias, and `GET /api/v1/datasets/golden` would miss most versions. Eight aliases make it
    // near certain that some are owned by the other shard.
    let mut golden_version = 0u64;
    for i in 0..8u64 {
        let alias = format!("ds_alias_{i}");
        let (st, resp) = http_request(
            &coord,
            "POST",
            "/api/v1/datasets/promote",
            &format!(
                r#"{{"dataset_name":"{alias}","trace_ids":["{:032x}"]}}"#,
                0x7000 + i
            ),
        );
        assert!((200..300).contains(&st), "promote via dataset_name {alias}: {st} {resp}");
        let (st, resp) = http_request(&coord, "GET", "/api/v1/datasets/golden", "");
        assert_eq!(st, 200, "GET golden after promoting {alias}: {resp}");
        let doc = json::parse(&resp).unwrap();
        let version = doc.get("version").and_then(|v| v.as_u64()).unwrap_or(0);
        assert_eq!(
            version,
            golden_version + 1,
            "{alias}: every dataset_name-only promotion must extend the one `golden` dataset \
             the coordinator reads: {resp}"
        );
        assert_eq!(
            doc.get("item_count").and_then(|v| v.as_u64()),
            Some(i + 1),
            "{alias}: `golden` must hold every promoted trace: {resp}"
        );
        golden_version = version;
        let (st, resp) = http_request(&coord, "GET", &format!("/api/v1/datasets/{alias}"), "");
        assert_eq!(
            st, 404,
            "{alias}: the shard never creates a dataset named by `dataset_name`: {resp}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coord_promote_resolves_cross_shard_spans_and_fails_closed() {
    let dir = make_temp_dir("coord_promote_spans");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health, &[]);

    let mut trace_on_0: Option<(String, String, String, String)> = None;
    let mut trace_on_1: Option<String> = None;
    for i in 1..=24u128 {
        let tid = format!("{:032x}", i * 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef_u128);
        let sid = format!("{:016x}", 0x5500 + i);
        let agent = format!("agent_{i}");
        let model = format!("model_{i}");
        let body = format!(
            r#"{{"spans":[{{"trace_id":"{tid}","span_id":"{sid}","name":"step","kind":"llm","agent_name":"{agent}","model":"{model}"}}]}}"#
        );
        let (st, resp) = http_request(&coord, "POST", "/api/v1/spans/batch", &body);
        assert!((200..300).contains(&st), "ingest trace {i}: {st} {resp}");
        let (st0, _) = http_request(&a0, "GET", &format!("/api/v1/traces/{tid}"), "");
        let (st1, _) = http_request(&a1, "GET", &format!("/api/v1/traces/{tid}"), "");
        if st0 == 200 && st1 == 404 && trace_on_0.is_none() {
            trace_on_0 = Some((tid, sid, agent, model));
        } else if st1 == 200 && st0 == 404 && trace_on_1.is_none() {
            trace_on_1 = Some(tid);
        }
        if trace_on_0.is_some() && trace_on_1.is_some() {
            break;
        }
    }
    let (t0, s0_id, agent0, model0) = trace_on_0.expect("fixture must place a trace on shard 0");
    let t1 = trace_on_1.expect("fixture must place a trace on shard 1");

    // Pick a dataset name owned by shard 1 so promoting `t0` crosses shards.
    let mut ds_on_1: Option<String> = None;
    for k in 0..32u32 {
        let name = format!("ds_cross_{k}");
        let (st, resp) = http_request(
            &coord,
            "POST",
            "/api/v1/datasets",
            &format!(r#"{{"name":"{name}","items":[]}}"#),
        );
        assert!((200..300).contains(&st), "create {name}: {st} {resp}");
        let (st1, _) = http_request(&a1, "GET", &format!("/api/v1/datasets/{name}"), "");
        let (st0, _) = http_request(&a0, "GET", &format!("/api/v1/datasets/{name}"), "");
        if st1 == 200 && st0 == 404 {
            ds_on_1 = Some(name);
            break;
        }
    }
    let ds_on_1 = ds_on_1.expect("fixture must place a dataset on shard 1");

    let (st, resp) = http_request(
        &coord,
        "POST",
        "/api/v1/datasets/promote",
        &format!(r#"{{"name":"{ds_on_1}","description":"cross shard","trace_ids":["{t0}"]}}"#),
    );
    assert_eq!(st, 201, "cross-shard promote must succeed: {resp}");
    let promoted = json::parse(&resp).unwrap();
    let check_complete = |doc: &json::JsonValue| {
        assert_eq!(doc.get("version").and_then(|v| v.as_u64()), Some(2));
        assert_eq!(doc.get("parent_version").and_then(|v| v.as_u64()), Some(1));
        assert_eq!(doc.get("item_count").and_then(|v| v.as_u64()), Some(1));
        let item = &doc
            .get("items")
            .and_then(|v| v.as_array())
            .expect("items array")[0];
        assert_eq!(
            item.get("source_trace_id").and_then(|v| v.as_str()),
            Some(t0.as_str())
        );
        assert_eq!(
            item.get("source_span_id").and_then(|v| v.as_str()),
            Some(s0_id.as_str()),
            "cross-shard promote must populate source_span_id: {doc:?}"
        );
        let meta = item.get("metadata").expect("promoted metadata");
        assert_eq!(
            meta.get("agent_name").and_then(|v| v.as_str()),
            Some(agent0.as_str())
        );
        assert_eq!(
            meta.get("model").and_then(|v| v.as_str()),
            Some(model0.as_str())
        );
        let tags = item
            .get("tags")
            .and_then(|v| v.as_array())
            .expect("tags array");
        assert_eq!(tags.len(), 1);
        assert_eq!(tags[0].as_str(), Some("promoted_from_prod"));
    };
    check_complete(&promoted);

    let (st, get_resp) = http_request(&coord, "GET", &format!("/api/v1/datasets/{ds_on_1}"), "");
    assert_eq!(st, 200, "GET promoted dataset: {get_resp}");
    check_complete(&json::parse(&get_resp).unwrap());

    // Re-promoting the same trace must stay deduplicated.
    let (st, dup_resp) = http_request(
        &coord,
        "POST",
        "/api/v1/datasets/promote",
        &format!(r#"{{"name":"{ds_on_1}","trace_ids":["{t0}"]}}"#),
    );
    assert_eq!(st, 201, "re-promote same trace: {dup_resp}");
    let dup_doc = json::parse(&dup_resp).unwrap();
    assert_eq!(dup_doc.get("version").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(dup_doc.get("item_count").and_then(|v| v.as_u64()), Some(1));

    // A missing trace alone must fail closed without creating the dataset.
    let missing_tid = "ffffffffffffffffffffffffffffffff";
    let (st, miss_resp) = http_request(
        &coord,
        "POST",
        "/api/v1/datasets/promote",
        &format!(r#"{{"name":"ds_missing_only","trace_ids":["{missing_tid}"]}}"#),
    );
    assert_eq!(
        st, 404,
        "promoting a missing trace must fail closed with 404: {miss_resp}"
    );
    let (st, _) = http_request(&coord, "GET", "/api/v1/datasets/ds_missing_only", "");
    assert_eq!(st, 404, "failed promote must not create dataset");

    // Mixing a real trace with a missing trace must fail closed without mutating the dataset.
    let (st, partial_resp) = http_request(
        &coord,
        "POST",
        "/api/v1/datasets/promote",
        &format!(r#"{{"name":"{ds_on_1}","trace_ids":["{t1}","{missing_tid}"]}}"#),
    );
    assert_eq!(
        st, 404,
        "promoting a batch with a missing trace must fail closed: {partial_resp}"
    );
    let (st, unchanged_resp) =
        http_request(&coord, "GET", &format!("/api/v1/datasets/{ds_on_1}"), "");
    assert_eq!(st, 200, "GET unchanged dataset: {unchanged_resp}");
    let unchanged = json::parse(&unchanged_resp).unwrap();
    assert_eq!(unchanged.get("version").and_then(|v| v.as_u64()), Some(3));
    assert_eq!(unchanged.get("item_count").and_then(|v| v.as_u64()), Some(1));

    let _ = std::fs::remove_dir_all(&dir);
}

/// Every `(method, path)` row of the generated route index in
/// docs/interfaces/http-rest-api.md (between the `routes:start` and `routes:end` markers).
/// Each `{...}` path parameter becomes `x`, and `/?query=…` becomes a tableless query.
fn documented_routes() -> Vec<(String, String)> {
    let doc_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("docs")
        .join("interfaces")
        .join("http-rest-api.md");
    let text = std::fs::read_to_string(&doc_path)
        .unwrap_or_else(|e| panic!("read {}: {e}", doc_path.display()));
    let start = text.find("<!-- routes:start -->").expect("routes:start marker");
    let end = text.find("<!-- routes:end -->").expect("routes:end marker");
    assert!(start < end, "route index markers out of order");
    let mut out = Vec::new();
    for line in text[start..end].lines() {
        // "| `GET` | `/path` | Access |" splits into ["", "`GET`", "`/path`", "Access", ""].
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        if cells.len() < 4 {
            continue;
        }
        let (Some(method), Some(path)) = (
            cells[1].strip_prefix('`').and_then(|s| s.strip_suffix('`')),
            cells[2].strip_prefix('`').and_then(|s| s.strip_suffix('`')),
        ) else {
            continue;
        };
        if !path.starts_with('/') {
            continue;
        }
        let mut concrete = String::with_capacity(path.len());
        let mut in_param = false;
        for ch in path.chars() {
            match ch {
                '{' => {
                    in_param = true;
                    concrete.push('x');
                }
                '}' => in_param = false,
                _ if in_param => {}
                _ => concrete.push(ch),
            }
        }
        if concrete.starts_with("/?query=") {
            concrete = "/?query=SELECT%201".to_string();
        }
        out.push((method.to_string(), concrete));
    }
    out
}

/// Acceptance check 8: walk the documented route index (not a hand-kept list) through a
/// 2-shard coordinator. No documented route may get the generic "coordinator route not found";
/// the shard-internal routes get their own documented refusal.
#[test]
fn every_documented_route_is_served_or_refused_with_a_reason() {
    let routes = documented_routes();
    assert!(
        routes.len() >= 150,
        "the route index parse found only {} routes; did the docs table format change?",
        routes.len()
    );
    for (m, p) in [
        ("GET", "/api/v1/query"),
        ("POST", "/api/v1/edge/sync"),
        ("POST", "/api/v1/internal/shard/prune_traces"),
        ("GET", "/api/v1/internal/shard/export_scores"),
        ("GET", "/v1/namespaces/x/tables/x"),
    ] {
        assert!(
            routes.iter().any(|(rm, rp)| rm == m && rp == p),
            "route index parse is missing {m} {p}"
        );
    }

    let dir = make_temp_dir("tdb_docs_walk");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(&[a0, a1], &health, &[]);

    // These responses stay open as event streams, so a plain request/response client cannot
    // read them to the end. Each is still routed: GET /api/v1/stream by its own arm, the others
    // by the alerts, training and replication prefixes.
    let streaming: [(&str, &str); 5] = [
        ("GET", "/api/v1/alerts/stream"),
        ("GET", "/api/v1/replication/wal"),
        ("GET", "/api/v1/stream"),
        ("GET", "/api/v1/training/grpo/stream"),
        ("POST", "/api/v1/training/grpo/stream"),
    ];
    let mut checked = 0usize;
    let mut internal = 0usize;
    for (method, path) in &routes {
        if streaming
            .iter()
            .any(|(m, p)| *m == method.as_str() && *p == path.as_str())
        {
            continue;
        }
        let body = if method == "POST" { "{}" } else { "" };
        let (st, resp) = http_request(&coord, method, path, body);
        assert!(
            !resp.contains("coordinator route not found"),
            "documented route {method} {path} got the generic coordinator 404: {st} {resp}"
        );
        if path.starts_with("/api/v1/internal/") {
            internal += 1;
            assert_eq!(st, 404, "{method} {path}: {resp}");
            assert!(
                resp.contains("is a shard-internal route"),
                "{method} {path} must be refused with its documented reason: {resp}"
            );
        }
        checked += 1;
    }
    // dremel/query, resolve-tables, export, export_scores (lossless rebalance score export),
    // import, prune_traces, rebalance_inventory (pre-cutover parity check), route_fence
    // (rebalance routing fence) and shuffle.
    assert_eq!(internal, 9, "the nine documented internal routes must be exercised");
    assert_eq!(
        checked + streaming.len(),
        routes.len(),
        "every documented route except the event streams must be sent"
    );

    // Control: an undocumented path keeps the generic 404.
    let (st, resp) = http_request(&coord, "GET", "/api/v1/no-such-route", "");
    assert_eq!(st, 404, "{resp}");
    assert!(resp.contains("coordinator route not found"), "{resp}");

    let _ = std::fs::remove_dir_all(&dir);
}

fn count_rows(addr: &str, sql: &str) -> u64 {
    let body = format!(r#"{{"query":"{sql}"}}"#);
    let (st, resp) = http_request(addr, "POST", "/api/v1/query", &body);
    assert_eq!(st, 200, "{sql} on {addr}: {resp}");
    query_rows(&resp)[0][0]
        .parse()
        .unwrap_or_else(|e| panic!("count on {addr} is not a number ({e}): {resp}"))
}

fn small_mcap_recording() -> Vec<u8> {
    use std::collections::BTreeMap;
    use trajectdb::ingest::mcap::{
        McapCompression, McapHeader, McapMessage, McapWriteOptions, McapWriter,
    };
    let mut writer = McapWriter::new(
        McapHeader {
            profile: "ros2_autonomy".into(),
            library: "trajectdb-route-class-test".into(),
        },
        McapWriteOptions {
            compression: McapCompression::Lz4,
            ..McapWriteOptions::default()
        },
    );
    let schema = writer.add_schema("telemetry_json", "jsonschema", b"{}").unwrap();
    let planner = writer
        .add_channel(schema, "/planner/state", "json", BTreeMap::new())
        .unwrap();
    let imu = writer
        .add_channel(schema, "/sensor/imu", "json", BTreeMap::new())
        .unwrap();
    let base = 1_700_000_000_000_000_000u64;
    for i in 0..5u64 {
        let ts = base + i * 100_000_000;
        writer
            .write_message(&McapMessage {
                channel_id: imu,
                sequence: i as u32,
                log_time: ts - 5_000_000,
                publish_time: ts - 5_000_000,
                data: br#"{"steering_torque_nm": 0.4}"#.to_vec(),
            })
            .unwrap();
        writer
            .write_message(&McapMessage {
                channel_id: planner,
                sequence: i as u32,
                log_time: ts,
                publish_time: ts,
                data: br#"{"ttc_sec": 6.5, "brake_g": 0.05, "human_disengagement": false}"#.to_vec(),
            })
            .unwrap();
    }
    writer.finish().unwrap()
}

/// Routing classes on a 2-shard coordinator. Before them, every write under these route
/// families was sent to every shard, so each shard stored its own copy; reads sent as POST went
/// through every shard and returned the first shard's partial answer.
/// - An edge push stores each span once, on the shard that owns its trace.
/// - An edge push with one bad item is refused before any shard stores part of it, and spans
///   without an ID are stored once when the push is sent twice.
/// - An edge chunk is stored once, and a manifest through the coordinator finds it.
/// - An MCAP upload is stored once, on the shard that owns the trace the coordinator chose.
/// - Analyses whose per-shard results cannot be combined answer 501 with the reason, and a
///   coordinator with one shard forwards them to it.
/// - A keyed route without its key is refused, and a node-local read returns one result per
///   shard.
#[test]
fn route_classes_store_each_item_once_and_refuse_unmergeable_reads() {
    use trajectdb::model::ids::Hash256;

    let dir = make_temp_dir("route_classes");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health, &[]);

    // 1. Edge push: 100 spans over distinct traces. The broadcast stored 200 rows on 2 shards.
    let n = 100u64;
    let spans: Vec<String> = (1..=n)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"edge_class_{i}","kind":"llm"}}"#,
                u128::from(i) * 0x9e37_79b9_7f4a_7c15_u128,
                i
            )
        })
        .collect();
    let push = format!(r#"{{"mode":"push","spans":[{}]}}"#, spans.join(","));
    let (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &push);
    assert_eq!(st, 200, "edge push: {resp}");
    assert_eq!(json_field_u64(&resp, "ingested_spans"), Some(n), "{resp}");
    let span_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'edge_class_%'";
    let (c0, c1) = (count_rows(&a0, span_sql), count_rows(&a1, span_sql));
    assert_eq!(c0 + c1, n, "each pushed span must be stored on exactly one shard: {c0}+{c1}");
    assert!(c0 > 0 && c1 > 0, "the fixture must spread spans over both shards: {c0}/{c1}");
    assert_eq!(count_rows(&coord, span_sql), n);

    // A push whose spans go to both shards but whose chunk does not match its hash is refused
    // with the single-node 400 before any shard stores a span. The same spans, which carry no
    // span ID, pushed twice without the bad chunk are stored once each.
    let unnamed_spans: Vec<String> = (1..=20u64)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{:032x}","name":"edge_refused_{i}","kind":"llm"}}"#,
                u128::from(i) * 0x7f4a_7c15_9e37_79b9_u128
            )
        })
        .collect();
    let bad_push = format!(
        r#"{{"mode":"push","spans":[{}],"chunks":[{{"hash":"{}","data_b64":"{}"}}]}}"#,
        unnamed_spans.join(","),
        Hash256::of(b"declared chunk bytes").to_hex(),
        b64_encode(b"different chunk bytes")
    );
    let (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &bad_push);
    assert_eq!(st, 400, "{resp}");
    assert!(resp.contains("BLAKE3 hash mismatch"), "{resp}");
    let unnamed_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'edge_refused_%'";
    assert_eq!(
        count_rows(&a0, unnamed_sql) + count_rows(&a1, unnamed_sql),
        0,
        "a refused push must store nothing on any shard"
    );
    let good_push = format!(r#"{{"mode":"push","spans":[{}]}}"#, unnamed_spans.join(","));
    for attempt in 0..2 {
        let (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &good_push);
        assert_eq!(st, 200, "push attempt {attempt}: {resp}");
    }
    let (u0, u1) = (count_rows(&a0, unnamed_sql), count_rows(&a1, unnamed_sql));
    assert_eq!(u0 + u1, 20, "a span without an ID pushed twice must be stored once: {u0}+{u1}");
    assert!(u0 > 0 && u1 > 0, "the fixture must spread spans over both shards: {u0}/{u1}");

    // 2. Edge chunk: stored on one shard, found by a manifest sent to the coordinator.
    let chunk = b"route-class-edge-chunk";
    let hash = Hash256::of(chunk).to_hex();
    let absent = Hash256::of(b"route-class-absent-chunk").to_hex();
    let push_chunk = format!(
        r#"{{"mode":"push","chunks":[{{"hash":"{hash}","data_b64":"{}"}}]}}"#,
        b64_encode(chunk)
    );
    let (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &push_chunk);
    assert_eq!(st, 200, "edge chunk push: {resp}");
    let stored = json_field_u64(&resp, "ingested_chunks").unwrap_or(0)
        + json_field_u64(&resp, "deduped_chunks").unwrap_or(0);
    assert_eq!(stored, 1, "{resp}");
    let holders = [&a0, &a1]
        .iter()
        .filter(|a| http_raw(a, "GET", &format!("/api/v1/media/{hash}"), &[], &[]).0 == 200)
        .count();
    assert_eq!(holders, 1, "the chunk must be stored on exactly one shard");
    let manifest = format!(r#"{{"mode":"manifest","chunk_hashes":["{hash}","{absent}"]}}"#);
    let (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &manifest);
    assert_eq!(st, 200, "edge manifest: {resp}");
    let doc = json::parse(&resp).unwrap();
    let list = |k: &str| -> Vec<String> {
        doc.get(k)
            .and_then(|v| v.as_array())
            .unwrap_or_else(|| panic!("manifest has no {k}: {resp}"))
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(list("present_chunk_hashes"), vec![hash.clone()], "{resp}");
    assert_eq!(list("missing_chunk_hashes"), vec![absent.clone()], "{resp}");

    // 3. MCAP: the shard creates one trace per upload, so the broadcast stored one episode per
    //    shard under different trace IDs. Now it is stored once, where its trace is routed.
    let (st, _, rep) = http_raw(
        &coord,
        "POST",
        "/api/v1/robotics/mcap?tenant=fleet_route_class&master_channel=/planner/state",
        &[("Content-Type", "application/octet-stream")],
        &small_mcap_recording(),
    );
    let rep = String::from_utf8_lossy(&rep).into_owned();
    assert_eq!(st, 201, "MCAP upload: {rep}");
    let trace_id = json::parse(&rep)
        .unwrap()
        .get("trace_id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("MCAP report has no trace_id: {rep}"))
        .to_string();
    let mcap_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'mcap_frame_%'";
    let (m0, m1) = (count_rows(&a0, mcap_sql), count_rows(&a1, mcap_sql));
    assert!(
        (m0 == 0) != (m1 == 0),
        "the MCAP episode must be stored on exactly one shard: {m0}/{m1}"
    );
    let (st, resp) = http_request(&coord, "GET", &format!("/api/v1/traces/{trace_id}"), "");
    assert_eq!(st, 200, "the episode trace must be found on its owning shard: {resp}");
    assert_eq!(
        json_field_u64(&resp, "span_count"),
        Some(m0 + m1),
        "the owning shard must hold every span of the episode: {resp}"
    );

    // 4. Analyses that cannot be combined from per-shard results are refused with a reason.
    for (path, body, reason) in [
        ("/api/v1/merkle/bm25", r#"{"query":"x"}"#, "term statistics"),
        ("/api/v1/analytics/drift", "{}", "needs every row in one place"),
        ("/api/v1/rl/rollout-forest", "{}", "prompt group"),
    ] {
        let (st, resp) = http_request(&coord, "POST", path, body);
        assert_eq!(st, 501, "{path}: {resp}");
        assert!(
            resp.contains("is not served by a coordinator with more than one shard")
                && resp.contains(reason),
            "{path} must be refused with its reason: {resp}"
        );
    }

    // 5. A keyed route without its key, and a node-local read answered by every shard.
    let (st, resp) = http_request(&coord, "POST", "/api/v1/compaction/analyze", "{}");
    assert_eq!(st, 400, "{resp}");
    assert!(resp.contains("missing required field 'trace_id'"), "{resp}");
    let (_, resp) = http_request(&coord, "GET", "/api/v1/alerts/history", "");
    let doc = json::parse(&resp).unwrap_or_else(|e| panic!("alert history ({e}): {resp}"));
    assert_eq!(
        doc.get("route_class").and_then(|v| v.as_str()),
        Some("node_local_admin"),
        "{resp}"
    );
    let shard_ids: Vec<u64> = doc
        .get("shards")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("no per-shard results: {resp}"))
        .iter()
        .map(|s| s.get("shard_id").and_then(|v| v.as_u64()).unwrap())
        .collect();
    assert_eq!(shard_ids, vec![0, 1], "{resp}");

    // 6. With a single shard, that shard's answer is the cluster answer, so it is forwarded.
    let single_health = format!("127.0.0.1:{}", free_port());
    let (_c1, single) = spawn_coord_with_health(std::slice::from_ref(&a0), &single_health, &[]);
    let (st, resp) = http_request(&single, "POST", "/api/v1/merkle/scan-pii", "{}");
    assert_eq!(st, 200, "a one-shard coordinator must forward the analysis: {resp}");
    assert!(
        !resp.contains("is not served by a coordinator"),
        "a one-shard coordinator must forward the analysis: {resp}"
    );
    let (direct_st, direct) = http_request(&a0, "POST", "/api/v1/merkle/scan-pii", "{}");
    assert_eq!(direct_st, 200, "scan-pii on the shard itself: {direct}");
    for field in ["matched_count", "trajectories_scanned"] {
        assert!(
            json_field_u64(&resp, field).is_some(),
            "the forwarded scan-pii answer has no {field}: {resp}"
        );
        assert_eq!(
            json_field_u64(&resp, field),
            json_field_u64(&direct, field),
            "the forwarded answer must be the shard's answer ({field}): {resp} vs {direct}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Routing classes through a Multi-Raft group of two replicas: an edge push is stored once on
/// each replica (not once per shard copy), an MCAP upload is applied on every replica under the
/// trace ID the coordinator chose and with the same span IDs, and a read sent as POST on a
/// one-group coordinator is forwarded instead of refused.
#[test]
fn route_classes_on_multiraft_store_each_item_once_per_replica() {
    let dir = make_temp_dir("route_classes_mr");
    let http0 = format!("127.0.0.1:{}", free_port());
    let http1 = format!("127.0.0.1:{}", free_port());
    let raft0 = format!("127.0.0.1:{}", free_port());
    let raft1 = format!("127.0.0.1:{}", free_port());
    let peers = format!("1={raft0},2={raft1}");
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let spawn_replica = |http: &str, raft: &str, node: &str, sub: &str| {
        ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--bind",
                    http,
                    "--data",
                    dir.join(sub).to_str().unwrap(),
                    "--multi-raft-shard-id",
                    "0",
                    "--multi-raft-node-id",
                    node,
                    "--multi-raft-bind",
                    raft,
                    "--multi-raft-peers",
                    &peers,
                    "--multi-raft-heartbeat-ms",
                    "50",
                    "--multi-raft-election-timeout-ms",
                    "180",
                ])
                // The test waits for apply level 3, which this setting holds back.
                .env_remove("TRAJECTDB_RAFT_PRESERVE_DOWNGRADE")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn Multi-Raft replica"),
        )
    };
    let _n0 = spawn_replica(&http0, &raft0, "1", "r0");
    let _n1 = spawn_replica(&http1, &raft1, "2", "r1");
    wait_ready(&http0, Duration::from_secs(30));
    wait_ready(&http1, Duration::from_secs(30));
    let coord = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{http0}|{raft0}+2@http://{http1}|{raft1}");
    let _coord = ChildGuard(
        Command::new(bin)
            .args(["coordinator", "--bind", &coord, "--multi-raft-shards", &mr_spec])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn Multi-Raft coordinator"),
    );
    wait_ready(&coord, Duration::from_secs(30));

    // Edge push of 10 spans, retried until the group has a leader.
    let n = 10u64;
    let spans: Vec<String> = (1..=n)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"edge_mr_{i}","kind":"llm"}}"#,
                u128::from(i) * 0x0101_0101_0101_0101_u128,
                i
            )
        })
        .collect();
    let push = format!(r#"{{"mode":"push","spans":[{}]}}"#, spans.join(","));
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let (mut st, mut resp) = (0u16, String::new());
    while std::time::Instant::now() < deadline {
        (st, resp) = http_request(&coord, "POST", "/api/v1/edge/sync", &push);
        if st == 200 {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert_eq!(st, 200, "Multi-Raft edge push: {resp}");
    assert_eq!(json_field_u64(&resp, "ingested_spans"), Some(n), "{resp}");

    // Replicas derive equal span IDs for MCAP frames from apply level 3 on, so wait until both
    // report it: an entry logged earlier keeps random IDs.
    for raft_addr in [&raft0, &raft1] {
        let level_deadline = std::time::Instant::now() + Duration::from_secs(30);
        loop {
            let (st, status) = http_request(raft_addr, "GET", "/raft/group/0/status", "");
            if st == 200 && json_field_u64(&status, "apply_level") == Some(3) {
                break;
            }
            assert!(
                std::time::Instant::now() < level_deadline,
                "replica {raft_addr} did not report apply_level 3 in time: HTTP {st} {status}"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    // MCAP upload through the group's log.
    let (st, _, rep) = http_raw(
        &coord,
        "POST",
        "/api/v1/robotics/mcap?tenant=fleet_route_class_mr&master_channel=/planner/state",
        &[("Content-Type", "application/octet-stream")],
        &small_mcap_recording(),
    );
    let rep = String::from_utf8_lossy(&rep).into_owned();
    assert_eq!(st, 201, "Multi-Raft MCAP upload: {rep}");
    let trace_id = json::parse(&rep)
        .unwrap()
        .get("trace_id")
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("MCAP report has no trace_id: {rep}"))
        .to_string();

    // Followers apply asynchronously: poll each replica, then require exact values.
    let span_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'edge_mr_%'";
    let mcap_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'mcap_frame_%'";
    let repl_deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut mcap_counts = Vec::new();
    for rep_addr in [&http0, &http1] {
        let (edge_rows, trace_status, trace_body) = loop {
            let edge_rows = count_rows(rep_addr, span_sql);
            let (ts, tb) =
                http_request(rep_addr, "GET", &format!("/api/v1/traces/{trace_id}"), "");
            if (edge_rows >= n && ts == 200) || std::time::Instant::now() >= repl_deadline {
                break (edge_rows, ts, tb);
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(edge_rows, n, "replica {rep_addr} must hold each pushed span once");
        assert_eq!(
            trace_status, 200,
            "replica {rep_addr} must hold the episode under the routed trace: {trace_body}"
        );
        let rows = count_rows(rep_addr, mcap_sql);
        assert_eq!(
            json_field_u64(&trace_body, "span_count"),
            Some(rows),
            "replica {rep_addr}: the routed trace must hold every MCAP span: {trace_body}"
        );
        mcap_counts.push(rows);
    }
    assert_eq!(mcap_counts[0], mcap_counts[1], "both replicas must apply the same episode");
    assert!(mcap_counts[0] > 0, "the episode must have spans");
    let span_ids = |addr: &str| {
        let ids_body = r#"{"query":"SELECT span_id FROM spans WHERE name LIKE 'mcap_frame_%' ORDER BY step_index"}"#;
        let (st, resp) = http_request(addr, "POST", "/api/v1/query", ids_body);
        assert_eq!(st, 200, "MCAP span IDs on {addr}: {resp}");
        query_rows(&resp)
    };
    let ids = span_ids(&http0);
    assert_eq!(ids.len() as u64, mcap_counts[0], "{ids:?}");
    assert_eq!(ids, span_ids(&http1), "both replicas must store the same span ID for each frame");

    // One group: its answer is the cluster answer, so the analysis is forwarded to it.
    let (st, resp) = http_request(&coord, "POST", "/api/v1/merkle/scan-pii", "{}");
    assert_eq!(st, 200, "a one-group coordinator must forward the analysis: {resp}");
    assert!(
        !resp.contains("is not served by a coordinator"),
        "a one-group coordinator must forward the analysis: {resp}"
    );
    // Both replicas applied every write above, so either one gives the group's answer.
    let (direct_st, direct) = http_request(&http0, "POST", "/api/v1/merkle/scan-pii", "{}");
    assert_eq!(direct_st, 200, "scan-pii on a replica: {direct}");
    for field in ["matched_count", "trajectories_scanned"] {
        assert!(
            json_field_u64(&resp, field).is_some(),
            "the forwarded scan-pii answer has no {field}: {resp}"
        );
        assert_eq!(
            json_field_u64(&resp, field),
            json_field_u64(&direct, field),
            "the forwarded answer must be the group's answer ({field}): {resp} vs {direct}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_shard_with_args(
    dir: &std::path::Path,
    name: &str,
    extra: &[&str],
) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let mut args: Vec<String> = vec![
        "serve".into(),
        "--bind".into(),
        addr.clone(),
        "--data".into(),
        dir.join(name).to_str().unwrap().into(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn shard");
    wait_ready(&addr, Duration::from_secs(30));
    (ChildGuard(child), addr)
}

/// A request with `Authorization: Bearer <key>` when `key` is set.
fn http_with_key(
    addr: &str,
    method: &str,
    path: &str,
    key: Option<&str>,
    extra_headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let auth = key.map(|k| format!("Bearer {k}"));
    let mut headers: Vec<(&str, &str)> = extra_headers.to_vec();
    if let Some(a) = auth.as_deref() {
        headers.push(("Authorization", a));
    }
    let (st, _, b) = http_raw(addr, method, path, &headers, body);
    (st, String::from_utf8_lossy(&b).into_owned())
}

fn count_rows_with_key(addr: &str, key: &str, sql: &str) -> u64 {
    let body = format!(r#"{{"query":"{sql}"}}"#);
    let (st, resp) = http_with_key(addr, "POST", "/api/v1/query", Some(key), &[], body.as_bytes());
    assert_eq!(st, 200, "{sql} on {addr}: {resp}");
    query_rows(&resp)[0][0]
        .parse()
        .unwrap_or_else(|e| panic!("count on {addr} is not a number ({e}): {resp}"))
}

/// Routing classes with API keys on a 2-shard coordinator. Each shard runs its part of a request
/// as the role that the caller's key names there.
/// - An edge push without a key is refused and stores nothing; a writer's push is stored once per
///   span.
/// - A writer's MCAP upload is stored once, and a retry with the same `Idempotency-Key` reaches
///   the same shard and returns the same trace without storing the episode again.
/// - A writer gets `403` from every shard on a node-local admin route.
/// - A read sent as POST through a one-shard coordinator gets the shard's own answer for each key.
#[test]
fn route_classes_run_as_the_callers_role_with_writer_and_admin_keys() {
    let dir = make_temp_dir("route_classes_keys");
    let admin_key = "route-class-admin-key-01";
    let writer_key = "route-class-writer-key-01";
    let keys_file = dir.join("api_keys.txt");
    std::fs::write(
        &keys_file,
        format!("admin:{admin_key}\nwriter_role:{writer_key}\n"),
    )
    .unwrap();
    let keys_arg = keys_file.to_str().unwrap();
    let (_s0, a0) = spawn_shard_with_args(&dir, "s0", &["--api-keys-file", keys_arg]);
    let (_s1, a1) = spawn_shard_with_args(&dir, "s1", &["--api-keys-file", keys_arg]);
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(
        &[a0.clone(), a1.clone()],
        &health,
        &["--api-keys-file", keys_arg],
    );

    // 1. Edge push: refused without a key, stored once per span for a writer.
    let n = 20u64;
    let spans: Vec<String> = (1..=n)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"edge_keyed_{i}","kind":"llm"}}"#,
                u128::from(i) * 0x9e37_79b9_7f4a_7c15_u128,
                i
            )
        })
        .collect();
    let push = format!(r#"{{"mode":"push","spans":[{}]}}"#, spans.join(","));
    let span_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'edge_keyed_%'";
    let (st, resp) = http_with_key(&coord, "POST", "/api/v1/edge/sync", None, &[], push.as_bytes());
    assert_eq!(st, 401, "a push without a key must be refused: {resp}");
    assert_eq!(
        count_rows_with_key(&a0, admin_key, span_sql) + count_rows_with_key(&a1, admin_key, span_sql),
        0,
        "a refused push must store nothing"
    );
    let (st, resp) = http_with_key(
        &coord,
        "POST",
        "/api/v1/edge/sync",
        Some(writer_key),
        &[],
        push.as_bytes(),
    );
    assert_eq!(st, 200, "writer edge push: {resp}");
    assert_eq!(json_field_u64(&resp, "ingested_spans"), Some(n), "{resp}");
    let (c0, c1) = (
        count_rows_with_key(&a0, admin_key, span_sql),
        count_rows_with_key(&a1, admin_key, span_sql),
    );
    assert_eq!(c0 + c1, n, "each pushed span must be stored on exactly one shard: {c0}+{c1}");
    assert!(c0 > 0 && c1 > 0, "the fixture must spread spans over both shards: {c0}/{c1}");

    // 2. Writer MCAP upload with an Idempotency-Key, then a retry with the same key.
    let mcap_path = "/api/v1/robotics/mcap?tenant=fleet_keyed&master_channel=/planner/state";
    let mcap_headers = [
        ("Content-Type", "application/octet-stream"),
        ("Idempotency-Key", "route-class-episode-0001"),
    ];
    let recording = small_mcap_recording();
    let (st, rep) = http_with_key(&coord, "POST", mcap_path, Some(writer_key), &mcap_headers, &recording);
    assert_eq!(st, 201, "writer MCAP upload: {rep}");
    let trace_of = |rep: &str| -> String {
        json::parse(rep)
            .unwrap()
            .get("trace_id")
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("MCAP report has no trace_id: {rep}"))
            .to_string()
    };
    let trace_id = trace_of(rep.as_str());
    let mcap_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'mcap_frame_%'";
    let (m0, m1) = (
        count_rows_with_key(&a0, admin_key, mcap_sql),
        count_rows_with_key(&a1, admin_key, mcap_sql),
    );
    assert!(
        (m0 == 0) != (m1 == 0),
        "the MCAP episode must be stored on exactly one shard: {m0}/{m1}"
    );
    let (st, retry) =
        http_with_key(&coord, "POST", mcap_path, Some(writer_key), &mcap_headers, &recording);
    assert_eq!(st, 201, "MCAP retry: {retry}");
    assert_eq!(
        trace_of(retry.as_str()),
        trace_id,
        "a retry must reach the shard that stored the upload"
    );
    assert_eq!(
        (
            count_rows_with_key(&a0, admin_key, mcap_sql),
            count_rows_with_key(&a1, admin_key, mcap_sql)
        ),
        (m0, m1),
        "a retry must not store the episode again"
    );

    // 3. A writer is refused by every shard on a node-local admin route.
    let (st, resp) = http_with_key(
        &coord,
        "POST",
        "/api/v1/admin/backup",
        Some(writer_key),
        &[],
        br#"{"out":"route-class-writer-backup"}"#,
    );
    assert_eq!(st, 403, "{resp}");
    let doc = json::parse(&resp).unwrap_or_else(|e| panic!("node-local answer ({e}): {resp}"));
    let statuses: Vec<u64> = doc
        .get("shards")
        .and_then(|v| v.as_array())
        .unwrap_or_else(|| panic!("no per-shard results: {resp}"))
        .iter()
        .map(|s| s.get("status").and_then(|v| v.as_u64()).unwrap())
        .collect();
    assert_eq!(statuses, vec![403, 403], "{resp}");

    // 4. A one-shard coordinator gives the shard's own answer to a read sent as POST, per key.
    let single_health = format!("127.0.0.1:{}", free_port());
    let (_c1, single) = spawn_coord_with_health(
        std::slice::from_ref(&a0),
        &single_health,
        &["--api-keys-file", keys_arg],
    );
    for key in [Some(writer_key), Some(admin_key), None] {
        let (st, resp) =
            http_with_key(&single, "POST", "/api/v1/merkle/scan-pii", key, &[], b"{}");
        let (direct_st, direct) =
            http_with_key(&a0, "POST", "/api/v1/merkle/scan-pii", key, &[], b"{}");
        assert_eq!(st, direct_st, "key {key:?}: {resp} vs {direct}");
        assert_eq!(st, if key.is_some() { 200 } else { 401 }, "key {key:?}: {resp}");
        assert_eq!(
            json_field_u64(&resp, "matched_count"),
            json_field_u64(&direct, "matched_count"),
            "key {key:?}: {resp} vs {direct}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

/// Routing classes with API keys through a Multi-Raft group of two replicas. A writer's edge push
/// and MCAP upload go through the group's log and reach both replicas. A read sent as POST does
/// not enter the log: the replica that answers authorizes it with the caller's own role, so a
/// tenant-scoped role gets the same answer through the coordinator as from a replica directly.
#[test]
fn route_classes_on_multiraft_authorize_each_caller_like_a_single_node() {
    let dir = make_temp_dir("route_classes_mr_keys");
    let admin_key = "route-class-mr-admin-key";
    let writer_key = "route-class-mr-writer-key";
    let tenant_key = "route-class-mr-tenant-key";
    let keys_file = dir.join("api_keys.txt");
    std::fs::write(
        &keys_file,
        format!("admin:{admin_key}\nwriter_role:{writer_key}\ntenant_a:{tenant_key}\n"),
    )
    .unwrap();
    let keys_arg = keys_file.to_str().unwrap().to_string();
    let http0 = format!("127.0.0.1:{}", free_port());
    let http1 = format!("127.0.0.1:{}", free_port());
    let raft0 = format!("127.0.0.1:{}", free_port());
    let raft1 = format!("127.0.0.1:{}", free_port());
    let peers = format!("1={raft0},2={raft1}");
    let bin = env!("CARGO_BIN_EXE_trajectdb");
    let spawn_replica = |http: &str, raft: &str, node: &str, sub: &str| {
        ChildGuard(
            Command::new(bin)
                .args([
                    "serve",
                    "--bind",
                    http,
                    "--data",
                    dir.join(sub).to_str().unwrap(),
                    "--api-keys-file",
                    &keys_arg,
                    "--multi-raft-shard-id",
                    "0",
                    "--multi-raft-node-id",
                    node,
                    "--multi-raft-bind",
                    raft,
                    "--multi-raft-peers",
                    &peers,
                    "--multi-raft-heartbeat-ms",
                    "50",
                    "--multi-raft-election-timeout-ms",
                    "180",
                ])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn Multi-Raft replica"),
        )
    };
    let _n0 = spawn_replica(&http0, &raft0, "1", "r0");
    let _n1 = spawn_replica(&http1, &raft1, "2", "r1");
    wait_ready(&http0, Duration::from_secs(30));
    wait_ready(&http1, Duration::from_secs(30));
    let coord = format!("127.0.0.1:{}", free_port());
    let mr_spec = format!("0=1@http://{http0}|{raft0}+2@http://{http1}|{raft1}");
    let _coord = ChildGuard(
        Command::new(bin)
            .args([
                "coordinator",
                "--bind",
                &coord,
                "--multi-raft-shards",
                &mr_spec,
                "--api-keys-file",
                &keys_arg,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn Multi-Raft coordinator"),
    );
    wait_ready(&coord, Duration::from_secs(30));

    // Writer edge push, retried until the group has a leader.
    let n = 10u64;
    let spans: Vec<String> = (1..=n)
        .map(|i| {
            format!(
                r#"{{"trace_id":"{:032x}","span_id":"{:016x}","name":"edge_mr_keyed_{i}","kind":"llm"}}"#,
                u128::from(i) * 0x0101_0101_0101_0101_u128,
                i
            )
        })
        .collect();
    let push = format!(r#"{{"mode":"push","spans":[{}]}}"#, spans.join(","));
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let (mut st, mut resp) = (0u16, String::new());
    while std::time::Instant::now() < deadline {
        (st, resp) = http_with_key(
            &coord,
            "POST",
            "/api/v1/edge/sync",
            Some(writer_key),
            &[],
            push.as_bytes(),
        );
        if st == 200 {
            break;
        }
        std::thread::sleep(Duration::from_millis(150));
    }
    assert_eq!(st, 200, "Multi-Raft writer edge push: {resp}");
    assert_eq!(json_field_u64(&resp, "ingested_spans"), Some(n), "{resp}");

    // Writer MCAP upload through the group's log.
    let (st, rep) = http_with_key(
        &coord,
        "POST",
        "/api/v1/robotics/mcap?tenant=fleet_mr_keyed&master_channel=/planner/state",
        Some(writer_key),
        &[("Content-Type", "application/octet-stream")],
        &small_mcap_recording(),
    );
    assert_eq!(st, 201, "Multi-Raft writer MCAP upload: {rep}");

    let span_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'edge_mr_keyed_%'";
    let mcap_sql = "SELECT count() AS c FROM spans WHERE name LIKE 'mcap_frame_%'";
    let repl_deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut mcap_counts = Vec::new();
    for rep_addr in [&http0, &http1] {
        let (edge_rows, mcap_rows) = loop {
            let edge_rows = count_rows_with_key(rep_addr, admin_key, span_sql);
            let mcap_rows = count_rows_with_key(rep_addr, admin_key, mcap_sql);
            if (edge_rows >= n && mcap_rows > 0) || std::time::Instant::now() >= repl_deadline {
                break (edge_rows, mcap_rows);
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(edge_rows, n, "replica {rep_addr} must hold each pushed span once");
        mcap_counts.push(mcap_rows);
    }
    assert!(mcap_counts[0] > 0, "the episode must have spans");
    assert_eq!(mcap_counts[0], mcap_counts[1], "both replicas must apply the same episode");

    // Scope `tenant_a` to project `A` through the coordinator, then wait until both replicas
    // refuse that role a read of another tenant.
    let (st, resp) = http_with_key(
        &coord,
        "POST",
        "/api/v1/query",
        Some(admin_key),
        &[],
        br#"{"query":"CREATE POLICY route_class_tenant_a ON spans FOR tenant_a USING (project_id = 'A')"}"#,
    );
    assert_eq!(st, 200, "CREATE POLICY through the coordinator: {resp}");
    let other_tenant = br#"{"tenant":"B"}"#;
    let policy_deadline = std::time::Instant::now() + Duration::from_secs(15);
    for rep_addr in [&http0, &http1] {
        let st = loop {
            let (st, _) = http_with_key(
                rep_addr,
                "POST",
                "/api/v1/merkle/scan-pii",
                Some(tenant_key),
                &[],
                other_tenant,
            );
            if st == 403 || std::time::Instant::now() >= policy_deadline {
                break st;
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!(st, 403, "replica {rep_addr} must apply the tenant policy");
    }

    // The coordinator's answer for the tenant-scoped role equals a replica's answer.
    let own_tenant: &[u8] = b"{}";
    for body in [&other_tenant[..], own_tenant] {
        let (st, resp) = http_with_key(
            &coord,
            "POST",
            "/api/v1/merkle/scan-pii",
            Some(tenant_key),
            &[],
            body,
        );
        let (direct_st, direct) = http_with_key(
            &http0,
            "POST",
            "/api/v1/merkle/scan-pii",
            Some(tenant_key),
            &[],
            body,
        );
        let label = String::from_utf8_lossy(body);
        assert_eq!(st, direct_st, "{label}: {resp} vs {direct}");
        assert_eq!(
            json_field_u64(&resp, "matched_count"),
            json_field_u64(&direct, "matched_count"),
            "{label}: {resp} vs {direct}"
        );
    }
    let (st, resp) = http_with_key(
        &coord,
        "POST",
        "/api/v1/merkle/scan-pii",
        Some(tenant_key),
        &[],
        other_tenant,
    );
    assert_eq!(st, 403, "a tenant-scoped role must not read another tenant: {resp}");

    let _ = std::fs::remove_dir_all(&dir);
}

/// Every shard keeps its own audit ledger, so the coordinator's audit routes read all of them:
/// the log merges both shards' entries newest first and names each entry's shard, and the
/// verification lists both chains.
#[test]
fn coordinator_audit_routes_cover_every_shard_ledger() {
    use std::collections::HashSet;

    let dir = make_temp_dir("audit_fanout");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

    // A statement that is not read-only writes synchronized audit records on the node it runs on.
    for (i, shard) in [&a0, &a1].into_iter().enumerate() {
        let body = format!(
            r#"{{"query":"CREATE TABLE audit_fanout_probe_{i} (k String) ENGINE = MergeTree ORDER BY k"}}"#
        );
        let (st, resp) = http_request(shard, "POST", "/api/v1/query", &body);
        assert_eq!(st, 200, "audit probe on shard {i}: {resp}");
    }

    let (st, resp) = http_request(&coord, "GET", "/api/v1/audit/logs?limit=1000", "");
    assert_eq!(st, 200, "{resp}");
    let doc = json::parse(&resp).unwrap();
    let entries = doc
        .get("entries")
        .and_then(|e| e.as_array())
        .unwrap_or_else(|| panic!("no entries: {resp}"));
    let shard_ids: HashSet<i64> = entries
        .iter()
        .filter_map(|e| e.get("shard_id").and_then(|x| x.as_i64()))
        .collect();
    assert_eq!(shard_ids, HashSet::from([0, 1]), "entries must come from both shards: {resp}");
    let ts: Vec<u64> = entries
        .iter()
        .map(|e| e.get("ts_ns").and_then(|x| x.as_u64()).unwrap())
        .collect();
    assert!(ts.windows(2).all(|w| w[0] >= w[1]), "entries must be newest first: {ts:?}");
    for i in 0..2 {
        let probe = format!("audit_fanout_probe_{i}");
        assert!(resp.contains(&probe), "shard {i}'s probe record is missing: {resp}");
    }

    let (st, cef) = http_request(&coord, "GET", "/api/v1/audit/logs?limit=5&format=cef", "");
    assert_eq!(st, 200, "{cef}");
    let lines: Vec<&str> = cef.lines().collect();
    assert!(!lines.is_empty() && lines.len() <= 5, "{cef}");
    assert!(
        lines
            .iter()
            .all(|l| l.starts_with("CEF:0|") && l.contains("cs3Label=shard_id cs3=")),
        "{cef}"
    );

    let (st, resp) = http_request(&coord, "GET", "/api/v1/audit/verify", "");
    assert_eq!(st, 200, "{resp}");
    let doc = json::parse(&resp).unwrap();
    assert_eq!(doc.get("valid").and_then(|v| v.as_bool()), Some(true), "{resp}");
    let shards = doc
        .get("shards")
        .and_then(|s| s.as_array())
        .unwrap_or_else(|| panic!("no per-shard reports: {resp}"));
    let ids: Vec<i64> = shards
        .iter()
        .map(|s| s.get("shard_id").and_then(|x| x.as_i64()).unwrap())
        .collect();
    assert_eq!(ids, vec![0, 1], "{resp}");
    let sum: i64 = shards
        .iter()
        .map(|s| s.get("total_entries").and_then(|x| x.as_i64()).unwrap_or(0))
        .sum();
    assert!(sum > 0, "{resp}");
    assert_eq!(doc.get("total_entries").and_then(|x| x.as_i64()), Some(sum), "{resp}");

    let _ = std::fs::remove_dir_all(&dir);
}

fn spawn_keyed_shard(
    dir: &std::path::Path,
    name: &str,
    keys_file: &std::path::Path,
) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "serve",
            "--bind",
            &addr,
            "--data",
            dir.join(name).to_str().unwrap(),
            "--api-keys-file",
            keys_file.to_str().unwrap(),
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn shard");
    wait_ready(&addr, Duration::from_secs(30));
    (ChildGuard(child), addr)
}

fn request_with_key(addr: &str, method: &str, path: &str, auth: &str, body: &str) -> (u16, String) {
    let (st, _, bytes) = http_raw(addr, method, path, &[("Authorization", auth)], body.as_bytes());
    (st, String::from_utf8_lossy(&bytes).into_owned())
}

/// A tenant-scoped writer, which may not read media tracks, appends to tracks through a
/// coordinator that did not create them, and again through the creating coordinator after it
/// restarts. One track is stored on the shard its ID hashes to and one on the other shard. Every
/// chunk reaches the shard that stores its track, and the other shard never holds the track.
#[test]
fn media_track_appends_by_a_writer_reach_the_owning_shard_through_any_coordinator() {
    let dir = make_temp_dir("coord_track_writer");
    let admin_key = "coord_track_admin_key";
    let writer_key = "coord_track_writer_key";
    let shard_keys = dir.join("shard_keys.txt");
    std::fs::write(&shard_keys, format!("admin:{admin_key}\nwriter:{writer_key}\n")).unwrap();
    let coord_keys = dir.join("coord_keys.json");
    std::fs::write(
        &coord_keys,
        format!(
            r#"[
  {{"role":"admin","api_key":"{admin_key}","is_admin":true,"can_write":true}},
  {{"role":"writer","api_key":"{writer_key}","is_admin":false,"can_write":true,"tenant_scopes":{{"project_id":["tenant_a"]}}}}
]"#
        ),
    )
    .unwrap();
    let (_s0, a0) = spawn_keyed_shard(&dir, "s0", &shard_keys);
    let (_s1, a1) = spawn_keyed_shard(&dir, "s1", &shard_keys);
    let shards = [a0.clone(), a1.clone()];
    let keys_arg = coord_keys.to_str().unwrap().to_string();
    let coord_args = ["--api-keys-file", keys_arg.as_str()];
    let (coord_a, addr_a) = spawn_coordinator(&shards, &coord_args);
    let (_coord_b, addr_b) = spawn_coordinator(&shards, &coord_args);
    let admin = format!("Bearer {admin_key}");
    let writer = format!("Bearer {writer_key}");

    // The coordinators' ring: a track is stored on the shard its trace hashes to, and a chunk
    // append for an unknown track tries the shard its track ID hashes to first.
    let ring =
        trajectdb::cluster::coordinator::parse_shard_spec(&format!("0=http://{a0},1=http://{a1}"))
            .unwrap();
    let shard_of = |key: &str| {
        ring.route(&trajectdb::cluster::sharding::canonical_shard_key(key))
            .map(|sg| sg.shard_id)
            .unwrap()
    };
    let mut tracks: Vec<(String, u32)> = Vec::new();
    for (track_id, stored_where_id_hashes) in
        [("trk_writer_far", false), ("trk_writer_near", true)]
    {
        let guess = shard_of(track_id);
        let trace_id = (1u128..)
            .map(|n| format!("{:032x}", 0x5eed_0000_0000_0000_0000_0000_0000_0000u128 + n))
            .find(|t| (shard_of(t.as_str()) == guess) == stored_where_id_hashes)
            .unwrap();
        let body = format!(
            r#"{{"trace_id":"{trace_id}","track_id":"{track_id}","modality":"audio","codec":"pcm16","sample_rate_hz":16000,"attributes":{{"project_id":"tenant_a"}}}}"#
        );
        let (st, resp) = request_with_key(&addr_a, "POST", "/api/v1/media/tracks", &writer, &body);
        assert!((200..300).contains(&st), "create {track_id} through A: {st} {resp}");
        tracks.push((track_id.to_string(), shard_of(trace_id.as_str())));
    }

    let append = |coord: &str, track_id: &str, idx: u64| -> (u16, String) {
        let body = format!(
            r#"{{"start_ms":{},"end_ms":{},"data_b64":"{}"}}"#,
            idx * 100,
            idx * 100 + 100,
            b64_encode(&[idx as u8; 16])
        );
        let path = format!("/api/v1/media/tracks/{track_id}/chunks");
        request_with_key(coord, "POST", &path, &writer, &body)
    };
    // The writer cannot read tracks, so B finds each track's shard without the read probe.
    for (track_id, _) in &tracks {
        for idx in 0..2u64 {
            let (st, resp) = append(addr_b.as_str(), track_id.as_str(), idx);
            assert_eq!(st, 201, "append {idx} to {track_id} through B: {resp}");
        }
    }
    // A restarted coordinator no longer remembers the tracks it created.
    drop(coord_a);
    let (_coord_a2, addr_a2) = spawn_coordinator(&shards, &coord_args);
    for (track_id, _) in &tracks {
        let (st, resp) = append(addr_a2.as_str(), track_id.as_str(), 2);
        assert_eq!(st, 201, "append to {track_id} through restarted A: {resp}");
    }

    for (track_id, owner) in &tracks {
        let slice = format!("/api/v1/media/tracks/{track_id}/slice?start_ms=0&end_ms=1000&format=json");
        let (st, resp) = request_with_key(&addr_b, "GET", &slice, &admin, "");
        assert_eq!(st, 200, "slice {track_id}: {resp}");
        let chunks = json::parse(&resp)
            .unwrap()
            .get("chunks")
            .and_then(|v| v.as_array())
            .map(|a| a.len())
            .unwrap_or(0);
        assert_eq!(chunks, 3, "every chunk of {track_id} must be stored: {resp}");
        let other = if *owner == 0 { &a1 } else { &a0 };
        let (st, resp) = request_with_key(other, "GET", &slice, &admin, "");
        assert_eq!(st, 404, "{track_id} must not exist on the shard that does not store it: {resp}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

fn rl_flight_rows(
    addr: &str,
    path: &str,
    body: &str,
) -> (u16, Vec<String>, Vec<Vec<json::JsonValue>>) {
    let (st, _, bytes) = http_raw(addr, "POST", path, &[], body.as_bytes());
    if st != 200 {
        return (st, Vec::new(), Vec::new());
    }
    let (cols, rows) = trajectdb::cluster::shuffle::decode_arrow_ipc_to_rows(&bytes)
        .unwrap_or_else(|e| panic!("decode Arrow IPC from {addr} {path}: {e}"));
    (st, cols, rows)
}

fn assert_refused_501(addr: &str, method: &str, path: &str, body: &str) {
    let (st, resp) = http_request(addr, method, path, body);
    assert_eq!(st, 501, "{method} {path} expected 501, got {st}: {resp}");
    let doc = json::parse(&resp)
        .unwrap_or_else(|e| panic!("{method} {path} 501 body not JSON ({e}): {resp}"));
    assert_eq!(
        doc.get("route_class").and_then(|v| v.as_str()),
        Some("refused"),
        "{method} {path} missing route_class=refused: {resp}"
    );
    let err = doc.get("error").and_then(|v| v.as_str()).unwrap_or("");
    assert!(
        err.contains("is not served by a coordinator with more than one shard"),
        "{method} {path} unexpected refusal message: {resp}"
    );
}

fn has_any_file(dir: &std::path::Path) -> bool {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return false;
    };
    for entry in rd.flatten() {
        let path = entry.path();
        if path.is_file() || (path.is_dir() && has_any_file(&path)) {
            return true;
        }
    }
    false
}

fn seed_rl_signal(
    addr: &str,
    trace_id: &str,
    group_id: &str,
    outcome_reward: f64,
    idx: usize,
) {
    let body = format!(
        r#"{{"signal_id":"sig_{group_id}_{idx}","trace_id":"{trace_id}","rollout_group_id":"{group_id}","generation_id":"g1","policy_version":1,"outcome_reward":{outcome_reward},"token_ids":[1,2,3]}}"#
    );
    let (st, resp) = http_request(addr, "POST", "/api/v1/rl/signals", &body);
    assert!(
        (200..300).contains(&st),
        "seed rl signal on {addr} for {trace_id}: {st} {resp}"
    );
}

#[test]
fn rl_group_scoring_is_refused_on_two_shards() {
    use std::collections::BTreeSet;

    let dir = make_temp_dir("rl_group_scoring_two_shards");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_coord, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);
    let (_single, single) = spawn_shard(&dir, "single");

    let mut on_s0: Vec<(String, String)> = Vec::new();
    let mut on_s1: Vec<(String, String)> = Vec::new();
    for i in 1..=64u128 {
        let tid = format!("{:032x}", i * 0x0123_4567_89ab_cdef_0123_4567_89ab_cdef_u128);
        let sid = format!("{:016x}", 0x6600 + i);
        let body = format!(
            r#"{{"spans":[{{"trace_id":"{tid}","span_id":"{sid}","name":"step","kind":"llm","output_text":"ans_{i}","attributes":{{"tenant_id":"lab"}}}}]}}"#
        );
        let (st, resp) = http_request(&coord, "POST", "/api/v1/spans/batch", &body);
        assert!((200..300).contains(&st), "ingest span {i}: {st} {resp}");
        let (st0, _) = http_request(&a0, "GET", &format!("/api/v1/traces/{tid}"), "");
        let (st1, _) = http_request(&a1, "GET", &format!("/api/v1/traces/{tid}"), "");
        if st0 == 200 && st1 == 404 && on_s0.len() < 3 {
            on_s0.push((tid, sid));
        } else if st1 == 200 && st0 == 404 && on_s1.len() < 3 {
            on_s1.push((tid, sid));
        }
        if on_s0.len() == 3 && on_s1.len() == 3 {
            break;
        }
    }
    assert_eq!(on_s0.len(), 3, "fixture must place 3 traces on shard 0");
    assert_eq!(on_s1.len(), 3, "fixture must place 3 traces on shard 1");

    // Mirror the exact 6 traces onto the single-node oracle.
    for (idx, (tid, sid)) in on_s0.iter().chain(on_s1.iter()).enumerate() {
        let body = format!(
            r#"{{"spans":[{{"trace_id":"{tid}","span_id":"{sid}","name":"step","kind":"llm","output_text":"ans_{idx}","attributes":{{"tenant_id":"lab"}}}}]}}"#
        );
        let (st, resp) = http_request(&single, "POST", "/api/v1/spans/batch", &body);
        assert!((200..300).contains(&st), "seed single span {idx}: {st} {resp}");
    }

    // Group p: {1, 0} on shard 0, {1, 1} on shard 1. Group q: 1 on shard 0, 0 on shard 1.
    let signals: [(&str, &str, f64); 6] = [
        (on_s0[0].0.as_str(), "p", 1.0),
        (on_s0[1].0.as_str(), "p", 0.0),
        (on_s1[0].0.as_str(), "p", 1.0),
        (on_s1[1].0.as_str(), "p", 1.0),
        (on_s0[2].0.as_str(), "q", 1.0),
        (on_s1[2].0.as_str(), "q", 0.0),
    ];
    for (idx, (tid, gid, rew)) in signals.iter().enumerate() {
        seed_rl_signal(&coord, tid, gid, *rew, idx);
        seed_rl_signal(&single, tid, gid, *rew, idx);
    }

    // Single-node oracle: 6 GRPO rows (p: three +0.577, one -1.732; q: +1, -1) and 2 DPO pairs.
    let (st, gcols, grows) = rl_flight_rows(&single, "/api/v1/flight/rl", r#"{"mode":"GRPO"}"#);
    assert_eq!(st, 200);
    assert_eq!(grows.len(), 6, "single node must produce 6 GRPO rows: {grows:?}");
    let gid_col = gcols.iter().position(|c| c == "group_id").unwrap();
    let adv_col = gcols.iter().position(|c| c == "advantage").unwrap();
    let mut p_pos = 0usize;
    let mut p_neg = 0usize;
    let mut q_cnt = 0usize;
    for row in &grows {
        let gid = row[gid_col].as_str().unwrap();
        let adv = row[adv_col].as_f64().unwrap();
        match gid {
            "p" if (adv - 0.577_350_269).abs() < 1e-3 => p_pos += 1,
            "p" if (adv + 1.732_050_808).abs() < 1e-3 => p_neg += 1,
            "q" => q_cnt += 1,
            other => panic!("unexpected single-node GRPO row group={other} adv={adv}"),
        }
    }
    assert_eq!((p_pos, p_neg, q_cnt), (3, 1, 2));

    let (st, _, drows) = rl_flight_rows(&single, "/api/v1/flight/rl", r#"{"mode":"DPO"}"#);
    assert_eq!(st, 200);
    assert_eq!(drows.len(), 2, "single node must produce 2 DPO pairs: {drows:?}");

    let (st, scols, srows) = rl_flight_rows(&single, "/api/v1/flight/rl", r#"{"mode":"SFT"}"#);
    assert_eq!(st, 200);
    let tid_col = scols.iter().position(|c| c == "trace_id").unwrap();
    let single_sft_ids: BTreeSet<String> = srows
        .iter()
        .map(|r| r[tid_col].as_str().unwrap().to_string())
        .collect();
    assert_eq!(single_sft_ids.len(), 4, "expected 4 high-reward SFT traces");

    // Two-shard coordinator: all five per-shard-scored routes return 501 with route_class=refused.
    assert_refused_501(&coord, "POST", "/api/v1/flight/rl", r#"{"mode":"GRPO"}"#);
    assert_refused_501(&coord, "POST", "/api/v1/flight/rl", r#"{"mode":"DPO"}"#);
    assert_refused_501(&coord, "POST", "/api/v1/flight/rl", r#"{}"#);
    assert_refused_501(&coord, "POST", "/api/v1/arrow/rl", r#"{"mode":"GRPO"}"#);
    assert_refused_501(&coord, "POST", "/api/v1/rl/mine/grpo", r#"{}"#);
    assert_refused_501(&coord, "POST", "/api/v1/rl/mine/grpo", "");
    assert_refused_501(&coord, "POST", "/api/v1/rl/mine/dpo", r#"{}"#);
    assert_refused_501(&coord, "POST", "/api/v1/rl/mine/dpo", "");
    assert_refused_501(
        &coord,
        "POST",
        "/api/v1/training/dlpack/export",
        r#"{"tenant":"lab","ring_path":"ring.shm","batch_size":1}"#,
    );
    assert!(
        !has_any_file(&dir.join("s0").join("dlpack")),
        "refused DLPack export must not write files under shard 0 dlpack dir"
    );
    assert!(
        !has_any_file(&dir.join("s1").join("dlpack")),
        "refused DLPack export must not write files under shard 1 dlpack dir"
    );

    // MCP tools/call for trajectdb_mine_rl returns isError: true with refused_body for grpo and dpo.
    for mode in ["grpo", "dpo"] {
        let req_body = format!(
            r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"trajectdb_mine_rl","arguments":{{"mode":"{mode}"}}}}}}"#
        );
        let (st, resp) = http_request(&coord, "POST", "/mcp", &req_body);
        assert_eq!(st, 200, "MCP mine {mode}: {resp}");
        let doc = json::parse(&resp).unwrap();
        assert!(doc.get("error").is_none(), "MCP mine {mode} JSON-RPC error: {resp}");
        let res = doc.get("result").expect("MCP result");
        assert_eq!(
            res.get("isError").and_then(|v| v.as_bool()),
            Some(true),
            "MCP mine {mode} must return isError=true on two shards: {resp}"
        );
        let text = res
            .get("content")
            .and_then(|c| c.as_array())
            .and_then(|a| a.first())
            .and_then(|o| o.get("text"))
            .and_then(|t| t.as_str())
            .unwrap_or("");
        let inner = json::parse(text)
            .unwrap_or_else(|e| panic!("MCP refusal text not JSON ({e}): {text}"));
        assert_eq!(
            inner.get("route_class").and_then(|v| v.as_str()),
            Some("refused"),
            "MCP mine {mode} refusal body missing route_class=refused: {text}"
        );
    }

    // Flight SFT is scored per trace and still returns the single node's trace-id set.
    for (path, body) in [
        ("/api/v1/flight/rl", r#"{"mode":"SFT"}"#),
        ("/api/v1/arrow/rl", r#"{"mode":" sft "}"#),
    ] {
        let (st, cols, rows) = rl_flight_rows(&coord, path, body);
        assert_eq!(st, 200, "{path} {body} must remain served on two shards");
        let idx = cols.iter().position(|c| c == "trace_id").unwrap();
        let got: BTreeSet<String> = rows
            .iter()
            .map(|r| r[idx].as_str().unwrap().to_string())
            .collect();
        assert_eq!(got, single_sft_ids, "{path} SFT trace-id set mismatch");
    }

    // Invalid JSON on flight/rl still goes to the shard and answers 400.
    let (st, resp) = http_request(&coord, "POST", "/api/v1/flight/rl", "not json");
    assert_eq!(st, 400, "invalid JSON on flight/rl must return 400: {resp}");

    // SQL MINE GRPO GROUPS through /api/v1/query still answers 400.
    let (st, resp) = http_request(
        &coord,
        "POST",
        "/api/v1/query",
        r#"{"query":"MINE GRPO GROUPS"}"#,
    );
    assert_eq!(st, 400, "SQL MINE GRPO GROUPS on two shards must return 400: {resp}");

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn rl_group_scoring_works_on_one_shard_coordinator() {
    let dir = make_temp_dir("rl_group_scoring_one_shard");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_coord, coord) = spawn_coordinator(std::slice::from_ref(&a0), &[]);

    // Distinct dyadic rewards keep tie-breaking and float sums deterministic across requests.
    let group_rewards: [(&str, f64); 6] = [
        ("p", 1.0),
        ("p", 0.0),
        ("p", 0.8125),
        ("p", 0.75),
        ("q", 0.9375),
        ("q", 0.0),
    ];
    for (i, (gid, rew)) in group_rewards.iter().enumerate() {
        let tid = format!("{:032x}", (i as u128 + 1) * 0x1111_2222_3333_4444_u128);
        let sid = format!("{:016x}", 0x7700 + i as u64);
        let body = format!(
            r#"{{"spans":[{{"trace_id":"{tid}","span_id":"{sid}","name":"step","kind":"llm","output_text":"ans_{i}","attributes":{{"tenant_id":"lab"}}}}]}}"#
        );
        let (st, resp) = http_request(&coord, "POST", "/api/v1/spans/batch", &body);
        assert!((200..300).contains(&st), "ingest span {i}: {st} {resp}");
        seed_rl_signal(&coord, &tid, gid, *rew, i);
    }

    // Compare decoded rows (not raw Arrow bytes) with the single shard's answer.
    let canonical_rows = |rows: &[Vec<json::JsonValue>]| -> Vec<Vec<String>> {
        let mut out: Vec<Vec<String>> = rows
            .iter()
            .map(|r| r.iter().map(|v| v.to_canonical_string()).collect())
            .collect();
        out.sort();
        out
    };
    for (path, body, expected_rows) in [
        ("/api/v1/flight/rl", r#"{"mode":"GRPO"}"#, 6usize),
        ("/api/v1/flight/rl", r#"{"mode":"DPO"}"#, 2usize),
        ("/api/v1/flight/rl", r#"{"mode":"SFT"}"#, 4usize),
        ("/api/v1/arrow/rl", r#"{"mode":"GRPO"}"#, 6usize),
    ] {
        let (st_c, cols_c, rows_c) = rl_flight_rows(&coord, path, body);
        let (st_s, cols_s, rows_s) = rl_flight_rows(&a0, path, body);
        assert_eq!(st_c, 200, "1-shard coord {path} {body}");
        assert_eq!(st_s, 200, "direct shard {path} {body}");
        assert_eq!(cols_c, cols_s, "columns mismatch for {path} {body}");
        assert_eq!(
            canonical_rows(&rows_c),
            canonical_rows(&rows_s),
            "decoded rows mismatch for {path} {body}"
        );
        assert_eq!(rows_c.len(), expected_rows, "row count for {path} {body}");
    }

    for path in ["/api/v1/rl/mine/grpo", "/api/v1/rl/mine/dpo"] {
        let (st_c, body_c) = http_request(&coord, "POST", path, r#"{}"#);
        let (st_s, body_s) = http_request(&a0, "POST", path, r#"{}"#);
        assert_eq!(st_c, 200, "1-shard coord {path}: {body_c}");
        assert_eq!(st_s, 200, "direct shard {path}: {body_s}");
        assert_eq!(
            json::parse(&body_c).unwrap(),
            json::parse(&body_s).unwrap(),
            "JSON mismatch for {path}"
        );
    }

    // MCP lists and serves trajectdb_mine_rl on a one-shard coordinator.
    let (st, list_resp) = http_request(
        &coord,
        "POST",
        "/mcp",
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}"#,
    );
    assert_eq!(st, 200, "1-shard MCP tools/list: {list_resp}");
    let list_doc = json::parse(&list_resp).unwrap();
    let names: Vec<&str> = list_doc
        .get("result")
        .and_then(|r| r.get("tools"))
        .and_then(|t| t.as_array())
        .unwrap()
        .iter()
        .filter_map(|t| t.get("name").and_then(|n| n.as_str()))
        .collect();
    assert!(
        names.contains(&"trajectdb_mine_rl"),
        "1-shard MCP tools/list must include trajectdb_mine_rl: {names:?}"
    );
    for mode in ["grpo", "dpo"] {
        let req_body = format!(
            r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"trajectdb_mine_rl","arguments":{{"mode":"{mode}"}}}}}}"#
        );
        let (st, resp) = http_request(&coord, "POST", "/mcp", &req_body);
        assert_eq!(st, 200, "1-shard MCP mine {mode}: {resp}");
        let doc = json::parse(&resp).unwrap();
        assert_eq!(
            doc.get("result")
                .and_then(|r| r.get("isError"))
                .and_then(|v| v.as_bool()),
            Some(false),
            "1-shard MCP mine {mode} must succeed: {resp}"
        );
    }

    // DLPack export on a one-shard coordinator keeps its node_local_admin wrapper.
    let (st, dl_resp) = http_request(
        &coord,
        "POST",
        "/api/v1/training/dlpack/export",
        r#"{"tenant":"lab","ring_path":"one_shard.shm","batch_size":1}"#,
    );
    assert_eq!(st, 200, "1-shard DLPack export failed: {dl_resp}");
    let dl_doc = json::parse(&dl_resp).unwrap();
    assert_eq!(
        dl_doc.get("route_class").and_then(|v| v.as_str()),
        Some("node_local_admin"),
        "1-shard DLPack export must keep node_local_admin wrapper: {dl_resp}"
    );
    assert_eq!(dl_doc.get("shards_ok").and_then(|v| v.as_i64()), Some(1));
    assert_eq!(dl_doc.get("total_shards").and_then(|v| v.as_i64()), Some(1));
    assert!(
        has_any_file(&dir.join("s0").join("dlpack")),
        "1-shard DLPack export must write ring file under shard 0 dlpack dir"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

/// Through a coordinator over two keyed shards, a restricted role querying `spans` with an alias
/// evaluates its row policy before the caller's `WHERE` pre-filter on every shard, including when
/// a non-matching span with non-numeric column values resides on the other shard.
#[test]
fn coord_span_prefilter_applies_row_policy_before_where_across_shards() {
    let dir = make_temp_dir("coord_span_rls_prefilter");
    let admin_key = "coord_rls_prefilter_admin_key";
    let scoped_key = "coord_rls_prefilter_scoped_key";
    let shard_keys = dir.join("shard_keys.txt");
    std::fs::write(&shard_keys, format!("admin:{admin_key}\nscoped:{scoped_key}\n")).unwrap();
    let coord_keys = dir.join("coord_keys.json");
    std::fs::write(
        &coord_keys,
        format!(
            r#"[
  {{"role":"admin","api_key":"{admin_key}","is_admin":true,"can_write":true}},
  {{"role":"scoped","api_key":"{scoped_key}","is_admin":false,"can_write":false,"tenant_scopes":{{"project_id":["alpha"]}}}}
]"#
        ),
    )
    .unwrap();
    let (_s0, a0) = spawn_keyed_shard(&dir, "s0", &shard_keys);
    let (_s1, a1) = spawn_keyed_shard(&dir, "s1", &shard_keys);
    let shards = [a0.clone(), a1.clone()];
    let keys_arg = coord_keys.to_str().unwrap().to_string();
    let coord_args = ["--api-keys-file", keys_arg.as_str()];
    let (_coord, coord_addr) = spawn_coordinator(&shards, &coord_args);
    let admin = format!("Bearer {admin_key}");
    let scoped = format!("Bearer {scoped_key}");

    // Configure role and row policy on both shards.
    for shard_addr in [&a0, &a1] {
        for sql in [
            "GRANT SELECT ON spans TO scoped",
            "CREATE POLICY p_alpha ON spans FOR scoped USING (project_id = 'alpha')",
        ] {
            let body = format!(
                r#"{{"query":{}}}"#,
                trajectdb::codec::json::JsonValue::String(sql.into()).to_canonical_string()
            );
            let (st, resp) = request_with_key(shard_addr, "POST", "/api/v1/query", &admin, &body);
            assert_eq!(st, 200, "setup '{sql}' on {shard_addr} failed: {resp}");
        }
    }

    // Pick one trace_id routing to shard 0 (visible alpha span) and one routing to shard 1
    // (filtered-out beta span with non-numeric user_id and model).
    let ring =
        trajectdb::cluster::coordinator::parse_shard_spec(&format!("0=http://{a0},1=http://{a1}"))
            .unwrap();
    let shard_of = |key: &str| {
        ring.route(&trajectdb::cluster::sharding::canonical_shard_key(key))
            .map(|sg| sg.shard_id)
            .unwrap()
    };
    let trace_s0 = (1u128..)
        .map(|n| format!("{:032x}", 0x7a00_0000_0000_0000_0000_0000_0000_0000u128 + n))
        .find(|t| shard_of(t) == 0)
        .unwrap();
    let trace_s1 = (1u128..)
        .map(|n| format!("{:032x}", 0x7a00_0000_0000_0000_0000_0000_0000_0000u128 + n))
        .find(|t| shard_of(t) == 1)
        .unwrap();

    let ingest_body = format!(
        r#"{{"spans":[
  {{"trace_id":"{trace_s0}","span_id":"0000000000000001","name":"s-alpha","model":"7","user_id":"user-1","start_ns":1700000000000000001,"end_ns":1700000000000000002,"attributes":{{"project_id":"alpha"}}}},
  {{"trace_id":"{trace_s1}","span_id":"0000000000000002","name":"s-beta","model":"gpt-4o","user_id":"user-beta@example.com","start_ns":1700000000000000003,"end_ns":1700000000000000004,"attributes":{{"project_id":"beta"}}}}
]}}"#
    );
    let (st, resp) = request_with_key(&coord_addr, "POST", "/api/v1/spans", &admin, &ingest_body);
    assert!((200..300).contains(&st), "ingest spans via coordinator: {st} {resp}");

    // Confirm the two spans actually landed on distinct shards.
    for (shard_addr, expected_cnt) in [(&a0, "1"), (&a1, "1")] {
        let (st_c, resp_c) = request_with_key(
            shard_addr,
            "POST",
            "/api/v1/query",
            &admin,
            r#"{"query":"SELECT count() AS c FROM spans"}"#,
        );
        assert_eq!(st_c, 200, "shard count on {shard_addr}: {resp_c}");
        assert_eq!(query_rows(&resp_c), vec![vec![expected_cnt.to_string()]]);
    }

    // Query through the coordinator as `scoped`: both aliased predicates succeed cleanly.
    let (st1, body1) = request_with_key(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &scoped,
        r#"{"query":"SELECT count(*) AS c FROM spans AS s WHERE s.project_id <> 'alpha' AND s.start_ns > s.user_id"}"#,
    );
    assert_eq!(st1, 200, "coordinator aliased timestamp predicate failed: {body1}");
    assert_eq!(query_rows(&body1), vec![vec!["0".to_string()]]);

    let (st2, body2) = request_with_key(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &scoped,
        r#"{"query":"SELECT count() AS c FROM spans AS s WHERE s.model > 5"}"#,
    );
    assert_eq!(st2, 200, "coordinator aliased numeric predicate failed: {body2}");
    assert_eq!(query_rows(&body2), vec![vec!["1".to_string()]]);

    // Positive control: unrestricted admin sees the non-numeric model on shard 1 and gets 22P02.
    let (st_adm, body_adm) = request_with_key(
        &coord_addr,
        "POST",
        "/api/v1/query",
        &admin,
        r#"{"query":"SELECT count() AS c FROM spans AS s WHERE s.model > 5"}"#,
    );
    assert_ne!(st_adm, 200, "unrestricted admin should fail on non-numeric model: {body_adm}");
    assert!(body_adm.contains("22P02"), "expected 22P02 for admin, got {body_adm}");

    let _ = std::fs::remove_dir_all(&dir);
}


/// 3 servers with different users/sessions and `end_users,trace_sessions` in
/// `--broadcast-dimension-tables`: subquery JOIN, CTE JOIN, and direct JOIN must merge across all
/// 3 servers when no custom table of that name exists, and read the custom broadcast table when
/// a custom table of that name exists.
#[test]
fn e2e_broadcast_dimension_end_users_and_trace_sessions_join() {
    let dir = make_temp_dir("bcast_end_users_sessions");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(
        &[a0.clone(), a1.clone(), a2.clone()],
        &health,
        &["--broadcast-dimension-tables", "end_users,trace_sessions"],
    );

    // Pick 3 trace_ids that land on all 3 distinct shards (0, 1, 2).
    let ring = trajectdb::cluster::coordinator::parse_shard_spec(&format!(
        "0=http://{a0},1=http://{a1},2=http://{a2}"
    ))
    .unwrap();
    let mut tids = [String::new(), String::new(), String::new()];
    for n in 1u128..100_000 {
        let tid = format!("{:032x}", 0x1111_0000_0000_0000_0000_0000_0000_0000u128 + n);
        let sid = ring
            .route(&trajectdb::cluster::sharding::canonical_shard_key(&tid))
            .unwrap()
            .shard_id as usize;
        if tids[sid].is_empty() {
            tids[sid] = tid;
            if tids.iter().all(|s| !s.is_empty()) {
                break;
            }
        }
    }
    assert!(tids.iter().all(|s| !s.is_empty()));

    for (idx, tid) in tids.iter().enumerate() {
        let body = format!(
            r#"{{"spans":[{{"trace_id":"{tid}","span_id":"{:016x}","name":"sp_{idx}","kind":"llm","user_id":"user_{idx}","session_id":"sess_{idx}","start_ns":1000,"end_ns":2000}}]}}"#,
            idx + 1
        );
        let (st, resp) = http_request(&coord, "POST", "/api/v1/spans", &body);
        assert!((200..300).contains(&st), "ingest span {idx}: {st} {resp}");
    }
    // Verify each of the 3 shards holds exactly 1 span (different users across all 3 servers).
    for (idx, shard_addr) in [&a0, &a1, &a2].iter().enumerate() {
        let (st, resp) = http_request(
            shard_addr,
            "POST",
            "/api/v1/query",
            r#"{"query":"SELECT count(*) FROM spans"}"#,
        );
        assert_eq!(st, 200, "shard {idx} count: {resp}");
        assert_eq!(query_rows(&resp), vec![vec!["1".to_string()]], "shard {idx}");
    }

    let query_count = |sql: &str| -> u64 {
        let body = format!(r#"{{"query":"{sql}"}}"#);
        let (st, resp) = http_request(&coord, "POST", "/api/v1/query", &body);
        assert_eq!(st, 200, "{sql}: {resp}");
        query_rows(&resp)[0][0].parse().unwrap()
    };

    // Part A: Without custom tables named `end_users` / `trace_sessions` -> all 3 users/sessions.
    assert_eq!(
        query_count("SELECT count(*) FROM spans s JOIN (SELECT user_id FROM end_users) u ON s.user_id = u.user_id"),
        3
    );
    assert_eq!(
        query_count("WITH u AS (SELECT user_id FROM end_users) SELECT count(*) FROM spans s JOIN u ON s.user_id = u.user_id"),
        3
    );
    assert_eq!(
        query_count("SELECT count(*) FROM spans s JOIN end_users u ON s.user_id = u.user_id"),
        3
    );
    assert_eq!(
        query_count("SELECT count(*) FROM spans s JOIN (SELECT conversation_id FROM trace_sessions) c ON s.session_id = c.conversation_id"),
        3
    );
    assert_eq!(
        query_count("WITH c AS (SELECT conversation_id FROM trace_sessions) SELECT count(*) FROM spans s JOIN c ON s.session_id = c.conversation_id"),
        3
    );
    assert_eq!(
        query_count("SELECT count(*) FROM spans s JOIN trace_sessions c ON s.session_id = c.conversation_id"),
        3
    );
    // Direct, subquery, and CTE JOIN between `end_users` and `trace_sessions` when BOTH names
    // are in `--broadcast-dimension-tables`: must merge all 3 servers, not cut to 1 shard.
    assert_eq!(
        query_count("SELECT count(*) FROM end_users u JOIN trace_sessions s ON u.user_id = s.user_id"),
        3
    );
    assert_eq!(
        query_count("SELECT count(*) FROM (SELECT user_id FROM end_users) u JOIN (SELECT user_id FROM trace_sessions) s ON u.user_id = s.user_id"),
        3
    );
    assert_eq!(
        query_count("WITH u AS (SELECT user_id FROM end_users), s AS (SELECT user_id FROM trace_sessions) SELECT count(*) FROM u JOIN s ON u.user_id = s.user_id"),
        3
    );

    // Part B: With custom tables named `end_users` and `trace_sessions` replicated as broadcast
    // dimension tables holding 2 of the 3 users/sessions -> all 3 query forms return 2.
    for ddl in [
        "CREATE TABLE end_users (user_id String) ENGINE = MergeTree ORDER BY user_id",
        "CREATE TABLE trace_sessions (conversation_id String) ENGINE = MergeTree ORDER BY conversation_id",
    ] {
        let (st, resp) = http_request(&coord, "POST", "/api/v1/query", &format!(r#"{{"query":"{ddl}"}}"#));
        assert_eq!(st, 200, "{ddl}: {resp}");
    }
    for shard_addr in [&a0, &a1, &a2] {
        for ins in [
            "INSERT INTO end_users (user_id) VALUES ('user_0'), ('user_1')",
            "INSERT INTO trace_sessions (conversation_id) VALUES ('sess_0'), ('sess_1')",
        ] {
            let (st, resp) = http_request(shard_addr, "POST", "/api/v1/query", &format!(r#"{{"query":"{ins}"}}"#));
            assert_eq!(st, 200, "{ins} on {shard_addr}: {resp}");
        }
    }
    assert_eq!(
        query_count("SELECT count(*) FROM spans s JOIN (SELECT user_id FROM end_users) u ON s.user_id = u.user_id"),
        2
    );
    assert_eq!(
        query_count("WITH u AS (SELECT user_id FROM end_users) SELECT count(*) FROM spans s JOIN u ON s.user_id = u.user_id"),
        2
    );
    assert_eq!(
        query_count("SELECT count(*) FROM spans s JOIN end_users u ON s.user_id = u.user_id"),
        2
    );
    assert_eq!(
        query_count("SELECT count(*) FROM spans s JOIN (SELECT conversation_id FROM trace_sessions) c ON s.session_id = c.conversation_id"),
        2
    );
    assert_eq!(
        query_count("WITH c AS (SELECT conversation_id FROM trace_sessions) SELECT count(*) FROM spans s JOIN c ON s.session_id = c.conversation_id"),
        2
    );
    assert_eq!(
        query_count("SELECT count(*) FROM spans s JOIN trace_sessions c ON s.session_id = c.conversation_id"),
        2
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_dictionary_functions_refused_in_derived_and_shuffle() {
    let dir = make_temp_dir("coord_dict_refuse");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (_c, coord) = spawn_coord_with_health(&[a0, a1], &health, &[]);

    // Create and populate dictionary `model_pricing`.
    let (st, resp) = http_request(
        &coord,
        "POST",
        "/api/v1/query",
        r#"{"query":"CREATE DICTIONARY model_pricing (key String, tier String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())"}"#,
    );
    assert_eq!(st, 200, "CREATE DICTIONARY failed: {resp}");
    let (st, resp) = http_request(
        &coord,
        "POST",
        "/api/v1/dictionaries/model_pricing/rows",
        r#"{"rows":[{"key":"gpt-4o","tier":"premium"},{"key":"u_alpha","tier":"vip"}]}"#,
    );
    assert!((200..300).contains(&st), "populate dict rows: {st} {resp}");

    // Seed spans, memories, and scores through the coordinator across shards.
    let tid1 = "0000000000000000000000000000aa01";
    let tid2 = "0000000000000000000000000000bb02";
    for (tid, sid, uid) in [
        (tid1, "000000000000aa01", "u_alpha"),
        (tid2, "000000000000bb02", "u_beta"),
    ] {
        let span_body = format!(
            r#"{{"spans":[{{"trace_id":"{tid}","span_id":"{sid}","name":"llm","kind":"LLM","model":"gpt-4o","user_id":"{uid}","start_ns":1731844800000000000,"end_ns":1731844800001000000,"status":"OK"}}]}}"#
        );
        let (st, resp) = http_request(&coord, "POST", "/api/v1/spans", &span_body);
        assert!((200..300).contains(&st), "ingest span: {st} {resp}");

        let mem_body = format!(
            r#"{{"user_id":"{uid}","content":"likes concise answers","memory_type":"semantic"}}"#
        );
        let (st, resp) = http_request(&coord, "POST", "/api/v1/memories", &mem_body);
        assert!((200..300).contains(&st), "store memory: {st} {resp}");

        let score_body = format!(
            r#"{{"trace_id":"{tid}","name":"quality","value_num":0.9,"source":"HEURISTIC"}}"#
        );
        let (st, resp) = http_request(&coord, "POST", "/api/v1/scores", &score_body);
        assert!((200..300).contains(&st), "store score: {st} {resp}");
    }

    let run_sql = |sql: &str| -> (u16, String) {
        let body = format!(
            r#"{{"query":{}}}"#,
            trajectdb::codec::json::JsonValue::String(sql.into()).to_canonical_string()
        );
        http_request(&coord, "POST", "/api/v1/query", &body)
    };

    // Queries evaluated on the coordinator (derived outer + shuffle join + shuffle entity) MUST return 400
    // and must not include the dictionary name in the error message.
    let refused_queries = [
        // Derived table outer query
        "SELECT dictGetString('model_pricing', 'tier', m) FROM (SELECT model AS m FROM spans)",
        "SELECT m FROM (SELECT model AS m FROM spans) WHERE dictHas('model_pricing', m) = 1",
        // Cross-shard JOIN (SELECT, WHERE, ON)
        "SELECT s.model, dictGetString('model_pricing', 'tier', s.model) FROM spans s JOIN memories m ON s.user_id = m.user_id",
        "SELECT s.model FROM spans s JOIN memories m ON s.user_id = m.user_id WHERE dictHas('model_pricing', s.model) = 1",
        "SELECT s.model FROM spans s JOIN memories m ON s.user_id = m.user_id AND dictHas('model_pricing', s.model) = 1",
        // CTE over cross-shard JOIN
        "WITH j AS (SELECT s.model AS m, dictGetString('model_pricing', 'tier', s.model) AS t FROM spans s JOIN memories m ON s.user_id = m.user_id) SELECT m, t FROM j",
        // JOIN subquery
        "SELECT s.model FROM spans s JOIN (SELECT user_id, dictGetString('model_pricing', 'tier', user_id) AS t FROM memories) m ON s.user_id = m.user_id",
        // Entity shuffle (FROM users)
        "SELECT user_id, dictGetString('model_pricing', 'tier', user_id) FROM users",
        "SELECT user_id FROM users WHERE dictHas('model_pricing', user_id) = 1",
        // Trace-colocated join with only count(*) routes through shuffle and is refused
        "SELECT count(*) FROM spans s JOIN scores c ON s.trace_id = c.trace_id WHERE dictHas('model_pricing', s.model) = 1",
    ];
    for sql in refused_queries {
        let (st, resp) = run_sql(sql);
        assert_eq!(st, 400, "expected 400 for `{sql}`, got {st}: {resp}");
        assert!(
            !resp.contains("model_pricing"),
            "refusal for `{sql}` must not name the dictionary: {resp}"
        );
    }

    // Shard-evaluated queries stay 200: plain spans, pinned-trace join, and spans/scores join with avg.
    let allowed_queries = [
        "SELECT model, dictGetString('model_pricing', 'tier', model) AS tier FROM spans",
        &format!(
            "SELECT s.model, dictGetString('model_pricing', 'tier', s.model) AS tier FROM spans s JOIN scores c ON s.trace_id = c.trace_id WHERE s.trace_id = '{tid1}'"
        ),
        "SELECT dictGetString('model_pricing', 'tier', s.model) AS tier, avg(c.value_num) AS a FROM spans s JOIN scores c ON s.trace_id = c.trace_id GROUP BY tier",
    ];
    for sql in allowed_queries {
        let (st, resp) = run_sql(sql);
        assert_eq!(st, 200, "expected 200 for shard-local `{sql}`, got {st}: {resp}");
        assert!(
            resp.contains("premium"),
            "expected dictionary value 'premium' in `{sql}`: {resp}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn forest_refused() {
    use trajectdb::codec::json::JsonValue;

    let dir = make_temp_dir("coord_forest_refused");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

    // Seed 8 traces in prompt_group 'g' across both shards (reward 0 on one shard, 1 on the other).
    for i in 1..=8u64 {
        let tid = format!("{:032x}", u128::from(i) * 0x9e37_79b9_7f4a_7c15_u128);
        let sid = format!("{:016x}", i);
        let sp = format!(
            r#"[{{"trace_id":"{tid}","span_id":"{sid}","name":"turn","kind":"LLM","start_ns":1000,"end_ns":2000,"input_messages":[{{"role":"user","content":"Q"}}],"output_text":"ans_{i}"}}]"#
        );
        let (st, b) = http_request(&coord, "POST", "/api/v1/spans/batch", &sp);
        assert!((200..=299).contains(&st), "seed span {i} failed ({st}): {b}");
    }
    let mut on_s0 = 0usize;
    let mut on_s1 = 0usize;
    for i in 1..=8u64 {
        let tid = format!("{:032x}", u128::from(i) * 0x9e37_79b9_7f4a_7c15_u128);
        let c0 = count_rows(&a0, &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'"));
        let reward = if c0 > 0 {
            on_s0 += 1;
            0.0
        } else {
            on_s1 += 1;
            1.0
        };
        let sig = format!(
            r#"{{"signal_id":"sig_{i}","trace_id":"{tid}","rollout_group_id":"g","outcome_reward":{reward}}}"#
        );
        let (st, b) = http_request(&coord, "POST", "/api/v1/rl/signals", &sig);
        assert!((200..=299).contains(&st), "seed rl signal {i} failed ({st}): {b}");
    }
    assert!(on_s0 > 0 && on_s1 > 0, "traces must span both shards: s0={on_s0} s1={on_s1}");

    let q_forest = r#"{"query":"SELECT * FROM ROLLOUT_FOREST(prompt_group = 'g')"}"#;
    let (st_q, body_q) = http_request(&coord, "POST", "/api/v1/query", q_forest);
    assert_eq!(
        st_q, 400,
        "SQL ROLLOUT_FOREST(prompt_group='g') through coordinator must return 400, got {st_q}: {body_q}"
    );
    assert!(
        body_q.contains("prompt group"),
        "ROLLOUT_FOREST refusal should include the route reason: {body_q}"
    );

    let (st_fl, body_fl) = http_request(&coord, "POST", "/api/v1/flight/query", q_forest);
    assert_eq!(
        st_fl, 400,
        "Arrow SQL ROLLOUT_FOREST(prompt_group='g') must return 400, got {st_fl}: {body_fl}"
    );

    let q_join = r#"{"query":"SELECT f.node_hash, s.name FROM ROLLOUT_FOREST(prompt_group = 'g') f JOIN spans s ON f.trace_id = s.trace_id"}"#;
    let (st_jn, body_jn) = http_request(&coord, "POST", "/api/v1/query", q_join);
    assert_eq!(
        st_jn, 400,
        "JOIN with ROLLOUT_FOREST(prompt_group='g') must return 400, got {st_jn}: {body_jn}"
    );

    // Bare ROLLOUT_FOREST() and bare rollout_forest also return 400 when no custom table of that name exists.
    for bare_q in [
        r#"{"query":"SELECT * FROM ROLLOUT_FOREST()"}"#,
        r#"{"query":"SELECT * FROM rollout_forest"}"#,
    ] {
        let (st_b, body_b) = http_request(&coord, "POST", "/api/v1/query", bare_q);
        assert_eq!(
            st_b, 400,
            "bare ROLLOUT_FOREST without a custom table must return 400 for {bare_q}, got {st_b}: {body_b}"
        );
        assert!(
            body_b.contains("prompt group"),
            "bare ROLLOUT_FOREST refusal should include the route reason: {body_b}"
        );
    }

    // Positive control: a custom table literally named `rollout_forest` queried without arguments still works.
    let (st_ct, body_ct) = http_request(
        &coord,
        "POST",
        "/api/v1/query",
        r#"{"query":"CREATE TABLE rollout_forest (trace_id String, id Int64) ENGINE = MergeTree() ORDER BY id"}"#,
    );
    assert_eq!(st_ct, 200, "create custom table rollout_forest: {body_ct}");
    let (st_in, body_in) = http_request(
        &coord,
        "POST",
        "/api/v1/query",
        r#"{"query":"INSERT INTO rollout_forest VALUES ('00000000000000000000000000000001', 1), ('00000000000000000000000000000002', 2)"}"#,
    );
    assert_eq!(st_in, 200, "insert into custom rollout_forest: {body_in}");
    let (st_rd, body_rd) = http_request(
        &coord,
        "POST",
        "/api/v1/query",
        r#"{"query":"SELECT id FROM rollout_forest ORDER BY id"}"#,
    );
    assert_eq!(st_rd, 200, "select from custom rollout_forest: {body_rd}");
    let parsed = json::parse(&body_rd).unwrap();
    let rows = parsed.get("rows").and_then(JsonValue::as_array).unwrap();
    assert_eq!(rows.len(), 2, "custom table rollout_forest must return both rows: {body_rd}");

    // Caller permission check runs before the multi-shard 400 refusal: an ungranted role gets 403.
    let query_with_key = |addr: &str, key: &str, sql: &str| -> (u16, String) {
        let body = format!(
            r#"{{"query":{}}}"#,
            JsonValue::String(sql.into()).to_canonical_string()
        );
        let (st, _, b) = http_raw(
            addr,
            "POST",
            "/api/v1/query",
            &[("X-API-Key", key)],
            body.as_bytes(),
        );
        (st, String::from_utf8_lossy(&b).into_owned())
    };
    for sa in [&a0, &a1] {
        let (st, b) = http_request(
            sa,
            "POST",
            "/api/v1/query",
            r#"{"query":"CREATE ROLE owner_su SUPERUSER API_KEY 'sk-su'"}"#,
        );
        assert_eq!(st, 200, "create superuser on {sa} failed ({st}): {b}");
        let (st, b) = query_with_key(sa, "sk-su", "CREATE ROLE no_spans_reader API_KEY 'sk-denied'");
        assert_eq!(st, 200, "create ungranted role on {sa} failed ({st}): {b}");
    }
    let (st_unauth, body_unauth) = http_request(&coord, "POST", "/api/v1/query", q_forest);
    assert_eq!(
        st_unauth, 401,
        "unauthenticated query on ROLLOUT_FOREST(...) must get 401, got {st_unauth}: {body_unauth}"
    );
    let (st_dn, body_dn) = query_with_key(
        &coord,
        "sk-denied",
        "SELECT * FROM ROLLOUT_FOREST(prompt_group = 'g')",
    );
    assert_eq!(
        st_dn, 403,
        "ungranted role querying ROLLOUT_FOREST(...) must get 403, got {st_dn}: {body_dn}"
    );
    let (st_su, body_su) = query_with_key(
        &coord,
        "sk-su",
        "SELECT * FROM ROLLOUT_FOREST(prompt_group = 'g')",
    );
    assert_eq!(
        st_su, 400,
        "authorized role querying ROLLOUT_FOREST(...) must still get 400, got {st_su}: {body_su}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn sql_insert_with_dict_get_routes_to_owner_shard_and_keeps_shard_parity() {
    let dir = make_temp_dir("tdb_dict_insert_route");
    let (s0, a0) = spawn_shard(&dir, "s0");
    let (s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (c1, coord) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health, &[]);

    let sql = |addr: &str, q: &str| -> (u16, String) {
        let body = format!(
            r#"{{"query":{}}}"#,
            json::JsonValue::String(q.into()).to_canonical_string()
        );
        http_request(addr, "POST", "/api/v1/query", &body)
    };
    let count_sql = |addr: &str, q: &str| -> i64 {
        let (st, b) = sql(addr, q);
        assert_eq!(st, 200, "count query on {addr} failed ({st}): {q} => {b}");
        query_rows(&b)[0][0]
            .parse::<i64>()
            .unwrap_or_else(|e| panic!("non-integer count for {q}: {b} ({e})"))
    };

    // Determine one trace owned by shard 0 and distinct traces owned by shard 1.
    let ring = trajectdb::cluster::coordinator::parse_shard_spec(&format!(
        "0=http://{a0},1=http://{a1}"
    ))
    .expect("parse 2-shard ring");
    let mut s0_traces = Vec::new();
    let mut s1_traces = Vec::new();
    for i in 1u128..5000 {
        let tid = format!("{:032x}", 0x7100_0000_0000_0000u128 + i);
        let key = trajectdb::cluster::sharding::canonical_shard_key(&tid);
        match ring.route(&key).map(|sg| sg.shard_id) {
            Some(0) if s0_traces.len() < 4 => s0_traces.push(tid),
            Some(1) if s1_traces.len() < 12 => s1_traces.push(tid),
            _ => {}
        }
        if s0_traces.len() >= 4 && s1_traces.len() >= 12 {
            break;
        }
    }
    assert!(s0_traces.len() >= 4 && s1_traces.len() >= 12);

    // 1. Set up TRAJECTDB() string & float dictionaries, plus a dictionary over a table
    //    without a routing column (stored only on shard 0).
    let (st, b) = sql(
        &coord,
        "CREATE DICTIONARY labels (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())",
    );
    assert_eq!(st, 200, "CREATE DICTIONARY labels: {b}");
    let (st, b) = http_request(
        &coord,
        "POST",
        "/api/v1/dictionaries/labels/rows",
        r#"{"rows":[{"key":"a","value":"good"},{"key":"b","value":"beta"}]}"#,
    );
    assert!((200..300).contains(&st), "upsert labels: {st} {b}");

    let (st, b) = sql(
        &coord,
        "CREATE DICTIONARY weights (key String, score Float64) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())",
    );
    assert_eq!(st, 200, "CREATE DICTIONARY weights: {b}");
    let (st, b) = http_request(
        &coord,
        "POST",
        "/api/v1/dictionaries/weights/rows",
        r#"{"rows":[{"key":"w1","score":0.875}]}"#,
    );
    assert!((200..300).contains(&st), "upsert weights: {st} {b}");

    let (st, b) = sql(
        &coord,
        "CREATE TABLE lookup_no_route (key String, label String) ENGINE=MergeTree ORDER BY key",
    );
    assert_eq!(st, 200, "CREATE TABLE lookup_no_route: {b}");
    let (st, b) = sql(
        &coord,
        "INSERT INTO lookup_no_route (key, label) VALUES ('k1', 'only_on_shard0')",
    );
    assert_eq!(st, 200, "INSERT lookup_no_route: {b}");
    assert_eq!(count_sql(&a0, "SELECT count() FROM lookup_no_route"), 1);
    assert_eq!(count_sql(&a1, "SELECT count() FROM lookup_no_route"), 0);
    for addr in [&a0, &a1] {
        let (st, b) = sql(
            addr,
            "CREATE DICTIONARY tbl_labels (key String, label String) PRIMARY KEY key SOURCE(TRAJECTDB(TABLE 'lookup_no_route')) LAYOUT(HASHED())",
        );
        assert_eq!(st, 200, "CREATE DICTIONARY tbl_labels on {addr}: {b}");
    }

    // 2. Trigger for spans (trace owned by shard 1).
    let t_span = &s1_traces[0];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name) VALUES ('{t_span}', '0000000000000101', dictGet('labels', 'value', 'a'))"
        ),
    );
    assert_eq!(st, 200, "INSERT spans dictGet: {b}");
    assert_eq!(
        count_sql(&a0, &format!("SELECT count() FROM spans WHERE trace_id = '{t_span}'")),
        0,
        "span owned by shard 1 must not be stored on shard 0"
    );
    assert_eq!(
        count_sql(&a1, &format!("SELECT count() FROM spans WHERE trace_id = '{t_span}'")),
        1,
        "span owned by shard 1 must be stored on shard 1"
    );
    let (st, b) = sql(
        &coord,
        &format!("SELECT name FROM spans WHERE trace_id = '{t_span}'"),
    );
    assert_eq!(st, 200, "read span via coord: {b}");
    assert_eq!(query_rows(&b), vec![vec!["good".to_string()]]);

    // 3. Trigger for scores (trace owned by shard 1).
    let t_score = &s1_traces[1];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{t_score}', 'q1', 0.9, dictGet('labels', 'value', 'a'))"
        ),
    );
    assert_eq!(st, 200, "INSERT scores dictGet: {b}");
    assert_eq!(
        count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_score}'")),
        0,
        "score owned by shard 1 must not be stored on shard 0"
    );
    assert_eq!(
        count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_score}'")),
        1,
        "score owned by shard 1 must be stored on shard 1"
    );
    let (st, b) = sql(
        &coord,
        &format!("SELECT comment FROM scores WHERE trace_id = '{t_score}' AND name = 'q1'"),
    );
    assert_eq!(st, 200, "read score via coord: {b}");
    assert_eq!(query_rows(&b), vec![vec!["good".to_string()]]);

    // 4. Trigger for annotations (trace owned by shard 1).
    let t_ann = &s1_traces[2];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO annotations (trace_id, name, value, comment) VALUES ('{t_ann}', 'ann1', 0.5, dictGet('labels', 'value', 'b'))"
        ),
    );
    assert_eq!(st, 200, "INSERT annotations dictGet: {b}");
    assert_eq!(
        count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_ann}'")),
        0,
        "annotation owned by shard 1 must not be stored on shard 0"
    );
    assert_eq!(
        count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_ann}'")),
        1,
        "annotation owned by shard 1 must be stored on shard 1"
    );
    let (st, b) = sql(
        &coord,
        &format!("SELECT comment FROM scores WHERE trace_id = '{t_ann}' AND name = 'ann1'"),
    );
    assert_eq!(st, 200, "read annotation via coord: {b}");
    assert_eq!(query_rows(&b), vec![vec!["beta".to_string()]]);

    // 5. Two rows, two owners in one statement.
    let t_two_0 = &s0_traces[0];
    let t_two_1 = &s1_traces[3];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{t_two_0}', 'q_two', 0.4, dictGet('labels', 'value', 'a')), ('{t_two_1}', 'q_two', 0.6, dictGet('labels', 'value', 'b'))"
        ),
    );
    assert_eq!(st, 200, "INSERT two rows two owners: {b}");
    assert_eq!(count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_two_0}'")), 1);
    assert_eq!(count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_two_0}'")), 0);
    assert_eq!(count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_two_1}'")), 0);
    assert_eq!(count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_two_1}'")), 1);
    let (st, b) = sql(
        &coord,
        &format!("SELECT comment FROM scores WHERE trace_id = '{t_two_0}'"),
    );
    assert_eq!(st, 200);
    assert_eq!(query_rows(&b), vec![vec!["good".to_string()]]);
    let (st, b) = sql(
        &coord,
        &format!("SELECT comment FROM scores WHERE trace_id = '{t_two_1}'"),
    );
    assert_eq!(st, 200);
    assert_eq!(query_rows(&b), vec![vec!["beta".to_string()]]);

    // 6. dictGetFloat64 into value.
    let t_float = &s1_traces[4];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO scores (trace_id, name, value) VALUES ('{t_float}', 'q_float', dictGetFloat64('weights', 'score', 'w1'))"
        ),
    );
    assert_eq!(st, 200, "INSERT dictGetFloat64: {b}");
    assert_eq!(count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_float}'")), 0);
    assert_eq!(count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_float}'")), 1);
    let (st, b) = sql(
        &coord,
        &format!("SELECT value_num FROM scores WHERE trace_id = '{t_float}' AND name = 'q_float'"),
    );
    assert_eq!(st, 200, "read float score: {b}");
    let got_val: f64 = query_rows(&b)[0][0].parse().expect("parse float score");
    assert!((got_val - 0.875).abs() < 1e-9, "expected 0.875, got {got_val}");

    // 7. Dictionary over a table without routing column (populated only on shard 0).
    let t_tbl_dict = &s1_traces[5];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{t_tbl_dict}', 'q_tbl', 0.7, dictGet('tbl_labels', 'label', 'k1'))"
        ),
    );
    assert_eq!(st, 200, "INSERT table-backed dict: {b}");
    assert_eq!(count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_tbl_dict}'")), 0);
    assert_eq!(count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_tbl_dict}'")), 1);
    let (st, b) = sql(
        &coord,
        &format!("SELECT comment FROM scores WHERE trace_id = '{t_tbl_dict}' AND name = 'q_tbl'"),
    );
    assert_eq!(st, 200);
    assert_eq!(query_rows(&b), vec![vec!["only_on_shard0".to_string()]]);

    // 8. As today: now() in start_ns (nanoseconds, not seconds) + toString(123) as span_id.
    let t_now = &s1_traces[6];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, start_ns) VALUES ('{t_now}', toString(123), dictGet('labels', 'value', 'a'), now())"
        ),
    );
    assert_eq!(st, 200, "INSERT spans now() + toString(123): {b}");
    assert_eq!(count_sql(&a0, &format!("SELECT count() FROM spans WHERE trace_id = '{t_now}'")), 0);
    assert_eq!(count_sql(&a1, &format!("SELECT count() FROM spans WHERE trace_id = '{t_now}'")), 1);
    let (st, b) = sql(
        &coord,
        &format!("SELECT span_id, name, start_ns FROM spans WHERE trace_id = '{t_now}'"),
    );
    assert_eq!(st, 200, "read now/toString span: {b}");
    let rows = query_rows(&b);
    assert_eq!(rows.len(), 1, "expected 1 row: {b}");
    assert_eq!(rows[0][0], "123", "toString(123) must stay string '123': {b}");
    assert_eq!(rows[0][1], "good", "dictGet value mismatch: {b}");
    let start_ns: i64 = rows[0][2].parse().expect("parse start_ns");
    assert!(
        start_ns > 1_000_000_000_000_000_000,
        "now() in start_ns must be in nanoseconds, got {start_ns}"
    );

    // 9. As today: mixed-case column Trace_ID.
    let t_case = &s1_traces[7];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO spans (Trace_ID, Span_ID, Name) VALUES ('{t_case}', '0000000000000109', dictGet('labels', 'value', 'b'))"
        ),
    );
    assert_eq!(st, 200, "INSERT spans Trace_ID: {b}");
    assert_eq!(count_sql(&a0, &format!("SELECT count() FROM spans WHERE trace_id = '{t_case}'")), 0);
    assert_eq!(count_sql(&a1, &format!("SELECT count() FROM spans WHERE trace_id = '{t_case}'")), 1);
    let (st, b) = sql(
        &coord,
        &format!("SELECT name FROM spans WHERE trace_id = '{t_case}'"),
    );
    assert_eq!(st, 200);
    assert_eq!(query_rows(&b), vec![vec!["beta".to_string()]]);

    // 10. As today: unknown score source 'my_tool' becomes HEURISTIC.
    let t_src = &s1_traces[8];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO scores (trace_id, name, value, source, comment) VALUES ('{t_src}', 'q_src', 0.8, 'my_tool', dictGet('labels', 'value', 'a'))"
        ),
    );
    assert_eq!(st, 200, "INSERT scores source 'my_tool': {b}");
    assert_eq!(count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_src}'")), 0);
    assert_eq!(count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_src}'")), 1);
    let (st, b) = sql(
        &coord,
        &format!("SELECT source, comment FROM scores WHERE trace_id = '{t_src}' AND name = 'q_src'"),
    );
    assert_eq!(st, 200, "read source 'my_tool': {b}");
    assert_eq!(
        query_rows(&b),
        vec![vec!["HEURISTIC".to_string(), "good".to_string()]]
    );

    // 11. As today: same span twice replaces -> 1 row on owner.
    let t_dup_span = &s1_traces[9];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name) VALUES ('{t_dup_span}', '0000000000000111', dictGet('labels', 'value', 'a'))"
        ),
    );
    assert_eq!(st, 200, "first span insert: {b}");
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name) VALUES ('{t_dup_span}', '0000000000000111', dictGet('labels', 'value', 'b'))"
        ),
    );
    assert_eq!(st, 200, "second span insert: {b}");
    assert_eq!(count_sql(&a0, &format!("SELECT count() FROM spans WHERE trace_id = '{t_dup_span}'")), 0);
    assert_eq!(count_sql(&a1, &format!("SELECT count() FROM spans WHERE trace_id = '{t_dup_span}'")), 1);
    let (st, b) = sql(
        &coord,
        &format!("SELECT name FROM spans WHERE trace_id = '{t_dup_span}'"),
    );
    assert_eq!(st, 200);
    assert_eq!(query_rows(&b), vec![vec!["beta".to_string()]]);

    // 12. As today: same score twice (no own ID, no Idempotency-Key) -> 2 rows on owner.
    let t_dup_score = &s1_traces[10];
    let dup_score_sql = format!(
        "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{t_dup_score}', 'q_dup', 0.9, dictGet('labels', 'value', 'a'))"
    );
    let (st, b) = sql(&coord, &dup_score_sql);
    assert_eq!(st, 200, "first score insert: {b}");
    let (st, b) = sql(&coord, &dup_score_sql);
    assert_eq!(st, 200, "second score insert: {b}");
    assert_eq!(count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_dup_score}'")), 0);
    assert_eq!(count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_dup_score}'")), 2);

    // 13. As today: customer table named eval_results stays as customer table.
    let (st, b) = sql(
        &coord,
        "CREATE TABLE eval_results (k String, v String) ENGINE=MergeTree ORDER BY k",
    );
    assert_eq!(st, 200, "CREATE TABLE eval_results: {b}");
    let (st, b) = sql(
        &coord,
        "INSERT INTO eval_results (k, v) VALUES ('r1', dictGet('labels', 'value', 'a'))",
    );
    assert_eq!(st, 200, "INSERT customer eval_results: {b}");
    let (st, b) = sql(&coord, "SELECT k, v FROM eval_results");
    assert_eq!(st, 200, "SELECT customer eval_results: {b}");
    assert_eq!(
        query_rows(&b),
        vec![vec!["r1".to_string(), "good".to_string()]]
    );

    // 14. Additional aliases (observations, tracer_observation_span), dictHas, error stores nothing,
    //     and >200 dictionary expressions chunked 200 at a time.
    let t_obs = &s1_traces[11];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO observations (trace_id, span_id, name, step_index) VALUES ('{t_obs}', '0000000000000114', dictGet('labels', 'value', 'a'), dictHas('labels', 'a'))"
        ),
    );
    assert_eq!(st, 200, "INSERT observations dictGet+dictHas: {b}");
    assert_eq!(count_sql(&a0, &format!("SELECT count() FROM spans WHERE trace_id = '{t_obs}'")), 0);
    assert_eq!(count_sql(&a1, &format!("SELECT count() FROM spans WHERE trace_id = '{t_obs}'")), 1);
    let (st, b) = sql(
        &coord,
        &format!("SELECT name, step_index FROM spans WHERE trace_id = '{t_obs}'"),
    );
    assert_eq!(st, 200);
    assert_eq!(query_rows(&b), vec![vec!["good".to_string(), "1".to_string()]]);

    // Error on dictionary lookup must store nothing on any shard.
    let t_err = &s0_traces[1];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{t_err}', 'q_err', 0.5, dictGet('nonexistent_dict', 'value', 'a'))"
        ),
    );
    assert_ne!(st, 200, "missing dictionary must fail, got 200: {b}");
    assert_eq!(count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_err}'")), 0);
    assert_eq!(count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_err}'")), 0);

    // >200 dictionary values in one INSERT (205 rows -> 200 + 5 chunks) route each row to its owner.
    let t_batch_0 = &s0_traces[2];
    let t_batch_1 = &s1_traces[0];
    let mut tuples = Vec::with_capacity(205);
    let mut expect_s0 = 0i64;
    let mut expect_s1 = 0i64;
    for i in 0..205usize {
        let (tid, key) = if i % 2 == 0 {
            expect_s0 += 1;
            (t_batch_0.as_str(), "a")
        } else {
            expect_s1 += 1;
            (t_batch_1.as_str(), "b")
        };
        tuples.push(format!(
            "('{tid}', 'q_chunk_{i}', 0.5, dictGet('labels', 'value', '{key}'))"
        ));
    }
    let chunk_sql = format!(
        "INSERT INTO scores (trace_id, name, value, comment) VALUES {}",
        tuples.join(", ")
    );
    let (st, b) = sql(&coord, &chunk_sql);
    assert_eq!(st, 200, "205-row chunked dictGet INSERT failed: {b}");
    assert_eq!(
        count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_batch_0}' AND name LIKE 'q_chunk_%'")),
        expect_s0
    );
    assert_eq!(
        count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_batch_0}' AND name LIKE 'q_chunk_%'")),
        0
    );
    assert_eq!(
        count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_batch_1}' AND name LIKE 'q_chunk_%'")),
        0
    );
    assert_eq!(
        count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_batch_1}' AND name LIKE 'q_chunk_%'")),
        expect_s1
    );

    drop(c1);
    drop(s1);
    drop(s0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sql_insert_dict_get_plain_partial_span_annotator_and_uuid() {
    let dir = make_temp_dir("tdb_dict_insert_r2_plain");
    let (s0, a0) = spawn_shard(&dir, "s0");
    let (s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (c1, coord) = spawn_coord_with_health(&[a0.clone(), a1.clone()], &health, &[]);

    let sql_hdrs = |addr: &str, q: &str, hdrs: &[(&str, &str)]| -> (u16, String) {
        let body = format!(
            r#"{{"query":{}}}"#,
            json::JsonValue::String(q.into()).to_canonical_string()
        );
        let (st, _, bytes) = http_raw(addr, "POST", "/api/v1/query", hdrs, body.as_bytes());
        (st, String::from_utf8_lossy(&bytes).into_owned())
    };
    let sql = |addr: &str, q: &str| sql_hdrs(addr, q, &[]);
    let count_sql = |addr: &str, q: &str| -> i64 {
        let (st, b) = sql(addr, q);
        assert_eq!(st, 200, "count query on {addr} failed ({st}): {q} => {b}");
        query_rows(&b)[0][0].parse::<i64>().unwrap()
    };

    let ring = trajectdb::cluster::coordinator::parse_shard_spec(&format!(
        "0=http://{a0},1=http://{a1}"
    ))
    .expect("parse 2-shard ring");
    let mut s1_traces = Vec::new();
    for i in 1u128..5000 {
        let tid = format!("{:032x}", 0x7900_0000_0000_0000u128 + i);
        let key = trajectdb::cluster::sharding::canonical_shard_key(&tid);
        if ring.route(&key).map(|sg| sg.shard_id) == Some(1) {
            s1_traces.push(tid);
            if s1_traces.len() >= 4 {
                break;
            }
        }
    }
    assert!(s1_traces.len() >= 4);

    let (st, b) = sql(
        &coord,
        "CREATE DICTIONARY labels (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())",
    );
    assert_eq!(st, 200, "CREATE DICTIONARY labels: {b}");
    let (st, b) = http_request(
        &coord,
        "POST",
        "/api/v1/dictionaries/labels/rows",
        r#"{"rows":[{"key":"a","value":"good"},{"key":"b","value":"beta"}]}"#,
    );
    assert!((200..300).contains(&st), "upsert labels: {st} {b}");

    // 1. Plain shards, owner != shard 0: full span, then dictGet INSERT naming only `name` ->
    //    every other column stays unchanged, one row on owner shard 1.
    let t_part = &s1_traces[0];
    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, model, input_tokens, output_tokens, cost_usd, user_id, status, start_ns)              VALUES ('{t_part}', '0000000000000501', 'orig', 'gpt-4o', 100, 42, 0.25, 'u_keep', 'OK', 1760000000000000000)"
        ),
    );
    assert_eq!(st, 200, "full span insert: {b}");

    let (st, b) = sql(
        &coord,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name) VALUES ('{t_part}', '0000000000000501', dictGet('labels', 'value', 'a'))"
        ),
    );
    assert_eq!(st, 200, "partial dictGet span update: {b}");
    assert_eq!(
        count_sql(&a0, &format!("SELECT count() FROM spans WHERE trace_id = '{t_part}'")),
        0,
        "span owned by shard 1 must not land on shard 0"
    );
    assert_eq!(
        count_sql(&a1, &format!("SELECT count() FROM spans WHERE trace_id = '{t_part}'")),
        1,
        "partial dictGet span update must keep one row on shard 1"
    );
    let (st, b) = sql(
        &coord,
        &format!(
            "SELECT name, model, input_tokens, output_tokens, cost_usd, user_id, status, start_ns              FROM spans WHERE trace_id = '{t_part}'"
        ),
    );
    assert_eq!(st, 200, "read updated span: {b}");
    let rows = query_rows(&b);
    assert_eq!(rows.len(), 1, "expected 1 merged span: {b}");
    assert_eq!(rows[0][0], "good", "name must update to dictGet value: {b}");
    assert_eq!(rows[0][1], "gpt-4o", "model must stay unchanged: {b}");
    assert_eq!(rows[0][2], "100", "input_tokens must stay unchanged: {b}");
    assert_eq!(rows[0][3], "42", "output_tokens must stay unchanged: {b}");
    let cost: f64 = rows[0][4].parse().expect("parse cost_usd");
    assert!((cost - 0.25).abs() < 1e-9, "cost_usd must stay unchanged: {b}");
    assert_eq!(rows[0][5], "u_keep", "user_id must stay unchanged: {b}");
    assert_eq!(rows[0][6], "OK", "status must stay unchanged: {b}");
    assert_eq!(rows[0][7], "1760000000000000000", "start_ns must stay unchanged: {b}");

    // 2. Same `annotator_id` with two different Idempotency-Key headers -> one row, second value.
    let t_ann = &s1_traces[1];
    let (st, b) = sql_hdrs(
        &coord,
        &format!(
            "INSERT INTO scores (trace_id, name, value, annotator_id, comment)              VALUES ('{t_ann}', 'q_ann', 0.2, 'alice', dictGet('labels', 'value', 'a'))"
        ),
        &[("Idempotency-Key", "k-ann-first")],
    );
    assert_eq!(st, 200, "first annotator score insert: {b}");
    let (st, b) = sql_hdrs(
        &coord,
        &format!(
            "INSERT INTO scores (trace_id, name, value, annotator_id, comment)              VALUES ('{t_ann}', 'q_ann', 0.9, 'alice', dictGet('labels', 'value', 'b'))"
        ),
        &[("Idempotency-Key", "k-ann-second")],
    );
    assert_eq!(st, 200, "second annotator score insert: {b}");
    assert_eq!(
        count_sql(&a0, &format!("SELECT count() FROM scores WHERE trace_id = '{t_ann}'")),
        0
    );
    assert_eq!(
        count_sql(&a1, &format!("SELECT count() FROM scores WHERE trace_id = '{t_ann}'")),
        1,
        "same annotator_id with two different Idempotency-Key headers must replace into 1 row"
    );
    let (st, b) = sql(
        &coord,
        &format!("SELECT value_num, comment FROM scores WHERE trace_id = '{t_ann}' AND name = 'q_ann'"),
    );
    assert_eq!(st, 200, "read annotator score: {b}");
    let srows = query_rows(&b);
    assert_eq!(srows.len(), 1, "expected 1 score row: {b}");
    let val: f64 = srows[0][0].parse().expect("parse score value_num");
    assert!((val - 0.9).abs() < 1e-9, "expected second value 0.9, got {val}: {b}");
    assert_eq!(srows[0][1], "beta", "expected second dictGet comment 'beta': {b}");

    // 3. `generateUUIDv4()` as trace_id on 2 shards: every generated row lands ONLY on its owner.
    let mut saw_s0 = false;
    let mut saw_s1 = false;
    let mut uuid_traces = Vec::new();
    for i in 0..32usize {
        let sid = format!("00000000000009{i:02}");
        let (st, b) = sql(
            &coord,
            &format!(
                "INSERT INTO spans (trace_id, span_id, name) VALUES (generateUUIDv4(), '{sid}', dictGet('labels', 'value', 'a'))"
            ),
        );
        assert_eq!(st, 200, "generateUUIDv4 dictGet INSERT #{i}: {b}");
        let (st, qb) = sql(
            &coord,
            &format!("SELECT trace_id, name FROM spans WHERE span_id = '{sid}'"),
        );
        assert_eq!(st, 200, "query generated uuid span #{i}: {qb}");
        let qrows = query_rows(&qb);
        assert_eq!(qrows.len(), 1, "expected 1 row for span_id={sid}: {qb}");
        assert_eq!(qrows[0][1], "good");
        let tid = qrows[0][0].clone();
        let owner = ring
            .route(&trajectdb::cluster::sharding::canonical_shard_key(&tid))
            .map(|sg| sg.shard_id)
            .expect("owner shard");
        if owner == 0 {
            saw_s0 = true;
        } else {
            saw_s1 = true;
        }
        uuid_traces.push((tid, owner));
        if saw_s0 && saw_s1 && uuid_traces.len() >= 8 {
            break;
        }
    }
    assert!(saw_s0 && saw_s1, "expected generated UUIDs across both shards");
    for (tid, owner) in uuid_traces {
        let c0 = count_sql(&a0, &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'"));
        let c1_cnt = count_sql(&a1, &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'"));
        if owner == 0 {
            assert_eq!((c0, c1_cnt), (1, 0), "UUID trace {tid} must be on shard 0 only");
        } else {
            assert_eq!((c0, c1_cnt), (0, 1), "UUID trace {tid} must be on shard 1 only");
        }
    }

    drop(c1);
    drop(s1);
    drop(s0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn sql_insert_dict_get_plain_custom_policy_obs_role_and_key_project_scope() {
    let dir = make_temp_dir("tdb_dict_insert_r2_rbac_scope");

    let spawn_shard_with_keys = |name: &str, keys_path: &str| -> (ChildGuard, String) {
        let addr = format!("127.0.0.1:{}", free_port());
        let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "serve",
                "--bind",
                &addr,
                "--data",
                dir.join(name).to_str().unwrap(),
                "--api-keys-file",
                keys_path,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn keyed shard");
        wait_ready(&addr, Duration::from_secs(30));
        (ChildGuard(child), addr)
    };
    let sql_hdrs = |addr: &str, q: &str, hdrs: &[(&str, &str)]| -> (u16, String) {
        let body = format!(
            r#"{{"query":{}}}"#,
            json::JsonValue::String(q.into()).to_canonical_string()
        );
        let (st, _, bytes) = http_raw(addr, "POST", "/api/v1/query", hdrs, body.as_bytes());
        (st, String::from_utf8_lossy(&bytes).into_owned())
    };

    // Part A: Policy on custom column (`team = 'eng'`) -> 403 for 'ops', 200 for 'eng';
    //         Role with ONLY `tracer_observation_span` -> 200.
    let keys_a = dir.join("keys_a.txt");
    std::fs::write(
        &keys_a,
        "admin:k_admin_a\nteam_writer:k_team_a\nobs_only:k_obs_a\n",
    )
    .expect("write keys_a");
    let keys_a_str = keys_a.to_str().unwrap().to_string();
    let (sa0, aa0) = spawn_shard_with_keys("sa0", &keys_a_str);
    let (sa1, aa1) = spawn_shard_with_keys("sa1", &keys_a_str);
    let health_a = format!("127.0.0.1:{}", free_port());
    let (ca, coord_a) = spawn_coord_with_health(
        &[aa0.clone(), aa1.clone()],
        &health_a,
        &["--api-keys-file", &keys_a_str],
    );

    let ring_a = trajectdb::cluster::coordinator::parse_shard_spec(&format!(
        "0=http://{aa0},1=http://{aa1}"
    ))
    .unwrap();
    let mut s1_a = Vec::new();
    for i in 1u128..5000 {
        let tid = format!("{:032x}", 0x7a00_0000_0000_0000u128 + i);
        if ring_a
            .route(&trajectdb::cluster::sharding::canonical_shard_key(&tid))
            .map(|sg| sg.shard_id)
            == Some(1)
        {
            s1_a.push(tid);
            if s1_a.len() >= 3 {
                break;
            }
        }
    }
    let admin_a = [("X-API-Key", "k_admin_a")];
    let team_a = [("X-API-Key", "k_team_a")];
    let obs_a = [("X-API-Key", "k_obs_a")];

    let (st, b) = sql_hdrs(
        &coord_a,
        "CREATE DICTIONARY labels (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())",
        &admin_a,
    );
    assert_eq!(st, 200, "CREATE DICTIONARY: {b}");
    let (st, _, rb) = http_raw(
        &coord_a,
        "POST",
        "/api/v1/dictionaries/labels/rows",
        &admin_a,
        br#"{"rows":[{"key":"a","value":"good"}]}"#,
    );
    assert!((200..300).contains(&st), "dict rows: {st} {}", String::from_utf8_lossy(&rb));

    for ddl in [
        "GRANT SELECT, INSERT ON spans TO team_writer",
        "GRANT SELECT, INSERT ON scores TO team_writer",
        "CREATE POLICY p_team ON spans FOR team_writer USING (team = 'eng')",
        "CREATE POLICY p_team_scores ON scores FOR team_writer USING (tenant_id = 'eng')",
        "REVOKE ALL ON * FROM obs_only",
        "GRANT SELECT ON labels TO obs_only",
        "GRANT INSERT ON tracer_observation_span TO obs_only",
    ] {
        let (st, b) = sql_hdrs(&coord_a, ddl, &admin_a);
        assert_eq!(st, 200, "DDL '{ddl}': {b}");
    }

    let t_pol = &s1_a[0];
    let (st, b) = sql_hdrs(
        &coord_a,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, team) VALUES ('{t_pol}', '0000000000000601', dictGet('labels', 'value', 'a'), 'ops')"
        ),
        &team_a,
    );
    assert_eq!(st, 403, "custom-column policy must reject team='ops' with 403, got {st}: {b}");
    for addr in [&aa0, &aa1] {
        let (st, qb) = sql_hdrs(
            addr,
            &format!("SELECT count() FROM spans WHERE trace_id = '{t_pol}'"),
            &admin_a,
        );
        assert_eq!(st, 200);
        assert_eq!(query_rows(&qb), vec![vec!["0".to_string()]]);
    }
    let (st, b) = sql_hdrs(
        &coord_a,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, team) VALUES ('{t_pol}', '0000000000000602', dictGet('labels', 'value', 'a'), 'eng')"
        ),
        &team_a,
    );
    assert_eq!(st, 200, "custom-column policy must allow team='eng': {b}");
    let (st, qb) = sql_hdrs(
        &aa1,
        &format!("SELECT count() FROM spans WHERE trace_id = '{t_pol}'"),
        &admin_a,
    );
    assert_eq!(st, 200);
    assert_eq!(query_rows(&qb), vec![vec!["1".to_string()]]);

    // Role with ONLY `tracer_observation_span` grant succeeds with 200 on owner shard 1.
    let t_obs = &s1_a[1];
    let (st, b) = sql_hdrs(
        &coord_a,
        &format!(
            "INSERT INTO tracer_observation_span (trace_id, span_id, name) VALUES ('{t_obs}', '0000000000000603', dictGet('labels', 'value', 'a'))"
        ),
        &obs_a,
    );
    assert_eq!(
        st, 200,
        "role granted only tracer_observation_span must succeed with 200: {b}"
    );
    let (st, qb0) = sql_hdrs(
        &aa0,
        &format!("SELECT count() FROM spans WHERE trace_id = '{t_obs}'"),
        &admin_a,
    );
    assert_eq!(st, 200);
    assert_eq!(query_rows(&qb0), vec![vec!["0".to_string()]]);
    let (st, qb1) = sql_hdrs(
        &aa1,
        &format!("SELECT name FROM spans WHERE trace_id = '{t_obs}'"),
        &admin_a,
    );
    assert_eq!(st, 200);
    assert_eq!(query_rows(&qb1), vec![vec!["good".to_string()]]);

    // Two score rows for one owner shard, annotator_id only in the first,
    // policy refuses the second -> single statement -> 403 and NOTHING stored on shard 1.
    let t_sc_atomic = (1u128..5000)
        .map(|i| format!("{:032x}", 0x7a50_0000_0000_0000u128 + i))
        .find(|tid| {
            ring_a
                .route(&trajectdb::cluster::sharding::canonical_shard_key(tid))
                .map(|sg| sg.shard_id)
                == Some(1)
        })
        .expect("find shard 1 trace for atomic mixed annotator_id score test");
    // Seed a visible span on shard 1 for `team_writer` so row 1 genuinely passes score RLS
    // and only row 2 violates `p_team_scores`.
    let (st, b) = sql_hdrs(
        &coord_a,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, team, tenant_id) VALUES ('{t_sc_atomic}', '0000000000000640', 'seed', 'eng', 'eng')"
        ),
        &team_a,
    );
    assert_eq!(st, 200, "seed visible span for score RLS test: {b}");
    for second_ann in ["NULL", "''"] {
        let (st, b) = sql_hdrs(
            &coord_a,
            &format!(
                "INSERT INTO scores (trace_id, name, value, comment, annotator_id, tenant_id) \
                 VALUES ('{t_sc_atomic}', 'q_one', 0.9, dictGet('labels', 'value', 'a'), 'ann_1', 'eng'), \
                        ('{t_sc_atomic}', 'q_two', 0.8, dictGet('labels', 'value', 'a'), {second_ann}, 'ops')"
            ),
            &team_a,
        );
        assert_eq!(
            st, 403,
            "mixed annotator_id score batch with refused 2nd row ({second_ann}) must return 403: {b}"
        );
        let (st, qb1) = sql_hdrs(
            &aa1,
            &format!("SELECT count() FROM scores WHERE trace_id = '{t_sc_atomic}'"),
            &admin_a,
        );
        assert_eq!(st, 200);
        assert_eq!(
            query_rows(&qb1),
            vec![vec!["0".to_string()]],
            "nothing must be stored when mixed annotator_id score batch is refused ({second_ann}): {qb1}"
        );
    }
    // Verify the fixed ID from EvalScore::from_json is preserved when a mixed annotator_id batch succeeds:
    // inserting row 1 again with annotator_id='ann_1' replaces row 1 (total remains 2, not 3).
    let (st, b) = sql_hdrs(
        &coord_a,
        &format!(
            "INSERT INTO scores (trace_id, name, value, comment, annotator_id, tenant_id) \
             VALUES ('{t_sc_atomic}', 'q_fixed', 0.9, dictGet('labels', 'value', 'a'), 'ann_1', 'eng'), \
                    ('{t_sc_atomic}', 'q_rand', 0.8, dictGet('labels', 'value', 'a'), NULL, 'eng')"
        ),
        &team_a,
    );
    assert_eq!(st, 200, "allowed mixed annotator_id score batch must succeed: {b}");
    let (st, b) = sql_hdrs(
        &coord_a,
        &format!(
            "INSERT INTO scores (trace_id, name, value, comment, annotator_id, tenant_id) \
             VALUES ('{t_sc_atomic}', 'q_fixed', 0.95, dictGet('labels', 'value', 'a'), 'ann_1', 'eng')"
        ),
        &team_a,
    );
    assert_eq!(st, 200, "repeat fixed annotator_id score must succeed: {b}");
    let (st, qb1) = sql_hdrs(
        &aa1,
        &format!("SELECT count() FROM scores WHERE trace_id = '{t_sc_atomic}'"),
        &admin_a,
    );
    assert_eq!(st, 200);
    assert_eq!(
        query_rows(&qb1),
        vec![vec!["2".to_string()]],
        "fixed annotator_id row must retain its deterministic EvalScore::from_json score_id: {qb1}"
    );

    // Two span rows for one owner shard with a shorter second row, policy refuses
    // the second -> 403, partial_commit: true, and shard 1 named in committed_shards.
    let t_sp_partial = (1u128..5000)
        .map(|i| format!("{:032x}", 0x7a60_0000_0000_0000u128 + i))
        .find(|tid| {
            ring_a
                .route(&trajectdb::cluster::sharding::canonical_shard_key(tid))
                .map(|sg| sg.shard_id)
                == Some(1)
        })
        .expect("find shard 1 trace for partial-commit shorter span row test");
    let (st, b) = sql_hdrs(
        &coord_a,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, team, model) \
             VALUES ('{t_sp_partial}', '0000000000000651', dictGet('labels', 'value', 'a'), 'eng', 'gpt-4o'), \
                    ('{t_sp_partial}', '0000000000000652', dictGet('labels', 'value', 'a'), 'ops')"
        ),
        &team_a,
    );
    assert_eq!(
        st, 403,
        "shorter second span row refused by policy must return 403: {b}"
    );
    let err_v = json::parse(&b).expect("partial commit error response must be JSON");
    assert_eq!(
        err_v.get("partial_commit").and_then(|v| v.as_bool()),
        Some(true),
        "partial_commit must be true when first statement on shard 1 already committed: {b}"
    );
    let committed: Vec<i64> = err_v
        .get("committed_shards")
        .and_then(|v| v.as_array())
        .expect("committed_shards array")
        .iter()
        .filter_map(|v| v.as_i64())
        .collect();
    assert!(
        committed.contains(&1),
        "shard 1 must be named in committed_shards: {b}"
    );

    // Same-ID ordering across two different column shapes:
    // Row 0 (4 cols, s0), Row 1 (3 cols, s1 -> 'first'), Row 2 (4 cols, s1 -> 'good', model='m2').
    // Row 2 must stay after Row 1 so s1 ends up with name='good' and model='m2'.
    let t_order = (1u128..5000)
        .map(|i| format!("{:032x}", 0x7a70_0000_0000_0000u128 + i))
        .find(|tid| {
            ring_a
                .route(&trajectdb::cluster::sharding::canonical_shard_key(tid))
                .map(|sg| sg.shard_id)
                == Some(1)
        })
        .expect("find shard 1 trace for same-ID ordering test");
    let (st, b) = sql_hdrs(
        &coord_a,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, model) \
             VALUES ('{t_order}', '0000000000000660', 'other', 'm0'), \
                    ('{t_order}', '0000000000000661', 'first'), \
                    ('{t_order}', '0000000000000661', dictGet('labels', 'value', 'a'), 'm2')"
        ),
        &admin_a,
    );
    assert_eq!(st, 200, "same-ID cross-group ordering insert must succeed: {b}");
    let (st, qb1) = sql_hdrs(
        &aa1,
        &format!(
            "SELECT name, model FROM spans WHERE trace_id = '{t_order}' AND span_id = '0000000000000661'"
        ),
        &admin_a,
    );
    assert_eq!(st, 200, "read ordered span on shard 1: {qb1}");
    assert_eq!(
        query_rows(&qb1),
        vec![vec!["good".to_string(), "m2".to_string()]],
        "later write for same span_id across column groups must win: {qb1}"
    );

    drop(ca);
    drop(sa1);
    drop(sa0);

    // Part B: Key `t:K:project_id=P1` on coordinator, shards WITHOUT keys ->
    //         span and score with dictGet are stored as `P1` on owner shard 1.
    let keys_b = dir.join("keys_b.txt");
    std::fs::write(&keys_b, "admin:k_admin_b\nt:K:project_id=P1\n").expect("write keys_b");
    let keys_b_str = keys_b.to_str().unwrap().to_string();
    let (sb0, ab0) = spawn_shard(&dir, "sb0");
    let (sb1, ab1) = spawn_shard(&dir, "sb1");
    let health_b = format!("127.0.0.1:{}", free_port());
    let (cb, coord_b) = spawn_coord_with_health(
        &[ab0.clone(), ab1.clone()],
        &health_b,
        &["--api-keys-file", &keys_b_str],
    );

    let ring_b = trajectdb::cluster::coordinator::parse_shard_spec(&format!(
        "0=http://{ab0},1=http://{ab1}"
    ))
    .unwrap();
    let t_p1 = (1u128..5000)
        .map(|i| format!("{:032x}", 0x7b00_0000_0000_0000u128 + i))
        .find(|tid| {
            ring_b
                .route(&trajectdb::cluster::sharding::canonical_shard_key(tid))
                .map(|sg| sg.shard_id)
                == Some(1)
        })
        .expect("find shard 1 trace for P1");

    let admin_b = [("X-API-Key", "k_admin_b")];
    let tenant_k = [("X-API-Key", "K")];
    let (st, b) = sql_hdrs(
        &coord_b,
        "CREATE DICTIONARY labels (key String, value String) PRIMARY KEY key SOURCE(TRAJECTDB()) LAYOUT(HASHED())",
        &admin_b,
    );
    assert_eq!(st, 200, "CREATE DICTIONARY labels (Part B): {b}");
    let (st, _, rb) = http_raw(
        &coord_b,
        "POST",
        "/api/v1/dictionaries/labels/rows",
        &admin_b,
        br#"{"rows":[{"key":"a","value":"good"}]}"#,
    );
    assert!((200..300).contains(&st), "dict rows (Part B): {st} {}", String::from_utf8_lossy(&rb));

    let (st, b) = sql_hdrs(
        &coord_b,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name) VALUES ('{t_p1}', '0000000000000701', dictGet('labels', 'value', 'a'))"
        ),
        &tenant_k,
    );
    assert_eq!(st, 200, "key K span dictGet insert: {b}");

    let (st, b) = sql_hdrs(
        &coord_b,
        &format!(
            "INSERT INTO scores (trace_id, name, value, comment) VALUES ('{t_p1}', 'q_p1', 0.9, dictGet('labels', 'value', 'a'))"
        ),
        &tenant_k,
    );
    assert_eq!(st, 200, "key K score dictGet insert: {b}");

    // Empty or NULL project_id inside user's `attributes` map must NOT lose the key's P1,
    // and must preserve all other keys in the map.
    let (st, b) = sql_hdrs(
        &coord_b,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, attributes) \
             VALUES ('{t_p1}', '0000000000000711', dictGet('labels', 'value', 'a'), map('project_id', NULL, 'keep', 'from_null'))"
        ),
        &tenant_k,
    );
    assert_eq!(st, 200, "map('project_id', NULL) span dictGet insert: {b}");

    let (st, b) = sql_hdrs(
        &coord_b,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, attributes) \
             VALUES ('{t_p1}', '0000000000000712', dictGet('labels', 'value', 'a'), map('project_id', '', 'keep', 'from_empty'))"
        ),
        &tenant_k,
    );
    assert_eq!(st, 200, "map('project_id', '') span dictGet insert: {b}");

    let (st, b) = sql_hdrs(
        &coord_b,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, attributes) \
             VALUES ('{t_p1}', '0000000000000713', dictGet('labels', 'value', 'a'), map('keep', 'no_proj'))"
        ),
        &tenant_k,
    );
    assert_eq!(st, 200, "map without project_id span dictGet insert: {b}");

    // Cross-tenant P2 (both top-level and inside attributes) must be rejected with 403.
    let (st, b) = sql_hdrs(
        &coord_b,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, project_id) VALUES ('{t_p1}', '0000000000000702', dictGet('labels', 'value', 'a'), 'P2')"
        ),
        &tenant_k,
    );
    assert_eq!(st, 403, "cross-tenant P2 span must be refused 403: {b}");
    let (st, b) = sql_hdrs(
        &coord_b,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, attributes) VALUES ('{t_p1}', '0000000000000703', dictGet('labels', 'value', 'a'), map('project_id', 'P2'))"
        ),
        &tenant_k,
    );
    assert_eq!(st, 403, "cross-tenant P2 in attributes must be refused 403: {b}");

    // Verify directly on shard 1 (shards have no keys) that BOTH span and score are stored as P1.
    let (st, qb0) = sql_hdrs(
        &ab0,
        &format!("SELECT count() FROM spans WHERE trace_id = '{t_p1}'"),
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(query_rows(&qb0), vec![vec!["0".to_string()]]);
    let (st, qb1) = sql_hdrs(
        &ab1,
        &format!(
            "SELECT span_id, name, project_id, attributes['keep'] FROM spans WHERE trace_id = '{t_p1}' ORDER BY span_id"
        ),
        &[],
    );
    assert_eq!(st, 200, "read P1 spans on shard 1: {qb1}");
    assert_eq!(
        query_rows(&qb1),
        vec![
            vec!["0000000000000701".to_string(), "good".to_string(), "P1".to_string(), "null".to_string()],
            vec!["0000000000000711".to_string(), "good".to_string(), "P1".to_string(), "from_null".to_string()],
            vec!["0000000000000712".to_string(), "good".to_string(), "P1".to_string(), "from_empty".to_string()],
            vec!["0000000000000713".to_string(), "good".to_string(), "P1".to_string(), "no_proj".to_string()],
        ],
        "all spans (including map('project_id', NULL) and map('project_id', '')) must be stored with project_id=P1 on owner shard 1: {qb1}"
    );

    let (st, sq0) = sql_hdrs(
        &ab0,
        &format!("SELECT count() FROM scores WHERE trace_id = '{t_p1}'"),
        &[],
    );
    assert_eq!(st, 200);
    assert_eq!(query_rows(&sq0), vec![vec!["0".to_string()]]);
    let (st, sq1) = sql_hdrs(
        &ab1,
        &format!("SELECT comment, project_id FROM scores WHERE trace_id = '{t_p1}' AND name = 'q_p1'"),
        &[],
    );
    assert_eq!(st, 200, "read P1 score on shard 1: {sq1}");
    assert_eq!(
        query_rows(&sq1),
        vec![vec!["good".to_string(), "P1".to_string()]],
        "score must be stored with project_id=P1 on owner shard 1: {sq1}"
    );

    drop(cb);
    drop(sb1);
    drop(sb0);
    let _ = std::fs::remove_dir_all(&dir);
}

/// Minimal ClickHouse Native TCP (rev 54405, uncompressed) streaming `INSERT INTO spans (...) VALUES`
/// helper supporting `String` and `UInt64` columns and API-key / OIDC-JWT `password` auth.
enum NativeInsertCol<'a> {
    Str(&'a str, Vec<&'a str>),
    U64(&'a str, Vec<u64>),
}

fn native_tcp_insert_spans(
    tcp_port: u16,
    password: &str,
    cols: &[NativeInsertCol<'_>],
) {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use trajectdb::server::clickhouse_tcp::{
        read_ch_string, read_varint, write_ch_string, write_varint,
    };

    let n_rows = match &cols[0] {
        NativeInsertCol::Str(_, v) => v.len(),
        NativeInsertCol::U64(_, v) => v.len(),
    };
    let col_names: Vec<&str> = cols
        .iter()
        .map(|c| match c {
            NativeInsertCol::Str(n, _) | NativeInsertCol::U64(n, _) => *n,
        })
        .collect();
    let sql = format!("INSERT INTO spans ({}) VALUES", col_names.join(", "));

    let mut stream = TcpStream::connect(("127.0.0.1", tcp_port)).expect("connect native tcp");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .unwrap();
    stream
        .set_write_timeout(Some(Duration::from_secs(15)))
        .unwrap();

    // 1. Client::Hello (rev 54405)
    let mut hello = Vec::new();
    write_varint(&mut hello, 0).unwrap();
    write_ch_string(&mut hello, "coord-parity-native").unwrap();
    write_varint(&mut hello, 24).unwrap();
    write_varint(&mut hello, 1).unwrap();
    write_varint(&mut hello, 54405).unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, "default").unwrap();
    write_ch_string(&mut hello, password).unwrap();
    stream.write_all(&hello).unwrap();
    stream.flush().unwrap();

    // 2. Server::Hello
    let pkt = read_varint(&mut stream).unwrap();
    if pkt == 2 {
        let code = {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).unwrap();
            i32::from_le_bytes(b)
        };
        let name = read_ch_string(&mut stream, 4096).unwrap();
        let msg = read_ch_string(&mut stream, 65536).unwrap();
        panic!("Native TCP Hello failed ({code} {name}): {msg}");
    }
    assert_eq!(pkt, 0, "expected Server::Hello");
    let _srv_name = read_ch_string(&mut stream, 4096).unwrap();
    let _major = read_varint(&mut stream).unwrap();
    let _minor = read_varint(&mut stream).unwrap();
    let srv_rev = read_varint(&mut stream).unwrap();
    let _tz = read_ch_string(&mut stream, 4096).unwrap();
    let _disp = read_ch_string(&mut stream, 4096).unwrap();
    if srv_rev >= 54401 {
        let _patch = read_varint(&mut stream).unwrap();
    }

    // 3. Client::Query + empty external-tables Client::Data
    let mut q = Vec::new();
    write_varint(&mut q, 1).unwrap();
    write_ch_string(&mut q, "q-native-ins").unwrap();
    q.push(0); // ClientInfo: query_kind = 0
    write_ch_string(&mut q, "").unwrap(); // end of settings
    write_varint(&mut q, 2).unwrap(); // stage = Complete
    write_varint(&mut q, 0).unwrap(); // compression = Disabled
    write_ch_string(&mut q, &sql).unwrap();
    write_varint(&mut q, 2).unwrap(); // empty Client::Data (external tables)
    write_ch_string(&mut q, "").unwrap();
    write_varint(&mut q, 0).unwrap(); // BlockInfo end
    write_varint(&mut q, 0).unwrap(); // 0 cols
    write_varint(&mut q, 0).unwrap(); // 0 rows
    stream.write_all(&q).unwrap();
    stream.flush().unwrap();

    let drain_exception = |s: &mut TcpStream, ctx: &str| -> ! {
        let mut b = [0u8; 4];
        s.read_exact(&mut b).unwrap();
        let code = i32::from_le_bytes(b);
        let name = read_ch_string(s, 4096).unwrap();
        let msg = read_ch_string(s, 65536).unwrap();
        panic!("Native TCP exception during {ctx} ({code} {name}): {msg}");
    };

    let drain_block_info = |s: &mut TcpStream| {
        loop {
            match read_varint(s).unwrap() {
                0 => break,
                1 => {
                    let mut b = [0u8; 1];
                    s.read_exact(&mut b).unwrap();
                }
                2 => {
                    let mut b = [0u8; 4];
                    s.read_exact(&mut b).unwrap();
                }
                other => panic!("unexpected BlockInfo field {other}"),
            }
        }
    };

    // 4. Read Server::Data sample header block (0 rows)
    loop {
        match read_varint(&mut stream).unwrap() {
            1 => {
                let _tbl = read_ch_string(&mut stream, 4096).unwrap();
                drain_block_info(&mut stream);
                let num_cols = read_varint(&mut stream).unwrap();
                let num_rows = read_varint(&mut stream).unwrap();
                assert_eq!(num_rows, 0, "expected 0-row sample header block");
                for _ in 0..num_cols {
                    let _cname = read_ch_string(&mut stream, 4096).unwrap();
                    let _ctype = read_ch_string(&mut stream, 4096).unwrap();
                }
                break;
            }
            2 => drain_exception(&mut stream, "sample header"),
            11 => {
                // Server::TableColumns
                let _ext = read_ch_string(&mut stream, 4096).unwrap();
                let _desc = read_ch_string(&mut stream, 65536).unwrap();
            }
            other => panic!("unexpected packet {other} waiting for sample header"),
        }
    }

    // 5. Send Client::Data with rows + empty terminal Client::Data
    let mut data = Vec::new();
    write_varint(&mut data, 2).unwrap(); // Client::Data
    write_ch_string(&mut data, "").unwrap();
    write_varint(&mut data, 0).unwrap(); // BlockInfo end
    write_varint(&mut data, cols.len() as u64).unwrap();
    write_varint(&mut data, n_rows as u64).unwrap();
    for col in cols {
        match col {
            NativeInsertCol::Str(name, vals) => {
                write_ch_string(&mut data, name).unwrap();
                write_ch_string(&mut data, "String").unwrap();
                for s in vals {
                    write_ch_string(&mut data, s).unwrap();
                }
            }
            NativeInsertCol::U64(name, vals) => {
                write_ch_string(&mut data, name).unwrap();
                write_ch_string(&mut data, "UInt64").unwrap();
                for v in vals {
                    data.extend_from_slice(&v.to_le_bytes());
                }
            }
        }
    }
    // Terminal empty Client::Data
    write_varint(&mut data, 2).unwrap();
    write_ch_string(&mut data, "").unwrap();
    write_varint(&mut data, 0).unwrap();
    write_varint(&mut data, 0).unwrap();
    write_varint(&mut data, 0).unwrap();
    stream.write_all(&data).unwrap();
    stream.flush().unwrap();

    // 6. Wait for Server::EndOfStream (5)
    loop {
        match read_varint(&mut stream).unwrap() {
            5 => break,
            2 => drain_exception(&mut stream, "insert completion"),
            3 => {
                // Server::Progress (rev 54405: 3 varints: rows, bytes, total_rows)
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
            }
            6 => {
                // Server::ProfileInfo
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
                let _ = read_varint(&mut stream).unwrap();
                let mut b = [0u8; 1];
                stream.read_exact(&mut b).unwrap();
                let _ = read_varint(&mut stream).unwrap();
                stream.read_exact(&mut b).unwrap();
            }
            other => panic!("unexpected packet {other} waiting for EndOfStream"),
        }
    }
}

#[test]
fn coordinator_partial_span_update_preserves_omitted_fields_all_paths() {
    use std::time::Instant;
    use trajectdb::security::sign_jwt_hs256;

    let dir = make_temp_dir("tdb_partial_span_all_paths");

    let sql_hdrs = |addr: &str, q: &str, hdrs: &[(&str, &str)]| -> (u16, String) {
        let body = format!(
            r#"{{"query":{}}}"#,
            json::JsonValue::String(q.into()).to_canonical_string()
        );
        let (st, _, bytes) = http_raw(addr, "POST", "/api/v1/query", hdrs, body.as_bytes());
        (st, String::from_utf8_lossy(&bytes).into_owned())
    };
    let ch_jsoneachrow = |addr: &str, row_json: &str, hdrs: &[(&str, &str)]| -> (u16, String) {
        let mut h = vec![("Content-Type", "text/plain")];
        h.extend_from_slice(hdrs);
        let (st, _, bytes) = http_raw(
            addr,
            "POST",
            "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            &h,
            row_json.as_bytes(),
        );
        (st, String::from_utf8_lossy(&bytes).into_owned())
    };
    let fetch_span = |addr: &str, tid: &str, sid: &str, hdrs: &[(&str, &str)]| -> Vec<String> {
        let (st, body) = sql_hdrs(
            addr,
            &format!(
                "SELECT name, model, input_tokens, start_ns, output_text, attributes['a'], attributes['b'] \
                 FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ),
            hdrs,
        );
        assert_eq!(st, 200, "query span ({tid}/{sid}) on {addr}: {body}");
        let rows = query_rows(&body);
        assert_eq!(rows.len(), 1, "expected 1 merged row on {addr}: {body}");
        rows.into_iter().next().unwrap()
    };

    // ── Part A: Plain shards + --api-keys-file (every path in the table) ──
    let keys_file = dir.join("keys_plain.txt");
    std::fs::write(&keys_file, "admin:k_admin_p\nwriter:k_writer_p\n").expect("write keys");
    let keys_str = keys_file.to_str().unwrap().to_string();

    let spawn_keyed = |name: &str| -> (ChildGuard, String) {
        let addr = format!("127.0.0.1:{}", free_port());
        let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "serve",
                "--bind",
                &addr,
                "--data",
                dir.join(name).to_str().unwrap(),
                "--api-keys-file",
                &keys_str,
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn keyed shard");
        wait_ready(&addr, Duration::from_secs(30));
        (ChildGuard(child), addr)
    };

    let (solo_g, solo_addr) = spawn_keyed("solo");
    let (s0_g, a0) = spawn_keyed("s0");
    let (s1_g, a1) = spawn_keyed("s1");
    let coord_tcp_port = free_port();
    let coord_tcp_str = coord_tcp_port.to_string();
    let health_p = format!("127.0.0.1:{}", free_port());
    let (coord_g, coord_addr) = spawn_coord_with_health(
        &[a0.clone(), a1.clone()],
        &health_p,
        &[
            "--api-keys-file",
            &keys_str,
            "--clickhouse-tcp-port",
            &coord_tcp_str,
        ],
    );
    let writer_hdr = [("X-API-Key", "k_writer_p")];
    let admin_hdr = [("X-API-Key", "k_admin_p")];

    let ring = trajectdb::cluster::coordinator::parse_shard_spec(&format!(
        "0=http://{a0},1=http://{a1}"
    ))
    .unwrap();
    let s1_traces: Vec<String> = (1u128..5000)
        .map(|i| format!("{:032x}", 0x7c00_0000_0000_0000u128 + i))
        .filter(|tid| {
            ring.route(&trajectdb::cluster::sharding::canonical_shard_key(tid))
                .map(|sg| sg.shard_id)
                == Some(1)
        })
        .take(5)
        .collect();
    assert_eq!(s1_traces.len(), 5);

    // Baseline trigger directly on the standalone shard.
    let solo_tid = "4bf92f3577b34da6a3ce929d0e0e4736";
    let solo_sid = "00f067aa0ba902b7";
    let (st, b) = sql_hdrs(
        &solo_addr,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name, model, input_tokens, start_ns) VALUES \
             ('{solo_tid}','{solo_sid}','chat','gpt-4o',100,1760000000000000000)"
        ),
        &writer_hdr,
    );
    assert_eq!(st, 200, "solo insert 1: {b}");
    let (st, b) = sql_hdrs(
        &solo_addr,
        &format!(
            "INSERT INTO spans (trace_id, span_id, name) VALUES ('{solo_tid}','{solo_sid}','new name')"
        ),
        &writer_hdr,
    );
    assert_eq!(st, 200, "solo insert 2: {b}");
    let solo_row = fetch_span(&solo_addr, solo_tid, solo_sid, &admin_hdr);
    let expected_trigger = vec![
        "new name".to_string(),
        "gpt-4o".to_string(),
        "100".to_string(),
        "1760000000000000000".to_string(),
    ];
    assert_eq!(&solo_row[0..4], expected_trigger.as_slice());

    // A1: SQL VALUES
    {
        let tid = &s1_traces[0];
        let sid = "00f067aa0ba90201";
        let (st, b) = sql_hdrs(
            &coord_addr,
            &format!(
                "INSERT INTO spans (trace_id, span_id, name, model, input_tokens, output_text, start_ns) VALUES \
                 ('{tid}','{sid}','chat','gpt-4o',100,'keep me',1760000000000000000)"
            ),
            &writer_hdr,
        );
        assert_eq!(st, 200, "VALUES full: {b}");
        let (st, b) = sql_hdrs(
            &coord_addr,
            &format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid}','{sid}','new name')"),
            &writer_hdr,
        );
        assert_eq!(st, 200, "VALUES partial name: {b}");
        let row = fetch_span(&coord_addr, tid, sid, &admin_hdr);
        assert_eq!(&row[0..4], expected_trigger.as_slice(), "VALUES trigger parity");
        assert_eq!(row[4], "keep me");

        let (st, b) = sql_hdrs(
            &coord_addr,
            &format!("INSERT INTO spans (trace_id, span_id, output_text) VALUES ('{tid}','{sid}','')"),
            &writer_hdr,
        );
        assert_eq!(st, 200, "VALUES empty output_text: {b}");
        let row = fetch_span(&coord_addr, tid, sid, &admin_hdr);
        assert_eq!(&row[0..4], expected_trigger.as_slice(), "VALUES empty output_text keeps rest");
        assert_eq!(row[4], "", "VALUES output_text must be emptied");
    }

    // A2: ClickHouse HTTP JSONEachRow
    {
        let tid = &s1_traces[1];
        let sid = "00f067aa0ba90202";
        let full = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","model":"gpt-4o","input_tokens":100,"output_text":"keep me","start_ns":1760000000000000000,"attributes":{{"a":"va","b":"vb"}}}}"#
        );
        let (st, b) = ch_jsoneachrow(&coord_addr, &full, &writer_hdr);
        assert_eq!(st, 200, "JSONEachRow full: {b}");
        let (st, b) = ch_jsoneachrow(
            &coord_addr,
            &format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"new name"}}"#),
            &writer_hdr,
        );
        assert_eq!(st, 200, "JSONEachRow partial name: {b}");
        let row = fetch_span(&coord_addr, tid, sid, &admin_hdr);
        assert_eq!(&row[0..4], expected_trigger.as_slice(), "JSONEachRow trigger parity");
        assert_eq!((row[4].as_str(), row[5].as_str(), row[6].as_str()), ("keep me", "va", "vb"));

        let (st, b) = ch_jsoneachrow(
            &coord_addr,
            &format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","output_text":""}}"#),
            &writer_hdr,
        );
        assert_eq!(st, 200, "JSONEachRow empty output_text: {b}");
        let row = fetch_span(&coord_addr, tid, sid, &admin_hdr);
        assert_eq!(&row[0..4], expected_trigger.as_slice());
        assert_eq!((row[4].as_str(), row[5].as_str(), row[6].as_str()), ("", "va", "vb"));

        let (st, b) = ch_jsoneachrow(
            &coord_addr,
            &format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","attributes":{{"a":null}}}}"#),
            &writer_hdr,
        );
        assert_eq!(st, 200, "JSONEachRow clear attr a: {b}");
        let row = fetch_span(&coord_addr, tid, sid, &admin_hdr);
        assert_eq!(&row[0..4], expected_trigger.as_slice());
        assert_eq!(row[4], "");
        assert!(row[5].is_empty() || row[5] == "null", "attr a must be cleared: {row:?}");
        assert_eq!(row[6], "vb", "attr b must remain intact: {row:?}");
    }

    // A3: ClickHouse Native TCP streaming INSERT
    {
        let tid = &s1_traces[2];
        let sid = "00f067aa0ba90203";
        native_tcp_insert_spans(
            coord_tcp_port,
            "k_writer_p",
            &[
                NativeInsertCol::Str("trace_id", vec![tid.as_str()]),
                NativeInsertCol::Str("span_id", vec![sid]),
                NativeInsertCol::Str("name", vec!["chat"]),
                NativeInsertCol::Str("model", vec!["gpt-4o"]),
                NativeInsertCol::U64("input_tokens", vec![100]),
                NativeInsertCol::Str("output_text", vec!["keep me"]),
                NativeInsertCol::U64("start_ns", vec![1_760_000_000_000_000_000]),
            ],
        );
        native_tcp_insert_spans(
            coord_tcp_port,
            "k_writer_p",
            &[
                NativeInsertCol::Str("trace_id", vec![tid.as_str()]),
                NativeInsertCol::Str("span_id", vec![sid]),
                NativeInsertCol::Str("name", vec!["new name"]),
            ],
        );
        let row = fetch_span(&coord_addr, tid, sid, &admin_hdr);
        assert_eq!(&row[0..4], expected_trigger.as_slice(), "Native TCP trigger parity");
        assert_eq!(row[4], "keep me");

        native_tcp_insert_spans(
            coord_tcp_port,
            "k_writer_p",
            &[
                NativeInsertCol::Str("trace_id", vec![tid.as_str()]),
                NativeInsertCol::Str("span_id", vec![sid]),
                NativeInsertCol::Str("output_text", vec![""]),
            ],
        );
        let row = fetch_span(&coord_addr, tid, sid, &admin_hdr);
        assert_eq!(&row[0..4], expected_trigger.as_slice(), "Native TCP empty output_text keeps rest");
        assert_eq!(row[4], "");
    }

    // A4 & A5: REST `POST /api/v1/spans` and `POST /api/v1/spans/batch`
    for (idx, (path, is_batch)) in [
        ("/api/v1/spans", false),
        ("/api/v1/spans/batch", true),
    ]
    .into_iter()
    .enumerate()
    {
        let tid = &s1_traces[3 + idx];
        let sid = format!("00f067aa0ba9020{}", 4 + idx);
        let wrap = |obj: String| if is_batch { format!("[{obj}]") } else { obj };
        let full = wrap(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","model":"gpt-4o","input_tokens":100,"output_text":"keep me","start_ns":1760000000000000000,"attributes":{{"a":"va","b":"vb"}}}}"#
        ));
        let (st, _, b) = http_raw(&coord_addr, "POST", path, &writer_hdr, full.as_bytes());
        assert!((200..300).contains(&st), "{path} full: {st} {}", String::from_utf8_lossy(&b));

        let upd = wrap(format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"new name"}}"#));
        let (st, _, b) = http_raw(&coord_addr, "POST", path, &writer_hdr, upd.as_bytes());
        assert!((200..300).contains(&st), "{path} partial name: {st} {}", String::from_utf8_lossy(&b));
        let row = fetch_span(&coord_addr, tid, &sid, &admin_hdr);
        assert_eq!(&row[0..4], expected_trigger.as_slice(), "{path} trigger parity");
        assert_eq!((row[4].as_str(), row[5].as_str(), row[6].as_str()), ("keep me", "va", "vb"));

        let clr_out = wrap(format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","output_text":""}}"#));
        let (st, _, b) = http_raw(&coord_addr, "POST", path, &writer_hdr, clr_out.as_bytes());
        assert!((200..300).contains(&st), "{path} empty output_text: {st} {}", String::from_utf8_lossy(&b));
        let row = fetch_span(&coord_addr, tid, &sid, &admin_hdr);
        assert_eq!(&row[0..4], expected_trigger.as_slice());
        assert_eq!((row[4].as_str(), row[5].as_str(), row[6].as_str()), ("", "va", "vb"));

        let clr_a = wrap(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","attributes":{{"a":null}}}}"#
        ));
        let (st, _, b) = http_raw(&coord_addr, "POST", path, &writer_hdr, clr_a.as_bytes());
        assert!((200..300).contains(&st), "{path} clear attr a: {st} {}", String::from_utf8_lossy(&b));
        let row = fetch_span(&coord_addr, tid, &sid, &admin_hdr);
        assert_eq!(&row[0..4], expected_trigger.as_slice());
        assert_eq!(row[4], "");
        assert!(row[5].is_empty() || row[5] == "null", "{path} attr a must be cleared: {row:?}");
        assert_eq!(row[6], "vb", "{path} attr b must stay: {row:?}");
    }

    // Verify all 5 traces landed only on owner shard 1.
    for tid in &s1_traces {
        let (st0, b0) = sql_hdrs(&a0, &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'"), &admin_hdr);
        assert_eq!(st0, 200);
        assert_eq!(query_rows(&b0), vec![vec!["0".to_string()]]);
        let (st1, b1) = sql_hdrs(&a1, &format!("SELECT count() FROM spans WHERE trace_id = '{tid}'"), &admin_hdr);
        assert_eq!(st1, 200);
        assert_eq!(query_rows(&b1), vec![vec!["1".to_string()]]);
    }

    drop(coord_g);
    drop(s1_g);
    drop(s0_g);
    drop(solo_g);

    // ── Part B: Multi-Raft with OIDC forwarded login (`VALUES`, `JSONEachRow`, native TCP) ──
    {
        let bin = env!("CARGO_BIN_EXE_trajectdb");
        let oidc_secret = "tdb-coord-parity-oidc-secret-32bytes!";
        let oidc_iss = "https://idp.example.test";
        let oidc_aud = "trajectdb-parity";
        let oidc_args = [
            "--oidc-issuer",
            oidc_iss,
            "--oidc-audience",
            oidc_aud,
            "--oidc-hs256-secret",
            oidc_secret,
            "--oidc-allowed-algs",
            "HS256",
            "--oidc-write-roles",
            "writer",
            "--oidc-admin-roles",
            "admin",
        ];

        let http0 = format!("127.0.0.1:{}", free_port());
        let http1 = format!("127.0.0.1:{}", free_port());
        let raft0 = format!("127.0.0.1:{}", free_port());
        let raft1 = format!("127.0.0.1:{}", free_port());
        let peers = format!("1={raft0},2={raft1}");

        let spawn_mr_oidc = |nid: &str, http: &str, raft: &str, sub: &str| -> ChildGuard {
            let data_path = dir.join(sub);
            let mut args: Vec<&str> = vec![
                "serve",
                "--bind",
                http,
                "--data",
                data_path.to_str().unwrap(),
                "--multi-raft-shard-id",
                "0",
                "--multi-raft-node-id",
                nid,
                "--multi-raft-bind",
                raft,
                "--multi-raft-peers",
                &peers,
                "--multi-raft-heartbeat-ms",
                "50",
                "--multi-raft-election-timeout-ms",
                "180",
            ];
            args.extend_from_slice(&oidc_args);
            ChildGuard(
                Command::new(bin)
                    .args(&args)
                    // The test needs apply level 2, which this setting holds back.
                    .env_remove("TRAJECTDB_RAFT_PRESERVE_DOWNGRADE")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn mr oidc node"),
            )
        };
        let _m0 = spawn_mr_oidc("1", &http0, &raft0, "mr_oidc_0");
        let _m1 = spawn_mr_oidc("2", &http1, &raft1, "mr_oidc_1");
        wait_ready(&http0, Duration::from_secs(30));
        wait_ready(&http1, Duration::from_secs(30));

        let mr_coord = format!("127.0.0.1:{}", free_port());
        let mr_tcp_port = free_port();
        let mr_tcp_str = mr_tcp_port.to_string();
        let mr_spec = format!("0=1@http://{http0}|{raft0}+2@http://{http1}|{raft1}");
        let mut cargs: Vec<&str> = vec![
            "coordinator",
            "--bind",
            &mr_coord,
            "--multi-raft-shards",
            &mr_spec,
            "--clickhouse-tcp-port",
            &mr_tcp_str,
        ];
        cargs.extend_from_slice(&oidc_args);
        let _mc = ChildGuard(
            Command::new(bin)
                .args(&cargs)
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn mr oidc coordinator"),
        );
        wait_ready(&mr_coord, Duration::from_secs(30));

        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + 3600;
        let writer_claims_val = json::parse(&format!(
            r#"{{"iss":"{oidc_iss}","aud":"{oidc_aud}","sub":"oidc-writer","role":"writer","tenant_id":"oidc-t1","exp":{exp}}}"#
        ))
        .unwrap();
        let writer_jwt = sign_jwt_hs256(
            None,
            writer_claims_val.as_object().unwrap(),
            oidc_secret.as_bytes(),
        );
        let bearer = format!("Bearer {writer_jwt}");
        let auth_hdr = [("Authorization", bearer.as_str())];
        let admin_claims_val = json::parse(&format!(
            r#"{{"iss":"{oidc_iss}","aud":"{oidc_aud}","sub":"oidc-admin","role":"admin","exp":{exp}}}"#
        ))
        .unwrap();
        let admin_jwt = sign_jwt_hs256(
            None,
            admin_claims_val.as_object().unwrap(),
            oidc_secret.as_bytes(),
        );
        let admin_bearer = format!("Bearer {admin_jwt}");
        let mr_admin_hdr = [("Authorization", admin_bearer.as_str())];

        // Wait for Raft leader election.
        let ready_tid = "4bf92f3577b34da6a3ce929d0e0e4900";
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let (st, body) = sql_hdrs(
                &mr_coord,
                &format!(
                    "INSERT INTO spans (trace_id, span_id, name, start_ns) VALUES ('{ready_tid}','00f067aa0ba90900','ready',1760000000000000000)"
                ),
                &auth_hdr,
            );
            if st == 200 {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "Multi-Raft OIDC leader never ready (last={st}: {body})"
            );
            std::thread::sleep(Duration::from_millis(150));
        }

        let wait_both_replicas = |tid: &str, sid: &str, want_name: &str, want_out: &str| -> Vec<String> {
            let dl = Instant::now() + Duration::from_secs(15);
            loop {
                let mut ok_rows = Vec::new();
                for ep in [&http0, &http1] {
                    let (st, body) = sql_hdrs(
                        ep,
                        &format!(
                            "SELECT name, model, input_tokens, start_ns, output_text, attributes['a'], attributes['b'] \
                             FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
                        ),
                        &mr_admin_hdr,
                    );
                    if st == 200 {
                        let rows = query_rows(&body);
                        if rows.len() == 1 && rows[0][0] == want_name && rows[0][4] == want_out {
                            ok_rows.push(rows.into_iter().next().unwrap());
                        }
                    }
                }
                if ok_rows.len() == 2 {
                    assert_eq!(ok_rows[0], ok_rows[1], "replicas diverged for {tid}/{sid}");
                    return ok_rows.into_iter().next().unwrap();
                }
                assert!(Instant::now() < dl, "replicas did not converge for {tid}/{sid}");
                std::thread::sleep(Duration::from_millis(80));
            }
        };

        // B1: VALUES via OIDC
        let t_v = "4bf92f3577b34da6a3ce929d0e0e4901";
        let s_v = "00f067aa0ba90901";
        let (st, b) = sql_hdrs(
            &mr_coord,
            &format!(
                "INSERT INTO spans (trace_id, span_id, name, model, input_tokens, output_text, start_ns) VALUES \
                 ('{t_v}','{s_v}','chat','gpt-4o',100,'keep me',1760000000000000000)"
            ),
            &auth_hdr,
        );
        assert_eq!(st, 200, "MR OIDC VALUES full: {b}");
        let (st, b) = sql_hdrs(
            &mr_coord,
            &format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{t_v}','{s_v}','new name')"),
            &auth_hdr,
        );
        assert_eq!(st, 200, "MR OIDC VALUES partial: {b}");
        let r = wait_both_replicas(t_v, s_v, "new name", "keep me");
        assert_eq!((r[1].as_str(), r[2].as_str()), ("gpt-4o", "100"));

        let (st, b) = sql_hdrs(
            &mr_coord,
            &format!("INSERT INTO spans (trace_id, span_id, output_text) VALUES ('{t_v}','{s_v}','')"),
            &auth_hdr,
        );
        assert_eq!(st, 200, "MR OIDC VALUES empty output_text: {b}");
        let r = wait_both_replicas(t_v, s_v, "new name", "");
        assert_eq!((r[1].as_str(), r[2].as_str()), ("gpt-4o", "100"));

        // B2: JSONEachRow via OIDC
        let t_j = "4bf92f3577b34da6a3ce929d0e0e4902";
        let s_j = "00f067aa0ba90902";
        let (st, b) = ch_jsoneachrow(
            &mr_coord,
            &format!(
                r#"{{"trace_id":"{t_j}","span_id":"{s_j}","name":"chat","model":"gpt-4o","input_tokens":100,"output_text":"keep me","start_ns":1760000000000000000,"attributes":{{"a":"va","b":"vb"}}}}"#
            ),
            &auth_hdr,
        );
        assert_eq!(st, 200, "MR OIDC JSONEachRow full: {b}");
        let (st, b) = ch_jsoneachrow(
            &mr_coord,
            &format!(r#"{{"trace_id":"{t_j}","span_id":"{s_j}","name":"new name"}}"#),
            &auth_hdr,
        );
        assert_eq!(st, 200, "MR OIDC JSONEachRow partial: {b}");
        let r = wait_both_replicas(t_j, s_j, "new name", "keep me");
        assert_eq!((r[1].as_str(), r[2].as_str(), r[5].as_str(), r[6].as_str()), ("gpt-4o", "100", "va", "vb"));

        let (st, b) = ch_jsoneachrow(
            &mr_coord,
            &format!(r#"{{"trace_id":"{t_j}","span_id":"{s_j}","attributes":{{"a":null}}}}"#),
            &auth_hdr,
        );
        assert_eq!(st, 200, "MR OIDC JSONEachRow clear a: {b}");
        let dl = Instant::now() + Duration::from_secs(15);
        loop {
            let r0 = fetch_span(&http0, t_j, s_j, &mr_admin_hdr);
            let r1 = fetch_span(&http1, t_j, s_j, &mr_admin_hdr);
            if r0 == r1 && (r0[5].is_empty() || r0[5] == "null") {
                assert_eq!((r0[0].as_str(), r0[1].as_str(), r0[2].as_str(), r0[6].as_str()), ("new name", "gpt-4o", "100", "vb"));
                break;
            }
            assert!(Instant::now() < dl, "MR OIDC attr clear did not converge: {r0:?} {r1:?}");
            std::thread::sleep(Duration::from_millis(80));
        }

        // B3: Native TCP via OIDC
        let t_n = "4bf92f3577b34da6a3ce929d0e0e4903";
        let s_n = "00f067aa0ba90903";
        native_tcp_insert_spans(
            mr_tcp_port,
            &writer_jwt,
            &[
                NativeInsertCol::Str("trace_id", vec![t_n]),
                NativeInsertCol::Str("span_id", vec![s_n]),
                NativeInsertCol::Str("name", vec!["chat"]),
                NativeInsertCol::Str("model", vec!["gpt-4o"]),
                NativeInsertCol::U64("input_tokens", vec![100]),
                NativeInsertCol::Str("output_text", vec!["keep me"]),
                NativeInsertCol::U64("start_ns", vec![1_760_000_000_000_000_000]),
            ],
        );
        native_tcp_insert_spans(
            mr_tcp_port,
            &writer_jwt,
            &[
                NativeInsertCol::Str("trace_id", vec![t_n]),
                NativeInsertCol::Str("span_id", vec![s_n]),
                NativeInsertCol::Str("name", vec!["new name"]),
            ],
        );
        let r = wait_both_replicas(t_n, s_n, "new name", "keep me");
        assert_eq!((r[1].as_str(), r[2].as_str()), ("gpt-4o", "100"));
    }

    // ── Part C: Multi-Raft keyless REST (`POST /api/v1/spans` and `/batch`) keeps old start_ns ──
    {
        let bin = env!("CARGO_BIN_EXE_trajectdb");
        let http0 = format!("127.0.0.1:{}", free_port());
        let http1 = format!("127.0.0.1:{}", free_port());
        let raft0 = format!("127.0.0.1:{}", free_port());
        let raft1 = format!("127.0.0.1:{}", free_port());
        let peers = format!("1={raft0},2={raft1}");
        let spawn_mr = |nid: &str, http: &str, raft: &str, sub: &str| -> ChildGuard {
            ChildGuard(
                Command::new(bin)
                    .args([
                        "serve",
                        "--bind",
                        http,
                        "--data",
                        dir.join(sub).to_str().unwrap(),
                        "--multi-raft-shard-id",
                        "0",
                        "--multi-raft-node-id",
                        nid,
                        "--multi-raft-bind",
                        raft,
                        "--multi-raft-peers",
                        &peers,
                        "--multi-raft-heartbeat-ms",
                        "50",
                        "--multi-raft-election-timeout-ms",
                        "180",
                    ])
                    // The test needs apply level 2, which this setting holds back.
                    .env_remove("TRAJECTDB_RAFT_PRESERVE_DOWNGRADE")
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .expect("spawn mr node"),
            )
        };
        let _k0 = spawn_mr("1", &http0, &raft0, "mr_keyless_0");
        let _k1 = spawn_mr("2", &http1, &raft1, "mr_keyless_1");
        wait_ready(&http0, Duration::from_secs(30));
        wait_ready(&http1, Duration::from_secs(30));

        let mr_coord = format!("127.0.0.1:{}", free_port());
        let mr_spec = format!("0=1@http://{http0}|{raft0}+2@http://{http1}|{raft1}");
        let _kc = ChildGuard(
            Command::new(bin)
                .args(["coordinator", "--bind", &mr_coord, "--multi-raft-shards", &mr_spec])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn keyless mr coordinator"),
        );
        wait_ready(&mr_coord, Duration::from_secs(30));

        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let (st, _) = http_request(
                &mr_coord,
                "POST",
                "/api/v1/spans",
                r#"{"trace_id":"4bf92f3577b34da6a3ce929d0e0e4a00","span_id":"00f067aa0ba90a00","name":"ready","start_ns":1760000000000000000}"#,
            );
            if (200..300).contains(&st) {
                break;
            }
            assert!(Instant::now() < deadline, "keyless MR leader never ready (last={st})");
            std::thread::sleep(Duration::from_millis(150));
        }

        for (idx, (path, is_batch)) in [("/api/v1/spans", false), ("/api/v1/spans/batch", true)]
            .into_iter()
            .enumerate()
        {
            let tid = format!("4bf92f3577b34da6a3ce929d0e0e4a0{}", idx + 1);
            let sid = format!("00f067aa0ba90a0{}", idx + 1);
            let wrap = |obj: String| if is_batch { format!("[{obj}]") } else { obj };
            let (st, b) = http_request(
                &mr_coord,
                "POST",
                path,
                &wrap(format!(
                    r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","model":"gpt-4o","input_tokens":100,"output_text":"keep me","start_ns":1760000000000000000,"attributes":{{"a":"va","b":"vb"}}}}"#
                )),
            );
            assert!((200..300).contains(&st), "keyless MR {path} full: {st} {b}");
            let (st, b) = http_request(
                &mr_coord,
                "POST",
                path,
                &wrap(format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"new name"}}"#)),
            );
            assert!((200..300).contains(&st), "keyless MR {path} partial: {st} {b}");
            let (st, b) = http_request(
                &mr_coord,
                "POST",
                path,
                &wrap(format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","output_text":""}}"#)),
            );
            assert!((200..300).contains(&st), "keyless MR {path} empty output_text: {st} {b}");
            let (st, b) = http_request(
                &mr_coord,
                "POST",
                path,
                &wrap(format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","attributes":{{"a":null}}}}"#)),
            );
            assert!((200..300).contains(&st), "keyless MR {path} clear a: {st} {b}");

            let dl = Instant::now() + Duration::from_secs(15);
            loop {
                let r0 = fetch_span(&http0, &tid, &sid, &[]);
                let r1 = fetch_span(&http1, &tid, &sid, &[]);
                if r0 == r1
                    && r0[0] == "new name"
                    && r0[4].is_empty()
                    && (r0[5].is_empty() || r0[5] == "null")
                {
                    assert_eq!(
                        &r0[0..4],
                        expected_trigger.as_slice(),
                        "keyless MR {path} must keep old start_ns, model, and tokens"
                    );
                    assert_eq!(r0[6], "vb");
                    break;
                }
                assert!(Instant::now() < dl, "keyless MR {path} replicas did not converge: {r0:?} {r1:?}");
                std::thread::sleep(Duration::from_millis(80));
            }
        }
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_partial_span_scoped_key_enforces_project_id_uuid_column() {
    let dir = make_temp_dir("tdb_partial_span_scoped_uuid");
    let p1 = "11111111-1111-4111-8111-111111111111";
    let p2 = "22222222-2222-4222-8222-222222222222";

    let keys_file = dir.join("keys_scoped.txt");
    std::fs::write(&keys_file, format!("admin:k_admin_s\nt:K:project_id={p1}\n"))
        .expect("write keys");
    let keys_str = keys_file.to_str().unwrap().to_string();

    // Plain shards WITHOUT keys, with column `project_id UUID`.
    let (s0, a0) = spawn_shard(&dir, "s0");
    let (s1, a1) = spawn_shard(&dir, "s1");
    let health = format!("127.0.0.1:{}", free_port());
    let (coord_g, coord_addr) = spawn_coord_with_health(
        &[a0.clone(), a1.clone()],
        &health,
        &["--api-keys-file", &keys_str],
    );

    let sql_hdrs = |addr: &str, q: &str, hdrs: &[(&str, &str)]| -> (u16, String) {
        let body = format!(
            r#"{{"query":{}}}"#,
            json::JsonValue::String(q.into()).to_canonical_string()
        );
        let (st, _, bytes) = http_raw(addr, "POST", "/api/v1/query", hdrs, body.as_bytes());
        (st, String::from_utf8_lossy(&bytes).into_owned())
    };
    let ch_jsoneachrow = |addr: &str, row_json: &str, hdrs: &[(&str, &str)]| -> (u16, String) {
        let mut h = vec![("Content-Type", "text/plain")];
        h.extend_from_slice(hdrs);
        let (st, _, bytes) = http_raw(
            addr,
            "POST",
            "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            &h,
            row_json.as_bytes(),
        );
        (st, String::from_utf8_lossy(&bytes).into_owned())
    };

    let admin_hdr = [("X-API-Key", "k_admin_s")];
    let tenant_hdr = [("X-API-Key", "K")];
    let (st, b) = sql_hdrs(&coord_addr, "ALTER TABLE spans ADD COLUMN project_id UUID", &admin_hdr);
    assert_eq!(st, 200, "ALTER TABLE ADD COLUMN project_id UUID: {b}");

    let ring = trajectdb::cluster::coordinator::parse_shard_spec(&format!(
        "0=http://{a0},1=http://{a1}"
    ))
    .unwrap();
    let s1_traces: Vec<String> = (1u128..5000)
        .map(|i| format!("{:032x}", 0x7d00_0000_0000_0000u128 + i))
        .filter(|tid| {
            ring.route(&trajectdb::cluster::sharding::canonical_shard_key(tid))
                .map(|sg| sg.shard_id)
                == Some(1)
        })
        .take(4)
        .collect();
    assert_eq!(s1_traces.len(), 4);

    // 1. Full span then only `name` on REST /spans, /batch, JSONEachRow, and VALUES: rest stays and project_id == P1.
    let read_s1 = |tid: &str, sid: &str| -> Vec<String> {
        let (st0, b0) = sql_hdrs(&a0, &format!("SELECT count() FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"), &[]);
        assert_eq!(st0, 200);
        assert_eq!(query_rows(&b0), vec![vec!["0".to_string()]]);
        let (st1, b1) = sql_hdrs(
            &a1,
            &format!(
                "SELECT name, model, input_tokens, start_ns, project_id FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"
            ),
            &[],
        );
        assert_eq!(st1, 200, "read shard 1 ({tid}/{sid}): {b1}");
        let rows = query_rows(&b1);
        assert_eq!(rows.len(), 1, "expected 1 row on shard 1: {b1}");
        rows.into_iter().next().unwrap()
    };

    // REST /api/v1/spans
    {
        let tid = &s1_traces[0];
        let sid = "0000000000001001";
        let full = format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","model":"gpt-4o","input_tokens":100,"start_ns":1760000000000000000}}"#
        );
        let (st, _, b) = http_raw(&coord_addr, "POST", "/api/v1/spans", &tenant_hdr, full.as_bytes());
        assert!((200..300).contains(&st), "REST full: {st} {}", String::from_utf8_lossy(&b));
        let upd = format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"new name"}}"#);
        let (st, _, b) = http_raw(&coord_addr, "POST", "/api/v1/spans", &tenant_hdr, upd.as_bytes());
        assert!((200..300).contains(&st), "REST partial: {st} {}", String::from_utf8_lossy(&b));
        assert_eq!(
            read_s1(tid, sid),
            vec!["new name", "gpt-4o", "100", "1760000000000000000", p1]
        );
    }

    // JSONEachRow
    {
        let tid = &s1_traces[1];
        let sid = "0000000000001002";
        let (st, b) = ch_jsoneachrow(
            &coord_addr,
            &format!(
                r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"chat","model":"gpt-4o","input_tokens":100,"start_ns":1760000000000000000}}"#
            ),
            &tenant_hdr,
        );
        assert_eq!(st, 200, "JSONEachRow full: {b}");
        let (st, b) = ch_jsoneachrow(
            &coord_addr,
            &format!(r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"new name"}}"#),
            &tenant_hdr,
        );
        assert_eq!(st, 200, "JSONEachRow partial: {b}");
        assert_eq!(
            read_s1(tid, sid),
            vec!["new name", "gpt-4o", "100", "1760000000000000000", p1]
        );
    }

    // SQL VALUES
    {
        let tid = &s1_traces[2];
        let sid = "0000000000001003";
        let (st, b) = sql_hdrs(
            &coord_addr,
            &format!(
                "INSERT INTO spans (trace_id, span_id, name, model, input_tokens, start_ns) VALUES \
                 ('{tid}','{sid}','chat','gpt-4o',100,1760000000000000000)"
            ),
            &tenant_hdr,
        );
        assert_eq!(st, 200, "VALUES full: {b}");
        let (st, b) = sql_hdrs(
            &coord_addr,
            &format!("INSERT INTO spans (trace_id, span_id, name) VALUES ('{tid}','{sid}','new name')"),
            &tenant_hdr,
        );
        assert_eq!(st, 200, "VALUES partial: {b}");
        assert_eq!(
            read_s1(tid, sid),
            vec!["new name", "gpt-4o", "100", "1760000000000000000", p1]
        );
    }

    // 2. Policy-enforced JSON shapes on BOTH REST (/api/v1/spans, /batch) AND JSONEachRow:
    //    (a) `Project_ID`: P2
    //    (b) top-level `project_id`: P2 beside `project_id`: P1 in `attributes`
    //    (c) `"attributes":{"project_id":null}`
    //    ALL must be stored on shard 1 as P1!
    let tid = &s1_traces[3];
    let cases = [
        (
            "upper_project_id",
            format!(r#""Project_ID":"{p2}""#),
        ),
        (
            "top_p2_beside_attr_p1",
            format!(r#""project_id":"{p2}","attributes":{{"project_id":"{p1}"}}"#),
        ),
        (
            "attr_project_id_null",
            r#""attributes":{"project_id":null}"#.to_string(),
        ),
    ];

    let mut seq = 1u32;
    for (label, extra_json) in &cases {
        // POST /api/v1/spans
        let sid_r = format!("{:016x}", 0x2000 + seq);
        seq += 1;
        let body_r = format!(r#"{{"trace_id":"{tid}","span_id":"{sid_r}","name":"{label}_rest",{extra_json}}}"#);
        let (st, _, b) = http_raw(&coord_addr, "POST", "/api/v1/spans", &tenant_hdr, body_r.as_bytes());
        assert!((200..300).contains(&st), "REST {label}: {st} {}", String::from_utf8_lossy(&b));
        assert_eq!(read_s1(tid, &sid_r)[4], p1, "REST {label} must store project_id={p1}");

        // POST /api/v1/spans/batch
        let sid_b = format!("{:016x}", 0x2000 + seq);
        seq += 1;
        let body_b = format!(r#"[{{"trace_id":"{tid}","span_id":"{sid_b}","name":"{label}_batch",{extra_json}}}]"#);
        let (st, _, b) = http_raw(&coord_addr, "POST", "/api/v1/spans/batch", &tenant_hdr, body_b.as_bytes());
        assert!((200..300).contains(&st), "batch {label}: {st} {}", String::from_utf8_lossy(&b));
        assert_eq!(read_s1(tid, &sid_b)[4], p1, "batch {label} must store project_id={p1}");

        // JSONEachRow
        let sid_j = format!("{:016x}", 0x2000 + seq);
        seq += 1;
        let body_j = format!(r#"{{"trace_id":"{tid}","span_id":"{sid_j}","name":"{label}_ch",{extra_json}}}"#);
        let (st, b) = ch_jsoneachrow(&coord_addr, &body_j, &tenant_hdr);
        assert_eq!(st, 200, "JSONEachRow {label}: {b}");
        assert_eq!(read_s1(tid, &sid_j)[4], p1, "JSONEachRow {label} must store project_id={p1}");
    }

    // Sanity check: genuine cross-tenant `project_id: P2` alone is refused with 403.
    let bad = format!(r#"{{"trace_id":"{tid}","span_id":"0000000000009999","name":"bad","project_id":"{p2}"}}"#);
    let (st, _, b) = http_raw(&coord_addr, "POST", "/api/v1/spans", &tenant_hdr, bad.as_bytes());
    assert_eq!(st, 403, "cross-tenant P2 must be rejected 403: {}", String::from_utf8_lossy(&b));

    drop(coord_g);
    drop(s1);
    drop(s0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_move_past_end_ns_preserved_on_both_shards_and_resend() {
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::thread;
    use std::time::Instant;

    let dir = make_temp_dir("tdb_move_past_end_ns");
    let past_end_ns: u64 = 1_700_000_000_000_000_000;

    let sql_hdrs = |addr: &str, q: &str, hdrs: &[(&str, &str)]| -> (u16, String) {
        let body = format!(
            r#"{{"query":{}}}"#,
            json::JsonValue::String(q.into()).to_canonical_string()
        );
        let (st, _, bytes) = http_raw(addr, "POST", "/api/v1/query", hdrs, body.as_bytes());
        (st, String::from_utf8_lossy(&bytes).into_owned())
    };
    let query_end_ns = |addr: &str, tid: &str, sid: &str| -> String {
        let (st, body) = sql_hdrs(
            addr,
            &format!("SELECT end_ns FROM spans WHERE trace_id = '{tid}' AND span_id = '{sid}'"),
            &[],
        );
        assert_eq!(st, 200, "SELECT end_ns on {addr} ({tid}/{sid}): {body}");
        let rows = query_rows(&body);
        assert_eq!(rows.len(), 1, "expected 1 row on {addr} ({tid}/{sid}): {body}");
        rows[0][0].clone()
    };

    // ── Part A: Active rebalance move (paused in BACKFILLING with dual-write active) ──
    {
        let (s0, a0) = spawn_shard(&dir, "m_s0");
        let (s1, a1) = spawn_shard(&dir, "m_s1");
        let (s2, a2) = spawn_shard(&dir, "m_s2");

        // Minimal TCP proxy in front of shard 0 that holds `/rebalance/export` until released.
        let hold_export = Arc::new(AtomicBool::new(true));
        let export_waiting = Arc::new(AtomicUsize::new(0));
        let stop_proxy = Arc::new(AtomicBool::new(false));
        let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let proxy_addr = proxy_listener.local_addr().unwrap().to_string();
        proxy_listener.set_nonblocking(true).unwrap();

        let p_hold = hold_export.clone();
        let p_wait = export_waiting.clone();
        let p_stop = stop_proxy.clone();
        let p_up = a0.clone();
        let proxy_handle = thread::spawn(move || {
            while !p_stop.load(Ordering::Acquire) {
                match proxy_listener.accept() {
                    Ok((mut client, _)) => {
                        let hold = p_hold.clone();
                        let wait = p_wait.clone();
                        let up = p_up.clone();
                        thread::spawn(move || {
                            let _ = client.set_read_timeout(Some(Duration::from_secs(30)));
                            let mut buf = Vec::new();
                            let mut tmp = [0u8; 4096];
                            let head_end;
                            loop {
                                match client.read(&mut tmp) {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => {
                                        buf.extend_from_slice(&tmp[..n]);
                                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                                            head_end = pos + 4;
                                            break;
                                        }
                                    }
                                }
                            }
                            let head_str = String::from_utf8_lossy(&buf[..head_end]).to_string();
                            let content_len: usize = head_str
                                .lines()
                                .find_map(|l| {
                                    let (k, v) = l.split_once(':')?;
                                    k.eq_ignore_ascii_case("content-length")
                                        .then(|| v.trim().parse().ok())?
                                })
                                .unwrap_or(0);
                            while buf.len() < head_end + content_len {
                                match client.read(&mut tmp) {
                                    Ok(0) | Err(_) => break,
                                    Ok(n) => buf.extend_from_slice(&tmp[..n]),
                                }
                            }
                            let req_line = head_str.lines().next().unwrap_or("");
                            if req_line.contains("/api/v1/internal/shard/export")
                                && !req_line.contains("preflight")
                            {
                                wait.fetch_add(1, Ordering::AcqRel);
                                while hold.load(Ordering::Acquire) {
                                    thread::sleep(Duration::from_millis(20));
                                }
                            }
                            let mut fwd_head = String::new();
                            for (i, line) in head_str.split("\r\n").enumerate() {
                                if line.is_empty() {
                                    continue;
                                }
                                if i > 0
                                    && line
                                        .split_once(':')
                                        .is_some_and(|(k, _)| k.eq_ignore_ascii_case("connection"))
                                {
                                    continue;
                                }
                                fwd_head.push_str(line);
                                fwd_head.push_str("\r\n");
                            }
                            fwd_head.push_str("Connection: close\r\n\r\n");
                            let Ok(mut upstream) = TcpStream::connect(&up) else {
                                return;
                            };
                            let _ = upstream.set_read_timeout(Some(Duration::from_secs(30)));
                            let _ = upstream.write_all(fwd_head.as_bytes());
                            let _ = upstream.write_all(&buf[head_end..head_end + content_len]);
                            let mut resp = Vec::new();
                            let _ = upstream.read_to_end(&mut resp);
                            let _ = client.write_all(&resp);
                        });
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let keys_m = dir.join("keys_move.txt");
        std::fs::write(&keys_m, "admin:k_admin_m\nwriter:k_writer_m\n").unwrap();
        let state_dir = dir.join("coord_move_state");
        let health_m = format!("127.0.0.1:{}", free_port());
        let (coord_g, coord_addr) = spawn_coord_with_health(
            &[proxy_addr.clone(), a1.clone()],
            &health_m,
            &[
                "--state-dir",
                state_dir.to_str().unwrap(),
                "--api-keys-file",
                keys_m.to_str().unwrap(),
            ],
        );
        let admin_hdr = [("X-API-Key", "k_admin_m")];
        let writer_hdr = [("X-API-Key", "k_writer_m")];

        let mut ring2 = trajectdb::cluster::sharding::ConsistentHashRing::new(128);
        ring2.add_shard(0, vec![format!("http://{proxy_addr}")]);
        ring2.add_shard(1, vec![format!("http://{a1}")]);
        let mut ring3 = ring2.clone();
        ring3.add_shard(2, vec![format!("http://{a2}")]);

        let moving_tid = (1u128..5000)
            .map(|i| format!("{:032x}", 0x7f00_0000_0000_0000u128 + i))
            .find(|tid| {
                let k = trajectdb::cluster::sharding::canonical_shard_key(tid);
                ring2.route(&k).map(|s| s.shard_id) == Some(0)
                    && ring3.route(&k).map(|s| s.shard_id) == Some(2)
            })
            .expect("find trace moving 0 -> 2");

        // Seed 1 span on shard 0 so BACKFILLING calls shard 0's `/rebalance/export`.
        let seed = format!(
            r#"[{{"trace_id":"{moving_tid}","span_id":"0000000000000001","name":"seed","start_ns":1700000000000000000,"end_ns":1700000000000001000}}]"#
        );
        let (st, _, b) = http_raw(&coord_addr, "POST", "/api/v1/spans/batch", &writer_hdr, seed.as_bytes());
        assert!((200..300).contains(&st), "seed span: {st} {}", String::from_utf8_lossy(&b));

        // Start rebalance adding shard 2; it blocks in BACKFILLING with dual-write active.
        let ca_bg = coord_addr.clone();
        let a2_bg = a2.clone();
        let rebal_thread = thread::spawn(move || {
            let body = format!(r#"{{"shard_id":2,"endpoints":["http://{a2_bg}"]}}"#);
            http_raw(
                &ca_bg,
                "POST",
                "/api/v1/cluster/rebalance",
                &[("X-API-Key", "k_admin_m")],
                body.as_bytes(),
            )
        });
        let dl = Instant::now() + Duration::from_secs(15);
        loop {
            if export_waiting.load(Ordering::Acquire) >= 1 {
                let (st, _, sb) = http_raw(&coord_addr, "GET", "/api/v1/cluster/rebalance/status", &admin_hdr, b"");
                if st == 200 && String::from_utf8_lossy(&sb).contains("BACKFILLING") {
                    break;
                }
            }
            assert!(Instant::now() < dl, "rebalance did not reach BACKFILLING");
            thread::sleep(Duration::from_millis(50));
        }

        // Write rows with ONLY a past `end_ns` across REST /spans, /batch, JSONEachRow, and VALUES.
        let cases = [
            ("0000000000003001", "rest_single"),
            ("0000000000003002", "rest_batch"),
            ("0000000000003003", "ch_jsoneachrow"),
            ("0000000000003004", "ch_values"),
        ];
        // 1. POST /api/v1/spans
        let (st, _, b) = http_raw(
            &coord_addr,
            "POST",
            "/api/v1/spans",
            &writer_hdr,
            format!(r#"{{"trace_id":"{moving_tid}","span_id":"0000000000003001","end_ns":{past_end_ns}}}"#).as_bytes(),
        );
        assert!((200..300).contains(&st), "move REST single: {st} {}", String::from_utf8_lossy(&b));
        // 2. POST /api/v1/spans/batch
        let (st, _, b) = http_raw(
            &coord_addr,
            "POST",
            "/api/v1/spans/batch",
            &writer_hdr,
            format!(r#"[{{"trace_id":"{moving_tid}","span_id":"0000000000003002","end_ns":{past_end_ns}}}]"#).as_bytes(),
        );
        assert!((200..300).contains(&st), "move REST batch: {st} {}", String::from_utf8_lossy(&b));
        // 3. JSONEachRow
        let (st, _, b) = http_raw(
            &coord_addr,
            "POST",
            "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow",
            &[("Content-Type", "text/plain"), ("X-API-Key", "k_writer_m")],
            format!(r#"{{"trace_id":"{moving_tid}","span_id":"0000000000003003","end_ns":{past_end_ns}}}"#).as_bytes(),
        );
        assert_eq!(st, 200, "move JSONEachRow: {st} {}", String::from_utf8_lossy(&b));
        // 4. SQL VALUES
        let (st, b) = sql_hdrs(
            &coord_addr,
            &format!("INSERT INTO spans (trace_id, span_id, end_ns) VALUES ('{moving_tid}','0000000000003004',{past_end_ns})"),
            &writer_hdr,
        );
        assert_eq!(st, 200, "move SQL VALUES: {b}");

        let want_end = past_end_ns.to_string();
        for (sid, label) in cases {
            assert_eq!(
                query_end_ns(&a0, &moving_tid, sid),
                want_end,
                "{label}: source shard 0 lost past end_ns during move"
            );
            assert_eq!(
                query_end_ns(&a2, &moving_tid, sid),
                want_end,
                "{label}: target shard 2 lost past end_ns during move"
            );
        }

        // Release export hold and join rebalance cleanly.
        hold_export.store(false, Ordering::Release);
        let (rst, _, rb) = rebal_thread.join().expect("rebalance thread");
        assert_eq!(rst, 200, "rebalance completion: {}", String::from_utf8_lossy(&rb));

        stop_proxy.store(true, Ordering::Release);
        let _ = proxy_handle.join();
        drop(coord_g);
        drop(s2);
        drop(s1);
        drop(s0);
    }

    // ── Part B: Stale-route 409 resend via `resend_stale_refused_span_batches` across real shards ──
    {
        let (rs0, ra0) = spawn_shard(&dir, "r_s0");
        let (rs1, ra1) = spawn_shard(&dir, "r_s1");

        // Mock Raft /topology endpoint: serves epoch=0 until armed, then epoch=5 + dual_write to shard 1.
        let armed = Arc::new(AtomicBool::new(false));
        let stop_raft = Arc::new(AtomicBool::new(false));
        let raft_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let raft_addr = raft_listener.local_addr().unwrap().to_string();
        raft_listener.set_nonblocking(true).unwrap();

        let r_armed = armed.clone();
        let r_stop = stop_raft.clone();
        let ra0_ep = format!("http://{ra0}");
        let ra1_ep = format!("http://{ra1}");
        let raft_handle = thread::spawn(move || {
            let dw_inner = format!(
                r#"{{"active":true,"shard_id":1,"endpoints":["{ra1_ep}"],"migration_id":"mig-resend-end"}}"#
            );
            let dw_escaped = json::JsonValue::String(dw_inner).to_canonical_string();
            let topo_initial = format!(r#"{{"epoch":0,"shards":{{"0":["{ra0_ep}"]}},"metadata":{{}}}}"#);
            let topo_armed = format!(
                r#"{{"epoch":5,"shards":{{"0":["{ra0_ep}"]}},"metadata":{{"rebalance.dual_write":{dw_escaped}}}}}"#
            );
            while !r_stop.load(Ordering::Acquire) {
                match raft_listener.accept() {
                    Ok((mut s, _)) => {
                        let mut buf = [0u8; 2048];
                        let _ = s.read(&mut buf);
                        let body = if r_armed.load(Ordering::Acquire) {
                            &topo_armed
                        } else {
                            &topo_initial
                        };
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });

        let health_r = format!("127.0.0.1:{}", free_port());
        let raft_url = format!("http://{raft_addr}");
        let (coord_r, coord_r_addr) = spawn_coord_with_health(
            std::slice::from_ref(&ra0),
            &health_r,
            &["--raft-endpoints", &raft_url],
        );

        let mut ring1 = trajectdb::cluster::sharding::ConsistentHashRing::new(128);
        ring1.add_shard(0, vec![format!("http://{ra0}")]);
        let mut ring2 = ring1.clone();
        ring2.add_shard(1, vec![format!("http://{ra1}")]);
        let resend_tid = (1u128..5000)
            .map(|i| format!("{:032x}", 0x7e50_0000_0000_0000u128 + i))
            .find(|tid| {
                let k = trajectdb::cluster::sharding::canonical_shard_key(tid);
                ring1.route(&k).map(|s| s.shard_id) == Some(0)
                    && ring2.route(&k).map(|s| s.shard_id) == Some(1)
            })
            .expect("find trace migrating 0 -> 1");

        // Fence shard 0 at epoch=5 BEFORE arming mock Raft with epoch=5 + dual_write to shard 1,
        // so the coordinator's initial send hits HTTP 409 `stale_route` and triggers
        // `resend_stale_refused_span_batches`.
        let (fst, _, fb) = http_raw(
            &ra0,
            "POST",
            trajectdb::server::route_fence::ROUTE_FENCE_PATH,
            &[],
            br#"{"min_route_epoch":5,"wait_ms":0}"#,
        );
        assert_eq!(fst, 200, "fence shard 0 at epoch 5: {}", String::from_utf8_lossy(&fb));
        armed.store(true, Ordering::Release);

        let body = format!(
            r#"[{{"trace_id":"{resend_tid}","span_id":"0000000000004001","end_ns":{past_end_ns}}}]"#
        );
        let (st, _, b) = http_raw(&coord_r_addr, "POST", "/api/v1/spans/batch", &[], body.as_bytes());
        assert!((200..300).contains(&st), "stale-route resent batch must succeed: {st} {}", String::from_utf8_lossy(&b));

        let want_end = past_end_ns.to_string();
        assert_eq!(
            query_end_ns(&ra0, &resend_tid, "0000000000004001"),
            want_end,
            "resent span must keep past end_ns on source shard 0"
        );
        assert_eq!(
            query_end_ns(&ra1, &resend_tid, "0000000000004001"),
            want_end,
            "resent span must keep past end_ns on dual target shard 1"
        );

        stop_raft.store(true, Ordering::Release);
        let _ = raft_handle.join();
        drop(coord_r);
        drop(rs1);
        drop(rs0);
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn coordinator_startup_warns_on_scoped_api_keys() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::path::Path;

    let dir = make_temp_dir("coord_scope_warn");
    let (_s0, a0) = spawn_shard(&dir, "s0");

    let run_case = |case_name: &str,
                    keys_file: Option<&Path>,
                    env_api_keys: Option<&str>|
     -> String {
        crate::ports::retry_on_addr_in_use(3, case_name, |attempt| {
            let addr = format!("127.0.0.1:{}", free_port());
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_trajectdb"));
            cmd.args([
                "coordinator",
                "--bind",
                &addr,
                "--shards",
                &format!("0=http://{a0}"),
                "--drain-secs",
                "0",
            ])
            .env_remove("TRAJECTDB_API_KEYS")
            .env_remove("TRAJECTDB_API_KEYS_FILE");
            if let Some(path) = keys_file {
                cmd.arg("--api-keys-file").arg(path);
            }
            if let Some(env_val) = env_api_keys {
                cmd.env("TRAJECTDB_API_KEYS", env_val);
            }
            let stderr_path = dir.join(format!("{case_name}_{attempt}.stderr"));
            let mut child = crate::ports::ManagedChild::spawn(case_name, &mut cmd, stderr_path)
                .expect("spawn coordinator");
            crate::ports::wait_ready_or_addr_in_use(
                Duration::from_secs(30),
                case_name,
                std::slice::from_mut(&mut child),
                || {
                    let Ok(mut s) = TcpStream::connect(&addr) else {
                        return false;
                    };
                    let _ = s.set_read_timeout(Some(Duration::from_millis(500)));
                    let req = format!(
                        "GET /ping HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n"
                    );
                    if s.write_all(req.as_bytes()).is_err() {
                        return false;
                    }
                    let mut buf = String::new();
                    s.read_to_string(&mut buf).is_ok() && buf.contains(" 200 ")
                },
            )?;
            child.stop_now();
            Ok(child.stderr_contents())
        })
    };

    fn security_warning_lines(stderr: &str) -> Vec<&str> {
        stderr
            .lines()
            .filter(|line| line.contains("[SECURITY WARNING]"))
            .collect()
    }

    // 1. Limit only in --api-keys-file: one warning naming the limited role, never the key.
    let file_only = dir.join("file_only.keys");
    std::fs::write(
        &file_only,
        "admin:k_admin_file
tb_writer:k_tb_file:project_id=tb
analyst:k_ro_file
",
    )
    .unwrap();
    let stderr_file = run_case("limit_file_only", Some(&file_only), None);
    let warn_file = security_warning_lines(&stderr_file);
    assert_eq!(
        warn_file.len(),
        1,
        "expected 1 warning for file-only limit; stderr:
{stderr_file}"
    );
    assert!(warn_file[0].contains("tb_writer"), "got: {}", warn_file[0]);
    assert!(!warn_file[0].contains("analyst"), "got: {}", warn_file[0]);
    assert!(!warn_file[0].contains("k_tb_file"), "got: {}", warn_file[0]);
    assert!(
        !warn_file[0].contains("k_admin_file"),
        "got: {}",
        warn_file[0]
    );

    // 2. Limit only in TRAJECTDB_API_KEYS (with ';' between metadata parts): one warning.
    let stderr_env = run_case(
        "limit_env_only",
        None,
        Some("admin:k_admin_env,tc_writer:k_tc_env:project_id=tc;org_id=org_c"),
    );
    let warn_env = security_warning_lines(&stderr_env);
    assert_eq!(
        warn_env.len(),
        1,
        "expected 1 warning for env-only limit; stderr:
{stderr_env}"
    );
    assert!(warn_env[0].contains("tc_writer"), "got: {}", warn_env[0]);
    assert!(!warn_env[0].contains("k_tc_env"), "got: {}", warn_env[0]);
    assert!(!warn_env[0].contains("k_admin_env"), "got: {}", warn_env[0]);

    // 3. Limits in both file and TRAJECTDB_API_KEYS with two roles: one warning naming both.
    let file_both = dir.join("both.keys");
    std::fs::write(
        &file_both,
        "admin:k_admin_both
ta_writer:k_ta_both:project_id=ta
",
    )
    .unwrap();
    let stderr_both = run_case(
        "limit_both_sources",
        Some(&file_both),
        Some("tb_writer:k_tb_both:project_id=tb"),
    );
    let warn_both = security_warning_lines(&stderr_both);
    assert_eq!(
        warn_both.len(),
        1,
        "expected 1 combined warning naming both roles; stderr:
{stderr_both}"
    );
    assert!(warn_both[0].contains("ta_writer"), "got: {}", warn_both[0]);
    assert!(warn_both[0].contains("tb_writer"), "got: {}", warn_both[0]);
    assert!(!warn_both[0].contains("k_ta_both"), "got: {}", warn_both[0]);
    assert!(!warn_both[0].contains("k_tb_both"), "got: {}", warn_both[0]);

    // 4. No limit in either file or TRAJECTDB_API_KEYS: no warning.
    let file_none = dir.join("none.keys");
    std::fs::write(
        &file_none,
        "admin:k_admin_none
tb_writer:k_tb_none
analyst:k_ro_none
",
    )
    .unwrap();
    let stderr_none = run_case(
        "limit_none",
        Some(&file_none),
        Some("extra_writer:k_extra_none"),
    );
    let warn_none = security_warning_lines(&stderr_none);
    assert!(
        warn_none.is_empty(),
        "expected no warnings without scoped keys; stderr:
{stderr_none}"
    );

    // 5. Limited admin key: one admin warning stating scope has no effect, never the key.
    let file_admin = dir.join("admin_scoped.keys");
    std::fs::write(&file_admin, "admin:k_admin_scoped:project_id=ta
").unwrap();
    let stderr_admin = run_case("limit_admin_scoped", Some(&file_admin), None);
    let warn_admin = security_warning_lines(&stderr_admin);
    assert_eq!(
        warn_admin.len(),
        1,
        "expected 1 admin warning; stderr:
{stderr_admin}"
    );
    assert!(warn_admin[0].contains("admin"), "got: {}", warn_admin[0]);
    assert!(
        warn_admin[0].contains("no effect"),
        "got: {}",
        warn_admin[0]
    );
    assert!(
        !warn_admin[0].contains("k_admin_scoped"),
        "got: {}",
        warn_admin[0]
    );

    let _ = std::fs::remove_dir_all(&dir);
}

fn post_sql(addr: &str, sql: &str) -> (u16, String) {
    let body = trajectdb::codec::json::JsonValue::Object(std::collections::BTreeMap::from([(
        "query".to_string(),
        trajectdb::codec::json::JsonValue::String(sql.to_string()),
    )]))
    .to_canonical_string();
    http_request(addr, "POST", "/api/v1/query", &body)
}

fn spawn_coord_with_spec(spec: &str, extra: &[&str]) -> (ChildGuard, String) {
    let addr = format!("127.0.0.1:{}", free_port());
    let mut args: Vec<String> = vec![
        "coordinator".into(),
        "--bind".into(),
        addr.clone(),
        "--shards".into(),
        spec.to_string(),
    ];
    args.extend(extra.iter().map(|s| s.to_string()));
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn coordinator");
    wait_ready(&addr, Duration::from_secs(30));
    (ChildGuard(child), addr)
}

fn ingest_u1_spans_across_two_shards(coord: &str, s0: &str, s1: &str, count: usize) {
    let mut rows = Vec::with_capacity(count);
    for i in 1..=count {
        let tid = format!("{i:032x}");
        let sid = format!("{i:016x}");
        rows.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","name":"step","kind":"llm","user_id":"u1"}}"#
        ));
    }
    let body = format!(r#"{{"spans":[{}]}}"#, rows.join(","));
    let (st, resp) = http_request(coord, "POST", "/api/v1/spans/batch", &body);
    assert!((200..300).contains(&st), "ingest spans batch: {st} {resp}");
    let c0 = count_rows(s0, "SELECT count() FROM spans");
    let c1 = count_rows(s1, "SELECT count() FROM spans");
    assert!(
        c0 > 0 && c1 > 0 && c0 + c1 == count as u64,
        "expected spans across both shards (total {count}), got s0={c0} s1={c1}"
    );
}

fn pg_simple_query_no_auth(port: u16, sql: &str) -> Result<Vec<Vec<Option<String>>>, (String, String)> {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    fn read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).expect("read pg hdr");
        let len = u32::from_be_bytes(hdr[1..5].try_into().unwrap()) as usize;
        let mut body = vec![0u8; len.saturating_sub(4)];
        if !body.is_empty() {
            s.read_exact(&mut body).expect("read pg body");
        }
        (hdr[0], body)
    }
    fn write_msg(s: &mut TcpStream, tag: u8, payload: &[u8]) {
        let len = (payload.len() + 4) as u32;
        s.write_all(&[tag]).unwrap();
        s.write_all(&len.to_be_bytes()).unwrap();
        if !payload.is_empty() {
            s.write_all(payload).unwrap();
        }
        s.flush().unwrap();
    }
    fn parse_err(body: &[u8]) -> (String, String) {
        let (mut code, mut msg) = (String::new(), String::new());
        let mut i = 0;
        while i < body.len() && body[i] != 0 {
            let field = body[i];
            i += 1;
            let end = body[i..].iter().position(|&b| b == 0).unwrap_or(body.len() - i);
            let val = String::from_utf8_lossy(&body[i..i + end]).to_string();
            if field == b'C' {
                code = val;
            } else if field == b'M' {
                msg = val;
            }
            i += end + 1;
        }
        (code, msg)
    }

    let mut s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect pgwire");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut startup = Vec::new();
    startup.extend_from_slice(&196608u32.to_be_bytes());
    startup.extend_from_slice(b"user\0default\0database\0default\0\0");
    s.write_all(&((startup.len() + 4) as u32).to_be_bytes())
        .unwrap();
    s.write_all(&startup).unwrap();
    s.flush().unwrap();

    loop {
        let (tag, body) = read_msg(&mut s);
        match tag {
            b'Z' => break,
            b'E' => return Err(parse_err(&body)),
            _ => {}
        }
    }

    let mut q = sql.as_bytes().to_vec();
    q.push(0);
    write_msg(&mut s, b'Q', &q);
    let mut rows = Vec::new();
    let mut err: Option<(String, String)> = None;
    loop {
        let (tag, body) = read_msg(&mut s);
        match tag {
            b'D' => {
                let ncols = u16::from_be_bytes(body[0..2].try_into().unwrap()) as usize;
                let mut pos = 2;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let vlen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
                    pos += 4;
                    if vlen < 0 {
                        row.push(None);
                    } else {
                        let ulen = vlen as usize;
                        row.push(Some(
                            String::from_utf8_lossy(&body[pos..pos + ulen]).to_string(),
                        ));
                        pos += ulen;
                    }
                }
                rows.push(row);
            }
            b'E' => err = Some(parse_err(&body)),
            b'Z' => break,
            _ => {}
        }
    }
    match err {
        Some(e) => Err(e),
        None => Ok(rows),
    }
}

fn ch_native_tcp_exec(port: u16, sql: &str) -> Result<(), (i32, String)> {
    use std::io::{BufReader, Read, Write};
    use std::net::TcpStream;

    fn write_varint(w: &mut impl Write, mut v: u64) {
        loop {
            let mut b = (v & 0x7f) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            w.write_all(&[b]).unwrap();
            if v == 0 {
                break;
            }
        }
    }
    fn read_varint(r: &mut impl Read) -> u64 {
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
    fn write_str(w: &mut impl Write, s: &str) {
        write_varint(w, s.len() as u64);
        w.write_all(s.as_bytes()).unwrap();
    }
    fn read_str(r: &mut impl Read) -> String {
        let len = read_varint(r) as usize;
        let mut buf = vec![0u8; len];
        if len > 0 {
            r.read_exact(&mut buf).unwrap();
        }
        String::from_utf8_lossy(&buf).into_owned()
    }
    fn read_exc(r: &mut impl Read) -> (i32, String) {
        let mut code_b = [0u8; 4];
        r.read_exact(&mut code_b).unwrap();
        let code = i32::from_le_bytes(code_b);
        let _name = read_str(r);
        let msg = read_str(r);
        let _stack = read_str(r);
        let mut has_nested = [0u8; 1];
        let _ = r.read_exact(&mut has_nested);
        (code, msg)
    }

    let s = TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect ch tcp");
    s.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut writer = s.try_clone().unwrap();
    let mut reader = BufReader::new(s);
    let rev = 54428u64;

    // Client::Hello (0)
    write_varint(&mut writer, 0);
    write_str(&mut writer, "tdb-test-client");
    write_varint(&mut writer, 24);
    write_varint(&mut writer, 8);
    write_varint(&mut writer, rev);
    write_str(&mut writer, "default");
    write_str(&mut writer, "default");
    write_str(&mut writer, "");
    writer.flush().unwrap();

    let pkt = read_varint(&mut reader);
    if pkt == 2 {
        return Err(read_exc(&mut reader));
    }
    assert_eq!(pkt, 0, "expected Server::Hello");
    let _sname = read_str(&mut reader);
    let _maj = read_varint(&mut reader);
    let _min = read_varint(&mut reader);
    let srev = read_varint(&mut reader);
    let used_rev = rev.min(srev);
    if used_rev >= 54058 {
        let _ = read_str(&mut reader);
    }
    if used_rev >= 54372 {
        let _ = read_str(&mut reader);
    }
    if used_rev >= 54401 {
        let _ = read_varint(&mut reader);
    }

    // Client::Query (1)
    write_varint(&mut writer, 1);
    write_str(&mut writer, "dict-ddl-q");
    // ClientInfo: query_kind = 0 (no client info fields)
    writer.write_all(&[0u8]).unwrap();
    // Empty settings terminator
    write_str(&mut writer, "");
    // stage = Complete (2), compression = 0, query SQL
    write_varint(&mut writer, 2);
    write_varint(&mut writer, 0);
    write_str(&mut writer, sql);
    // Empty Client::Data (2)
    write_varint(&mut writer, 2);
    write_str(&mut writer, "");
    write_varint(&mut writer, 0);
    write_varint(&mut writer, 0);
    write_varint(&mut writer, 0);
    writer.flush().unwrap();

    loop {
        let spkt = read_varint(&mut reader);
        match spkt {
            2 => return Err(read_exc(&mut reader)),
            5 => return Ok(()),
            1 => {
                let _tname = read_str(&mut reader);
                loop {
                    let field = read_varint(&mut reader);
                    if field == 0 {
                        break;
                    }
                    match field {
                        1 => {
                            let mut b = [0u8; 1];
                            reader.read_exact(&mut b).unwrap();
                        }
                        2 => {
                            let mut b = [0u8; 4];
                            reader.read_exact(&mut b).unwrap();
                        }
                        _ => break,
                    }
                }
                let ncols = read_varint(&mut reader) as usize;
                let nrows = read_varint(&mut reader) as usize;
                for _ in 0..ncols {
                    let _cname = read_str(&mut reader);
                    let _ctype = read_str(&mut reader);
                    for _ in 0..nrows {
                        let _ = read_str(&mut reader);
                    }
                }
            }
            3 => {
                let _ = read_varint(&mut reader);
                let _ = read_varint(&mut reader);
                let _ = read_varint(&mut reader);
                if used_rev >= 54420 {
                    let _ = read_varint(&mut reader);
                    let _ = read_varint(&mut reader);
                }
            }
            6 => {
                let _ = read_varint(&mut reader);
                let _ = read_varint(&mut reader);
                let _ = read_varint(&mut reader);
                let mut b = [0u8; 1];
                reader.read_exact(&mut b).unwrap();
                let _ = read_varint(&mut reader);
                reader.read_exact(&mut b).unwrap();
            }
            other => panic!("unexpected CH TCP server packet {other}"),
        }
    }
}

#[test]
fn split_source_refused() {
    let dir = make_temp_dir("dict_split_refused");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create accounts: {body}");
    let (st, body) = post_sql(&coord, "INSERT INTO accounts VALUES ('u1','pro')");
    assert_eq!(st, 200, "insert accounts: {body}");
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY acc (user_id String, plan String) PRIMARY KEY user_id \
         SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
    );
    assert_eq!(st, 400, "split accounts dictionary must return 400: {body}");
    assert!(
        body.contains("accounts"),
        "400 error must name source table 'accounts': {body}"
    );
    for shard in [&a0, &a1] {
        let (st, show) = post_sql(shard, "SHOW DICTIONARIES");
        assert_eq!(st, 200, "SHOW DICTIONARIES on {shard}: {show}");
        assert!(
            query_rows(&show).is_empty(),
            "SHOW DICTIONARIES on {shard} must be empty after refusal: {show}"
        );
    }

    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE model_registry (model String, tier String, input_per_1m Float64, output_per_1m Float64) \
         ENGINE = MergeTree() ORDER BY model",
    );
    assert_eq!(st, 200, "create model_registry: {body}");
    let (st, body) = post_sql(
        &coord,
        "INSERT INTO model_registry VALUES ('sample', 'standard', 1.0, 2.0)",
    );
    assert_eq!(st, 200, "insert model_registry: {body}");
    let (st, body) = post_sql(
        &coord,
        "CREATE OR REPLACE DICTIONARY model_pricing (model String, tier String DEFAULT 'standard', \
         input_per_1m Float64 DEFAULT 0.0, output_per_1m Float64 DEFAULT 0.0) \
         PRIMARY KEY model SOURCE(CLICKHOUSE(TABLE 'model_registry')) \
         LIFETIME(MIN 60 MAX 300) LAYOUT(HASHED())",
    );
    assert_eq!(
        st, 400,
        "split model_registry dictionary must return 400: {body}"
    );
    assert!(
        body.contains("model_registry"),
        "400 error must name source table 'model_registry': {body}"
    );
    for shard in [&a0, &a1] {
        let (st, show) = post_sql(shard, "SHOW DICTIONARIES");
        assert_eq!(st, 200, "SHOW DICTIONARIES on {shard}: {show}");
        assert!(
            query_rows(&show).is_empty(),
            "SHOW DICTIONARIES on {shard} must stay empty: {show}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn listed_source_complete() {
    let dir = make_temp_dir("dict_listed_complete");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(
        &[a0.clone(), a1.clone()],
        &["--broadcast-dimension-tables", "accounts"],
    );

    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create accounts: {body}");
    let (st, body) = post_sql(&coord, "INSERT INTO accounts VALUES ('u1','pro')");
    assert_eq!(st, 200, "insert accounts: {body}");

    // Probe count+hash query directly on both shards so we confirm identical source rows.
    let (st0, h0) = post_sql(
        &a0,
        "SELECT count(), sum(cityHash64(`user_id`) % 1000003) FROM `accounts` FINAL",
    );
    let (st1, h1) = post_sql(
        &a1,
        "SELECT count(), sum(cityHash64(`user_id`) % 1000003) FROM `accounts` FINAL",
    );
    assert_eq!(st0, 200, "shard0 hash query: {h0}");
    assert_eq!(st1, 200, "shard1 hash query: {h1}");
    assert_eq!(query_rows(&h0), query_rows(&h1), "shard hash parity: {h0} vs {h1}");

    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY acc (user_id String, plan String) PRIMARY KEY user_id \
         SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
    );
    assert_eq!(st, 200, "listed source dictionary must succeed: {body}");
    assert!(
        json::parse(&body).unwrap().get("warnings").is_none(),
        "equal rows on listed source must omit warnings: {body}"
    );

    ingest_u1_spans_across_two_shards(&coord, &a0, &a1, 32);

    let (st, body) = post_sql(
        &coord,
        "SELECT dictGetString('acc','plan',user_id) AS plan, count() AS c FROM spans GROUP BY plan",
    );
    assert_eq!(st, 200, "dictGetString group by: {body}");
    assert_eq!(
        query_rows(&body),
        vec![vec!["pro".to_string(), "32".to_string()]],
        "all 32 u1 spans across both shards must resolve to 'pro': {body}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn flag_added_after_load() {
    let dir = make_temp_dir("dict_flag_after_load");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");

    // 1. Load accounts WITHOUT the broadcast flag (lands on shard 0 only).
    {
        let (_c_pre, coord_pre) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);
        let (st, body) = post_sql(
            &coord_pre,
            "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
        );
        assert_eq!(st, 200, "create accounts: {body}");
        let (st, body) = post_sql(&coord_pre, "INSERT INTO accounts VALUES ('u1','pro')");
        assert_eq!(st, 200, "insert accounts: {body}");
    }

    // 2. Restart coordinator WITH --broadcast-dimension-tables accounts; listed tables are never
    //    refused and accept with a warning that omits add-to-list advice.
    let (_c, coord) = spawn_coordinator(
        &[a0.clone(), a1.clone()],
        &["--broadcast-dimension-tables", "accounts"],
    );
    let create_dict = "CREATE OR REPLACE DICTIONARY acc (user_id String, plan String) PRIMARY KEY user_id \
                       SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)";
    let (st, body) = post_sql(&coord, create_dict);
    assert_eq!(
        st, 200,
        "listed table loaded before broadcast flag must return 200 with warning: {body}"
    );
    let doc = json::parse(&body).expect("parse create dict json");
    let warnings = doc
        .get("warnings")
        .and_then(|v| v.as_array())
        .expect("expected warnings array for listed table with different rows");
    assert!(
        warnings.iter().filter_map(|v| v.as_str()).any(|w| {
            w.contains("dictionary 'acc'")
                && w.contains("accounts")
                && w.contains("the shards hold different rows now; if nobody writes to the table, load it again")
                && w.contains("a coordinator reads a listed table from one shard only; take the rows from their source or from every shard")
                && !w.contains("--broadcast-dimension-tables")
        }),
        "listed mismatch warning must use listed wording with single-shard read caution and without add-to-list advice: {warnings:?}"
    );

    // 3. Repair: TRUNCATE, reload, then recreate dictionary -> 200 without warnings and every span
    //    resolves to 'pro'.
    let (st, body) = post_sql(&coord, "TRUNCATE TABLE accounts");
    assert_eq!(st, 200, "truncate accounts: {body}");
    let (st, body) = post_sql(&coord, "INSERT INTO accounts VALUES ('u1','pro')");
    assert_eq!(st, 200, "reload accounts: {body}");
    let (st, body) = post_sql(&coord, create_dict);
    assert_eq!(st, 200, "create dictionary after reload: {body}");
    assert!(
        json::parse(&body).unwrap().get("warnings").is_none(),
        "equal rows after reload must omit warnings: {body}"
    );

    ingest_u1_spans_across_two_shards(&coord, &a0, &a1, 32);
    let (st, body) = post_sql(
        &coord,
        "SELECT dictGetString('acc','plan',user_id) AS plan, count() AS c FROM spans GROUP BY plan",
    );
    assert_eq!(st, 200, "dictGetString group by: {body}");
    assert_eq!(
        query_rows(&body),
        vec![vec!["pro".to_string(), "32".to_string()]],
        "all 32 u1 spans must resolve to 'pro' after repair: {body}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn every_entry_point() {
    let dir = make_temp_dir("dict_every_entry_point");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let tcp_port = free_port();
    let pg_port = free_port();
    let tcp_port_s = tcp_port.to_string();
    let pg_bind = format!("127.0.0.1:{pg_port}");
    let (_c, coord) = spawn_coordinator(
        &[a0.clone(), a1.clone()],
        &[
            "--clickhouse-tcp-port",
            &tcp_port_s,
            "--pg-bind",
            &pg_bind,
        ],
    );

    // Wait for TCP & PGwire listeners to come up too.
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    while std::time::Instant::now() < deadline {
        if std::net::TcpStream::connect(format!("127.0.0.1:{tcp_port}")).is_ok()
            && std::net::TcpStream::connect(&pg_bind).is_ok()
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }

    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create accounts: {body}");
    let (st, body) = post_sql(&coord, "INSERT INTO accounts VALUES ('u1','pro')");
    assert_eq!(st, 200, "insert accounts: {body}");

    let ddl = "CREATE OR REPLACE DICTIONARY acc (user_id String, plan String) \
               PRIMARY KEY user_id SOURCE(TRAJECTDB(TABLE 'accounts')) \
               LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)";

    // 1. REST POST /api/v1/query -> 400
    let (st, body) = post_sql(&coord, ddl);
    assert_eq!(st, 400, "REST must refuse with 400: {body}");
    assert!(body.contains("accounts"), "REST error must name accounts: {body}");

    // 2. ClickHouse HTTP POST / -> 400
    let (st, _, raw_ch) = http_raw(
        &coord,
        "POST",
        "/",
        &[("Content-Type", "text/plain")],
        ddl.as_bytes(),
    );
    let ch_body = String::from_utf8_lossy(&raw_ch);
    assert_eq!(st, 400, "ClickHouse HTTP POST / must refuse with 400: {ch_body}");
    assert!(
        ch_body.contains("accounts"),
        "ClickHouse HTTP error must name accounts: {ch_body}"
    );

    // 3. ClickHouse Native TCP -> Server::Exception
    let tcp_res = ch_native_tcp_exec(tcp_port, ddl);
    let (_, tcp_msg) = tcp_res.expect_err("ClickHouse Native TCP must return error");
    assert!(
        tcp_msg.contains("accounts"),
        "ClickHouse Native TCP error must name accounts: {tcp_msg}"
    );

    // 4. PostgreSQL wire -> ErrorResponse
    let pg_res = pg_simple_query_no_auth(pg_port, ddl);
    let (_, pg_msg) = pg_res.expect_err("PostgreSQL wire must return error");
    assert!(
        pg_msg.contains("accounts"),
        "PostgreSQL wire error must name accounts: {pg_msg}"
    );

    // 5. MCP POST /mcp -> HTTP 200 with result.isError == true
    let mcp_req = trajectdb::codec::json::JsonValue::Object(std::collections::BTreeMap::from([
        (
            "jsonrpc".to_string(),
            trajectdb::codec::json::JsonValue::String("2.0".to_string()),
        ),
        ("id".to_string(), trajectdb::codec::json::JsonValue::Int(1)),
        (
            "method".to_string(),
            trajectdb::codec::json::JsonValue::String("tools/call".to_string()),
        ),
        (
            "params".to_string(),
            trajectdb::codec::json::JsonValue::Object(std::collections::BTreeMap::from([
                (
                    "name".to_string(),
                    trajectdb::codec::json::JsonValue::String("trajectdb_query_sql".to_string()),
                ),
                (
                    "arguments".to_string(),
                    trajectdb::codec::json::JsonValue::Object(std::collections::BTreeMap::from([(
                        "query".to_string(),
                        trajectdb::codec::json::JsonValue::String(ddl.to_string()),
                    )])),
                ),
            ])),
        ),
    ]))
    .to_canonical_string();
    let (st, mcp_resp) = http_request(&coord, "POST", "/mcp", &mcp_req);
    assert_eq!(st, 200, "MCP HTTP status must be 200: {mcp_resp}");
    let mcp_doc = json::parse(&mcp_resp).expect("parse MCP JSON");
    assert_eq!(
        mcp_doc
            .get("result")
            .and_then(|r| r.get("isError"))
            .and_then(|v| v.as_bool()),
        Some(true),
        "MCP result.isError must be true: {mcp_resp}"
    );
    assert!(
        mcp_resp.contains("accounts"),
        "MCP error text must name accounts: {mcp_resp}"
    );

    for shard in [&a0, &a1] {
        let (st, show) = post_sql(shard, "SHOW DICTIONARIES");
        assert_eq!(st, 200, "SHOW DICTIONARIES on {shard}: {show}");
        assert!(query_rows(&show).is_empty(), "{shard} should have no dicts: {show}");
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn still_accepted() {
    let dir = make_temp_dir("dict_still_accepted");
    let (_r0, r0) = spawn_shard(&dir, "r0");
    let (_r1, r1) = spawn_shard(&dir, "r1");

    // 1. One shard with two replicas: always accepted without broadcast flag.
    {
        let spec = format!("0=http://{r0}|http://{r1}");
        let (_c1, coord1) = spawn_coord_with_spec(&spec, &[]);
        let (st, body) = post_sql(
            &coord1,
            "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
        );
        assert_eq!(st, 200, "single-shard create accounts: {body}");
        let (st, body) = post_sql(&coord1, "INSERT INTO accounts VALUES ('u1','pro')");
        assert_eq!(st, 200, "single-shard insert accounts: {body}");
        let (st, body) = post_sql(
            &coord1,
            "CREATE DICTIONARY acc (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(st, 200, "single-shard 2-replica table dict must return 200: {body}");
    }

    // 2. Two shards, no broadcast flag.
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

    // 2a. INLINE dictionary.
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY inline_d (k String, v String DEFAULT '') PRIMARY KEY k \
         SOURCE(INLINE()) LAYOUT(HASHED()) LIFETIME(0)",
    );
    assert_eq!(st, 200, "INLINE dict must return 200: {body}");

    // 2b. `traces` keyed by `id`.
    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE traces (id String, name String) ENGINE = MergeTree ORDER BY id",
    );
    assert_eq!(st, 200, "create traces: {body}");
    let (st, body) = post_sql(
        &coord,
        "INSERT INTO traces VALUES ('00000000000000000000000000000001','t1')",
    );
    assert_eq!(st, 200, "insert traces: {body}");
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY trace_dict (id String, name String DEFAULT '') PRIMARY KEY id \
         SOURCE(CLICKHOUSE(TABLE 'traces')) LAYOUT(HASHED()) LIFETIME(0)",
    );
    assert_eq!(st, 200, "traces keyed by id must return 200: {body}");

    // 2c. Custom table keyed by `trace_id`.
    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE trace_meta (trace_id String, tag String) ENGINE = MergeTree ORDER BY trace_id",
    );
    assert_eq!(st, 200, "create trace_meta: {body}");
    let (st, body) = post_sql(
        &coord,
        "INSERT INTO trace_meta VALUES ('00000000000000000000000000000002','fast')",
    );
    assert_eq!(st, 200, "insert trace_meta: {body}");
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY trace_meta_dict (trace_id String, tag String DEFAULT '') PRIMARY KEY trace_id \
         SOURCE(CLICKHOUSE(TABLE 'trace_meta')) LAYOUT(HASHED()) LIFETIME(0)",
    );
    assert_eq!(st, 200, "table keyed by trace_id must return 200: {body}");

    // 2d. `IF NOT EXISTS` over `acc` created directly on both shards.
    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create accounts: {body}");
    let (st, body) = post_sql(&coord, "INSERT INTO accounts VALUES ('u1','pro')");
    assert_eq!(st, 200, "insert accounts: {body}");
    let direct_dict_sql = "CREATE DICTIONARY acc (user_id String, plan String) PRIMARY KEY user_id \
                           SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)";
    for shard in [&a0, &a1] {
        let (st, body) = post_sql(shard, direct_dict_sql);
        assert_eq!(st, 200, "direct CREATE DICTIONARY on {shard}: {body}");
    }
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY IF NOT EXISTS acc (user_id String, plan String) PRIMARY KEY user_id \
         SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
    );
    assert_eq!(
        st, 200,
        "IF NOT EXISTS over dictionary present on every shard must return 200: {body}"
    );
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY IF NOT EXISTS default.acc (user_id String, plan String) PRIMARY KEY user_id \
         SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
    );
    assert_eq!(
        st, 200,
        "IF NOT EXISTS with default. prefix over existing dictionary must return 200: {body}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn split_dict_same_key_diff_value_listed_diff_rows_and_physical_eval_table() {
    let dir = make_temp_dir("dict_value_hash_and_listed");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");

    // 1. Unlisted table: same key (`u1`) with DIFFERENT attribute values on the two shards -> 400.
    {
        let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);
        let (st, body) = post_sql(
            &coord,
            "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
        );
        assert_eq!(st, 200, "create accounts: {body}");

        // Direct CREATE DICTIONARY over empty unlisted table -> 200 with warning.
        let (st, body) = post_sql(
            &coord,
            "CREATE DICTIONARY empty_acc (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(st, 200, "empty unlisted table dict must return 200: {body}");
        assert!(
            body.contains("warnings")
                && body.contains("empty_acc")
                && body.contains("which is empty across shards")
                && !body.contains("could not be compared"),
            "empty unlisted table dict must return empty-across-shards warning: {body}"
        );
        let (st, body) = post_sql(&coord, "DROP DICTIONARY empty_acc");
        assert_eq!(st, 200, "drop empty_acc: {body}");

        // Direct CREATE DICTIONARY over nonexistent table -> 200 with warning.
        let (st, body) = post_sql(
            &coord,
            "CREATE DICTIONARY future_dict (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'not_created_yet')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(st, 200, "nonexistent table dict must return 200: {body}");
        assert!(
            body.contains("warnings")
                && body.contains("future_dict")
                && body.contains("which is empty across shards")
                && !body.contains("could not be compared"),
            "nonexistent table dict must return empty-across-shards warning: {body}"
        );
        let (st, body) = post_sql(&coord, "DROP DICTIONARY future_dict");
        assert_eq!(st, 200, "drop future_dict: {body}");

        // Seed same key with DIFFERENT values directly on the two shards.
        let (st, body) = post_sql(&a0, "INSERT INTO accounts VALUES ('u1','free')");
        assert_eq!(st, 200, "insert shard0: {body}");
        let (st, body) = post_sql(&a1, "INSERT INTO accounts VALUES ('u1','pro')");
        assert_eq!(st, 200, "insert shard1: {body}");

        let (st, body) = post_sql(
            &coord,
            "CREATE DICTIONARY acc (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(
            st, 400,
            "same key with different attribute values across shards must return 400: {body}"
        );
        assert!(body.contains("accounts"), "400 must name accounts: {body}");
        for shard in [&a0, &a1] {
            let (st, show) = post_sql(shard, "SHOW DICTIONARIES");
            assert_eq!(st, 200);
            assert!(query_rows(&show).is_empty(), "{shard} must have no dicts: {show}");
        }

        // Physical custom table named `tracer_eval_logger_v2` must be checked like every other table.
        let (st, body) = post_sql(
            &coord,
            "CREATE TABLE tracer_eval_logger_v2 (id String, score Float64) ENGINE = MergeTree ORDER BY id",
        );
        assert_eq!(st, 200, "create tracer_eval_logger_v2: {body}");
        let (st, body) = post_sql(&a0, "INSERT INTO tracer_eval_logger_v2 VALUES ('e1', 0.9)");
        assert_eq!(st, 200, "insert shard0 tracer_eval_logger_v2: {body}");
        let (st, body) = post_sql(
            &coord,
            "CREATE DICTIONARY eval_d (id String, score Float64) PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE 'tracer_eval_logger_v2')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(
            st, 400,
            "physical tracer_eval_logger_v2 with rows on 1 shard must return 400: {body}"
        );
        assert!(
            body.contains("tracer_eval_logger_v2"),
            "400 must name tracer_eval_logger_v2: {body}"
        );
    }

    // 2. Listed table (`--broadcast-dimension-tables accounts`) holding different rows on the two
    //    shards (both non-empty!) is NEVER refused; it returns 200 with a warning.
    {
        let (_c, coord) = spawn_coordinator(
            &[a0.clone(), a1.clone()],
            &["--broadcast-dimension-tables", "accounts"],
        );
        // Currently shard 0 has ('u1','free') and shard 1 has ('u1','pro').
        let (st, body) = post_sql(
            &coord,
            "CREATE DICTIONARY acc (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(
            st, 200,
            "listed table with same key / different value across shards must return 200 with warning: {body}"
        );
        let doc = json::parse(&body).expect("parse json");
        let warnings = doc
            .get("warnings")
            .and_then(|v| v.as_array())
            .expect("expected warnings array");
        assert!(
            warnings.iter().filter_map(|v| v.as_str()).any(|w| {
                w.contains("dictionary 'acc'")
                    && w.contains("the shards hold different rows now; if nobody writes to the table, load it again")
                    && !w.contains("--broadcast-dimension-tables")
            }),
            "unexpected listed diff warning: {warnings:?}"
        );

        // Also different keys while both shards are non-empty.
        let (st, body) = post_sql(&a1, "TRUNCATE TABLE accounts");
        assert_eq!(st, 200, "truncate shard1: {body}");
        let (st, body) = post_sql(&a1, "INSERT INTO accounts VALUES ('u2','pro')");
        assert_eq!(st, 200, "insert u2 shard1: {body}");
        let (st, body) = post_sql(
            &coord,
            "CREATE OR REPLACE DICTIONARY acc (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(
            st, 200,
            "listed table with different keys across shards must return 200 with warning: {body}"
        );
        let doc2 = json::parse(&body).expect("parse json");
        let warnings2 = doc2
            .get("warnings")
            .and_then(|v| v.as_array())
            .expect("expected warnings array on different keys");
        assert!(
            warnings2.iter().filter_map(|v| v.as_str()).any(|w| {
                w.contains("dictionary 'acc'")
                    && w.contains("the shards hold different rows now; if nobody writes to the table, load it again")
            }),
            "unexpected listed diff warning (different keys): {warnings2:?}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn span_id_dict_over_trace_id_table_accepted_and_other_key_wording() {
    let dir = make_temp_dir("dict_span_id_trace_col");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE span_meta (trace_id String, span_id String, parent_span_id String, label String) \
         ENGINE = MergeTree ORDER BY (trace_id, span_id)",
    );
    assert_eq!(st, 200, "create span_meta: {body}");

    // Ingest 24 spans across both shards and insert matching rows into `span_meta` through the
    // coordinator (which routes each row by `trace_id` to its owning shard).
    let mut span_objs = Vec::new();
    let mut expected_by_span: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    let mut expected_by_parent: std::collections::BTreeMap<String, String> =
        std::collections::BTreeMap::new();
    for i in 1..=24usize {
        let tid = format!("{i:032x}");
        let sid = format!("{i:016x}");
        let pid = format!("{:016x}", i + 1000);
        let label = format!("lbl_{i}");
        span_objs.push(format!(
            r#"{{"trace_id":"{tid}","span_id":"{sid}","parent_span_id":"{pid}","name":"step","kind":"llm"}}"#
        ));
        expected_by_span.insert(sid.clone(), label.clone());
        expected_by_parent.insert(pid.clone(), label.clone());
        let (st, body) = post_sql(
            &coord,
            &format!("INSERT INTO span_meta VALUES ('{tid}','{sid}','{pid}','{label}')"),
        );
        assert_eq!(st, 200, "insert span_meta {i}: {body}");
    }
    let batch_body = format!(r#"{{"spans":[{}]}}"#, span_objs.join(","));
    let (st, resp) = http_request(&coord, "POST", "/api/v1/spans/batch", &batch_body);
    assert!((200..300).contains(&st), "ingest spans: {st} {resp}");

    let s0_spans = count_rows(&a0, "SELECT count() FROM spans");
    let s1_spans = count_rows(&a1, "SELECT count() FROM spans");
    assert!(
        s0_spans > 0 && s1_spans > 0 && s0_spans + s1_spans == 24,
        "expected spans on both shards, got s0={s0_spans} s1={s1_spans}"
    );
    let s0_meta = count_rows(&a0, "SELECT count() FROM span_meta");
    let s1_meta = count_rows(&a1, "SELECT count() FROM span_meta");
    assert_eq!(s0_meta, s0_spans, "span_meta must co-locate with spans on s0");
    assert_eq!(s1_meta, s1_spans, "span_meta must co-locate with spans on s1");

    // 1. Key `span_id` over table with `trace_id` column -> 200, no warning, and right lookup on
    //    both shards!
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY span_meta_dict (span_id String, label String DEFAULT 'MISSING') \
         PRIMARY KEY span_id SOURCE(CLICKHOUSE(TABLE 'span_meta')) LAYOUT(HASHED()) LIFETIME(0)",
    );
    assert_eq!(st, 200, "span_id dict over trace_id table must return 200: {body}");
    assert!(
        !body.contains("warnings"),
        "co-located span_id dict must not warn: {body}"
    );

    // Check lookups on BOTH shards individually AND through coordinator.
    for target in [&a0, &a1, &coord] {
        let (st, body) = post_sql(
            target,
            "SELECT span_id, dictGetString('span_meta_dict','label',span_id) AS lbl FROM spans",
        );
        assert_eq!(st, 200, "dictGetString on {target}: {body}");
        let rows = query_rows(&body);
        assert!(!rows.is_empty(), "expected rows on {target}");
        for r in &rows {
            let sid = &r[0];
            let got = &r[1];
            let exp = expected_by_span
                .get(sid)
                .unwrap_or_else(|| panic!("unexpected span_id {sid}"));
            assert_eq!(
                got, exp,
                "wrong lookup for span_id={sid} on {target}: got {got}, expected {exp}"
            );
        }
    }

    // 2. Key `parent_span_id` over table with `trace_id` column -> 200, no warning, and right
    //    lookup through `parent_span_id` on both shards and the coordinator.
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY parent_meta_dict (parent_span_id String, label String DEFAULT 'MISSING') \
         PRIMARY KEY parent_span_id SOURCE(CLICKHOUSE(TABLE 'span_meta')) LAYOUT(HASHED()) LIFETIME(0)",
    );
    assert_eq!(
        st, 200,
        "parent_span_id dict over trace_id table must return 200: {body}"
    );
    assert!(
        json::parse(&body).unwrap().get("warnings").is_none(),
        "co-located parent_span_id dict must omit warnings: {body}"
    );
    for target in [&a0, &a1, &coord] {
        let (st, body) = post_sql(
            target,
            "SELECT parent_span_id, dictGetString('parent_meta_dict','label',parent_span_id) AS lbl FROM spans",
        );
        assert_eq!(st, 200, "parent_span_id dictGetString on {target}: {body}");
        let rows = query_rows(&body);
        assert!(!rows.is_empty(), "expected rows on {target}");
        for r in &rows {
            let pid = &r[0];
            let got = &r[1];
            let exp = expected_by_parent
                .get(pid)
                .unwrap_or_else(|| panic!("unexpected parent_span_id {pid}"));
            assert_eq!(
                got, exp,
                "wrong lookup for parent_span_id={pid} on {target}: got {got}, expected {exp}"
            );
        }
    }

    // 3. Another key (`label`) over that same `trace_id`-column table -> 400 saying
    //    "each shard holds other rows" (NOT "lookups would miss").
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY by_label_dict (label String, span_id String) \
         PRIMARY KEY label SOURCE(CLICKHOUSE(TABLE 'span_meta')) LAYOUT(HASHED()) LIFETIME(0)",
    );
    assert_eq!(
        st, 400,
        "non-span key over trace_id table with different shard rows must return 400: {body}"
    );
    assert!(
        body.contains("each shard holds other rows"),
        "error for trace_id table with other key must say 'each shard holds other rows': {body}"
    );
    assert!(
        !body.contains("lookups would miss"),
        "error for trace_id table with other key must not say 'lookups would miss': {body}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn split_dict_small_query_memory_warns_for_listed_and_migration() {
    let dir = make_temp_dir("dict_small_qmem");
    let spawn_small_mem_shard = |name: &str| -> (ChildGuard, String) {
        let addr = format!("127.0.0.1:{}", free_port());
        let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
            .args([
                "serve",
                "--bind",
                &addr,
                "--data",
                dir.join(name).to_str().unwrap(),
                "--max-query-memory-mb",
                "1",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .expect("spawn small-memory shard");
        wait_ready(&addr, Duration::from_secs(30));
        (ChildGuard(child), addr)
    };
    let (_s0, a0) = spawn_small_mem_shard("s0");
    let (_s1, a1) = spawn_small_mem_shard("s1");

    let coord_log = dir.join("coord_small_qmem.log");
    let coord_addr = format!("127.0.0.1:{}", free_port());
    let spec = format!("0=http://{a0},1=http://{a1}");
    let stderr_file = std::fs::File::create(&coord_log).expect("create coord stderr log");
    let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
        .args([
            "coordinator",
            "--bind",
            &coord_addr,
            "--shards",
            &spec,
            "--broadcast-dimension-tables",
            "big_listed",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::from(stderr_file))
        .spawn()
        .expect("spawn coordinator");
    let _c = ChildGuard(child);
    wait_ready(&coord_addr, Duration::from_secs(30));

    // Seed enough rows with ~4 KiB payloads so the comparison query exceeds the 1 MiB cap.
    let pad = "x".repeat(4096);
    let make_insert_batches = |table: &str| -> Vec<String> {
        let mut batches = Vec::new();
        for chunk in 0..8usize {
            let vals: Vec<String> = (0..100usize)
                .map(|j| {
                    let id = chunk * 100 + j;
                    format!("('u{id:04}','{pad}_{id:04}')")
                })
                .collect();
            batches.push(format!("INSERT INTO {table} VALUES {}", vals.join(",")));
        }
        batches
    };

    // 1. Listed table with EQUAL rows on both shards: comparison hits 1 MiB cap -> 200 + warning.
    let (st, body) = post_sql(
        &coord_addr,
        "CREATE TABLE big_listed (user_id String, payload String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create big_listed: {body}");
    for batch in make_insert_batches("big_listed") {
        let (st, body) = post_sql(&coord_addr, &batch);
        assert_eq!(st, 200, "insert big_listed: {body}");
    }
    let (st, body) = post_sql(
        &coord_addr,
        "CREATE DICTIONARY big_d (user_id String, payload String) PRIMARY KEY user_id \
         SOURCE(CLICKHOUSE(TABLE 'big_listed')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
    );
    assert_eq!(
        st, 200,
        "listed table hitting query memory limit must return 200 with warning: {body}"
    );
    let doc = json::parse(&body).expect("parse create dict response");
    let warnings = doc
        .get("warnings")
        .and_then(|v| v.as_array())
        .expect("expected warnings array when comparison exceeds memory limit");
    assert!(
        warnings.iter().filter_map(|v| v.as_str()).any(|w| {
            w.contains("dictionary 'big_d'")
                && w.contains("the rows of big_listed could not be compared across the shards:")
        }),
        "expected 'could not be compared' warning for big_listed: {warnings:?}"
    );

    // 2. Migration over a SPLIT table exceeding the 1 MiB cap -> 200 + warning (never dropped!).
    let (st, body) = post_sql(
        &coord_addr,
        "CREATE TABLE big_split (user_id String, payload String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create big_split: {body}");
    for batch in make_insert_batches("big_split") {
        let (st, body) = post_sql(&a0, &batch);
        assert_eq!(st, 200, "insert shard0 big_split: {body}");
    }
    let mig_payload = r#"{"version":"901","name":"big_split_dict","statements":["CREATE DICTIONARY big_mig_d (user_id String, payload String) PRIMARY KEY user_id SOURCE(CLICKHOUSE(TABLE 'big_split')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)"]}"#;
    let (st, body) = http_request(
        &coord_addr,
        "POST",
        "/api/v1/admin/migrations/record",
        mig_payload,
    );
    assert_eq!(
        st, 200,
        "migration over split table exceeding memory limit must return 200 with warning: {body}"
    );
    let mdoc = json::parse(&body).expect("parse migration response");
    let mwarnings = mdoc
        .get("warnings")
        .and_then(|v| v.as_array())
        .expect("migration must not drop comparison error warning");
    assert!(
        mwarnings.iter().filter_map(|v| v.as_str()).any(|w| {
            w.contains("dictionary 'big_mig_d'")
                && w.contains("the rows of big_split could not be compared across the shards:")
        }),
        "expected 'could not be compared' migration warning for big_split: {mwarnings:?}"
    );

    let stderr_text = std::fs::read_to_string(&coord_log).unwrap_or_default();
    assert!(
        stderr_text.contains("the rows of big_listed could not be compared across the shards:")
            && stderr_text.contains("the rows of big_split could not be compared across the shards:"),
        "coordinator stderr must log both comparison warnings:\n{stderr_text}"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn split_dict_non_admin_hyphenated_distinct_null_header_and_db_scope() {
    // Part A: Non-admin role with WRITE + SELECT on admin-created tables (`accounts`, `dim-users`,
    // and virtual-meaning `end_users`).
    {
        let dir = make_temp_dir("dict_non_admin_and_hyphen");
        let admin_key = "dict_r3_admin_key";
        let writer_key = "dict_r3_writer_key";
        let shard_keys = dir.join("shard_keys.txt");
        std::fs::write(&shard_keys, format!("admin:{admin_key}\n")).unwrap();
        let coord_keys = dir.join("coord_keys.json");
        std::fs::write(
            &coord_keys,
            format!(
                r#"[
  {{"role":"admin","api_key":"{admin_key}","is_admin":true,"can_write":true}},
  {{"role":"dict_writer","api_key":"{writer_key}","is_admin":false,"can_write":true}}
]"#
            ),
        )
        .unwrap();
        let (_s0, a0) = spawn_keyed_shard(&dir, "s0", &shard_keys);
        let (_s1, a1) = spawn_keyed_shard(&dir, "s1", &shard_keys);
        let keys_arg = coord_keys.to_str().unwrap().to_string();
        let (_c, coord) = spawn_coordinator(
            &[a0.clone(), a1.clone()],
            &["--api-keys-file", keys_arg.as_str()],
        );
        let admin = format!("Bearer {admin_key}");
        let writer = format!("Bearer {writer_key}");

        let post_as = |addr: &str, auth: &str, sql: &str| -> (u16, String) {
            let body = format!(
                r#"{{"query":{}}}"#,
                json::JsonValue::String(sql.into()).to_canonical_string()
            );
            request_with_key(addr, "POST", "/api/v1/query", auth, &body)
        };

        // Admin creates `accounts`, `dim-users`, and physical `end_users` on both shards,
        // creates non-admin role `dict_writer` with WRITE and SELECT on those admin tables,
        // and seeds split rows on shard 0 only.
        for ddl in [
            "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
            "CREATE TABLE `dim-users` (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
            "CREATE TABLE end_users (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
        ] {
            let (st, body) = post_as(&coord, &admin, ddl);
            assert_eq!(st, 200, "admin DDL `{ddl}`: {body}");
        }
        for shard in [&a0, &a1] {
            for grant in [
                format!("CREATE ROLE dict_writer WRITE API_KEY '{writer_key}'"),
                "GRANT SELECT ON accounts TO dict_writer".to_string(),
                "GRANT SELECT ON `dim-users` TO dict_writer".to_string(),
                "GRANT SELECT ON end_users TO dict_writer".to_string(),
            ] {
                let (st, body) = post_as(shard, &admin, &grant);
                assert_eq!(st, 200, "setup `{grant}` on {shard}: {body}");
            }
        }
        for ins in [
            "INSERT INTO accounts VALUES ('u1','pro')",
            "INSERT INTO `dim-users` VALUES ('u1','pro')",
            "INSERT INTO end_users VALUES ('u1','pro')",
        ] {
            let (st, body) = post_as(&a0, &admin, ins);
            assert_eq!(st, 200, "seed shard0 `{ins}`: {body}");
        }

        // Non-admin with WRITE + SELECT on admin-created `accounts` (split, unlisted) -> 400!
        let (st, body) = post_as(
            &coord,
            &writer,
            "CREATE DICTIONARY writer_acc (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(
            st, 400,
            "non-admin over split admin-created accounts must return 400: {body}"
        );
        assert!(body.contains("accounts"), "400 must name accounts: {body}");

        // Non-admin with WRITE + SELECT on hyphenated `dim-users` (split, unlisted) -> 400!
        let (st, body) = post_as(
            &coord,
            &writer,
            "CREATE DICTIONARY writer_dim (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'dim-users')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(
            st, 400,
            "non-admin over split hyphenated dim-users must return 400: {body}"
        );
        assert!(body.contains("dim-users"), "400 must name dim-users: {body}");

        // Non-admin over virtual-meaning `end_users` (hidden from non-admin in system.tables)
        // -> 200 with "could not be compared across the shards" warning (NOT false "is empty").
        let (st, body) = post_as(
            &coord,
            &writer,
            "CREATE DICTIONARY writer_eu (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'end_users')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(
            st, 200,
            "non-admin over virtual-meaning end_users must accept as not-known with warning: {body}"
        );
        let doc = json::parse(&body).expect("parse json");
        let warnings = doc
            .get("warnings")
            .and_then(|v| v.as_array())
            .expect("expected warnings array for non-admin virtual table");
        assert!(
            warnings.iter().filter_map(|v| v.as_str()).any(|w| {
                w.contains("dictionary 'writer_eu'")
                    && w.contains("the rows of end_users could not be compared across the shards:")
            }),
            "expected not-known warning for non-admin end_users: {warnings:?}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Part B, C, D: Duplicate row on one shard, NULL vs "", line break in table name (single
    // header line), and active-database scoping for `end_users`.
    {
        let dir = make_temp_dir("dict_distinct_null_hdr_db");
        let (_s0, a0) = spawn_shard(&dir, "s0");
        let (_s1, a1) = spawn_shard(&dir, "s1");
        let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

        // Part B1: Duplicate identical row on one shard -> distinct rows match -> 200, NO warning.
        let (st, body) = post_sql(
            &coord,
            "CREATE TABLE dup_tbl (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
        );
        assert_eq!(st, 200, "create dup_tbl: {body}");
        assert_eq!(post_sql(&a0, "INSERT INTO dup_tbl VALUES ('u1','pro')").0, 200);
        assert_eq!(post_sql(&a0, "INSERT INTO dup_tbl VALUES ('u1','pro')").0, 200);
        assert_eq!(post_sql(&a1, "INSERT INTO dup_tbl VALUES ('u1','pro')").0, 200);
        let (st, body) = post_sql(
            &coord,
            "CREATE DICTIONARY dup_d (user_id String, plan String) PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'dup_tbl')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(
            st, 200,
            "duplicate identical row on one shard must return 200: {body}"
        );
        assert!(
            json::parse(&body).unwrap().get("warnings").is_none(),
            "duplicate identical row on one shard must omit warnings: {body}"
        );

        // Part B2: NULL on shard 0 vs empty string "" on shard 1 -> different -> 400.
        let (st, body) = post_sql(
            &coord,
            "CREATE TABLE null_tbl (user_id String, plan Nullable(String)) ENGINE = MergeTree ORDER BY user_id",
        );
        assert_eq!(st, 200, "create null_tbl: {body}");
        assert_eq!(post_sql(&a0, "INSERT INTO null_tbl VALUES ('u1', NULL)").0, 200);
        assert_eq!(post_sql(&a1, "INSERT INTO null_tbl VALUES ('u1', '')").0, 200);
        let (st, body) = post_sql(
            &coord,
            "CREATE DICTIONARY null_d (user_id String, plan String DEFAULT 'fallback') PRIMARY KEY user_id \
             SOURCE(CLICKHOUSE(TABLE 'null_tbl')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(
            st, 400,
            "NULL on one shard vs empty string on the other must differ and return 400: {body}"
        );
        assert!(body.contains("null_tbl"), "400 must name null_tbl: {body}");

        // Part C: Line break in table name over ClickHouse HTTP POST / -> single X-TrajectDB-Warning
        // header line and no extra header line.
        let crlf_sql = "CREATE DICTIONARY hdr_d (user_id String, plan String) PRIMARY KEY user_id                         SOURCE(CLICKHOUSE(TABLE 'future_tbl\r\nX-Extra-Line: 1'))                         LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)";
        let (st, hdrs, body_bytes) = http_raw(
            &coord,
            "POST",
            "/",
            &[("Content-Type", "text/plain")],
            crlf_sql.as_bytes(),
        );
        let body_text = String::from_utf8_lossy(&body_bytes);
        assert_eq!(
            st, 200,
            "ClickHouse HTTP CREATE DICTIONARY with line break in table name must return 200: {body_text}"
        );
        let warning_lines: Vec<&str> = hdrs
            .lines()
            .filter(|l| l.starts_with("x-trajectdb-warning:"))
            .collect();
        assert_eq!(
            warning_lines.len(),
            1,
            "expected exactly one X-TrajectDB-Warning header line:
{hdrs}"
        );
        assert!(
            !hdrs.lines().any(|l| l.starts_with("x-extra-line:")),
            "line break in table name must never start an extra HTTP header line:
{hdrs}"
        );
        assert!(
            warning_lines[0].contains("dictionary 'hdr_d'"),
            "warning header must name dictionary 'hdr_d': {}",
            warning_lines[0]
        );

        // Part D: Active-database scoping for virtual-meaning `end_users`.
        // Physical `analytics.end_users` exists with split rows, and shard 0 also holds a span so
        // virtual `default.end_users` is non-empty, while physical `default.end_users` does NOT
        // exist.
        assert_eq!(post_sql(&coord, "CREATE DATABASE IF NOT EXISTS analytics").0, 200);
        let (st, body) = post_sql(
            &coord,
            "CREATE TABLE analytics.end_users (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
        );
        assert_eq!(st, 200, "create analytics.end_users: {body}");
        assert_eq!(
            post_sql(&a0, "INSERT INTO analytics.end_users VALUES ('u1','pro')").0,
            200
        );
        let span_payload = r#"{"spans":[{"trace_id":"000000000000000000000000000000bb","span_id":"0000000000000001","name":"root","kind":"llm","user_id":"only_shard0_user"}]}"#;
        let (st, body) = http_request(&a0, "POST", "/api/v1/spans/batch", span_payload);
        assert!((200..300).contains(&st), "ingest span to shard0: {st} {body}");

        // Physical custom table names are unique across databases, so querying unqualified
        // `end_users` in `default` already receives Not found (`default.end_users`) from the
        // shards once `analytics.end_users` exists (even without database filtering in
        // `system.tables`, which is tested directly on `dict_physical_custom_table_query`).
        // Here we verify the end-to-end active-database behavior: in `default` the shards reject
        // missing `default.end_users` (no split-table refusal), while with
        // `X-ClickHouse-Database: analytics` below the coordinator refuses split
        // `analytics.end_users`.
        let (st, body) = post_sql(
            &coord,
            "CREATE DICTIONARY default_eu_d (user_id String, plan String) PRIMARY KEY user_id              SOURCE(CLICKHOUSE(TABLE 'end_users')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
        );
        assert_eq!(st, 400, "shards must reject missing default.end_users: {body}");
        assert!(
            body.contains("default.end_users") && !body.contains("is not complete on every shard"),
            "unqualified end_users in default must not trigger split-table refusal from analytics.end_users or virtual end_users: {body}"
        );

        // Direct DDL with `X-ClickHouse-Database: analytics` over unqualified `end_users` MUST
        // check `analytics.end_users` (which has split rows) and return the split-table refusal!
        let analytics_req = format!(
            r#"{{"query":{}}}"#,
            json::JsonValue::String(
                "CREATE DICTIONARY default.analytics_eu_d (user_id String, plan String) PRIMARY KEY user_id                  SOURCE(CLICKHOUSE(TABLE 'end_users')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)"
                    .into()
            )
            .to_canonical_string()
        );
        let (st, _, resp_bytes) = http_raw(
            &coord,
            "POST",
            "/api/v1/query",
            &[("X-ClickHouse-Database", "analytics")],
            analytics_req.as_bytes(),
        );
        let resp_body = String::from_utf8_lossy(&resp_bytes);
        assert_eq!(
            st, 400,
            "unqualified end_users with X-ClickHouse-Database: analytics must refuse split analytics.end_users: {resp_body}"
        );
        assert!(
            resp_body.contains("end_users") && resp_body.contains("is not complete on every shard"),
            "400 must be the coordinator split-table refusal for analytics.end_users: {resp_body}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}


enum DictProxyAction {
    Pass,
    Fail(u16, &'static str, String),
    Hang,
}

struct DictFaultProxy {
    addr: String,
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Drop for DictFaultProxy {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        let _ = std::net::TcpStream::connect(&self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

type ParsedProxyHttpReq = (String, String, Vec<(String, String)>, Vec<u8>);

fn read_http_request_from_stream(stream: &mut std::net::TcpStream) -> Option<ParsedProxyHttpReq> {
    use std::io::Read;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let mut buf = Vec::with_capacity(4096);
    let mut tmp = [0u8; 2048];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
        match stream.read(&mut tmp) {
            Ok(0) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
        if buf.len() > 2 * 1024 * 1024 {
            return None;
        }
    };
    let head_str = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head_str.split("\r\n");
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_string();
    let path = parts.next()?.to_string();
    let mut headers = Vec::new();
    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kt = k.trim().to_string();
            let vt = v.trim().to_string();
            if kt.eq_ignore_ascii_case("content-length") {
                content_len = vt.parse().unwrap_or(0);
            }
            headers.push((kt, vt));
        }
    }
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < content_len {
        let need = content_len - body.len();
        let to_read = need.min(tmp.len());
        match stream.read(&mut tmp[..to_read]) {
            Ok(0) => break,
            Ok(n) => body.extend_from_slice(&tmp[..n]),
            Err(_) => return None,
        }
    }
    body.truncate(content_len);
    Some((method, path, headers, body))
}

fn spawn_dict_fault_proxy<F>(upstream: String, decide: F) -> DictFaultProxy
where
    F: Fn(&str, &str, &str) -> DictProxyAction + Send + Sync + 'static,
{
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind dict fault proxy");
    let addr = listener.local_addr().unwrap().to_string();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);
    let decide = Arc::new(decide);

    let handle = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut client, _)) => {
                    let _ = client.set_nonblocking(false);
                    let upstream_c = upstream.clone();
                    let decide_c = Arc::clone(&decide);
                    let stop_c = Arc::clone(&stop_bg);
                    std::thread::spawn(move || {
                        let Some((method, path, headers, body)) =
                            read_http_request_from_stream(&mut client)
                        else {
                            return;
                        };
                        let body_str = String::from_utf8_lossy(&body);
                        match decide_c(&method, &path, &body_str) {
                            DictProxyAction::Fail(status, reason, err_body) => {
                                let resp = format!(
                                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{err_body}",
                                    err_body.len()
                                );
                                let _ = client.write_all(resp.as_bytes());
                                let _ = client.flush();
                            }
                            DictProxyAction::Hang => {
                                let start = std::time::Instant::now();
                                while !stop_c.load(Ordering::Acquire)
                                    && start.elapsed() < Duration::from_secs(35)
                                {
                                    std::thread::sleep(Duration::from_millis(100));
                                }
                            }
                            DictProxyAction::Pass => {
                                let Ok(mut up) = TcpStream::connect(&upstream_c) else {
                                    let resp = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                                    let _ = client.write_all(resp.as_bytes());
                                    return;
                                };
                                let _ = up.set_read_timeout(Some(Duration::from_secs(60)));
                                let mut fwd = format!("{method} {path} HTTP/1.1\r\n");
                                for (k, v) in &headers {
                                    if k.eq_ignore_ascii_case("connection")
                                        || k.eq_ignore_ascii_case("content-length")
                                    {
                                        continue;
                                    }
                                    fwd.push_str(&format!("{k}: {v}\r\n"));
                                }
                                fwd.push_str(&format!(
                                    "Content-Length: {}\r\nConnection: close\r\n\r\n",
                                    body.len()
                                ));
                                if up.write_all(fwd.as_bytes()).is_err()
                                    || (!body.is_empty() && up.write_all(&body).is_err())
                                {
                                    return;
                                }
                                let _ = up.flush();
                                let mut resp_bytes = Vec::new();
                                let _ = up.read_to_end(&mut resp_bytes);
                                let _ = client.write_all(&resp_bytes);
                                let _ = client.flush();
                            }
                        }
                    });
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    DictFaultProxy {
        addr,
        stop,
        handle: Some(handle),
    }
}

#[test]
fn split_dict_describe_and_show_dicts_proxy_errors_and_describe_first() {
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Arc;

    let dir = make_temp_dir("dict_proxy_describe_show");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");

    let fail_describe = Arc::new(AtomicBool::new(true));
    let fail_show_dicts = Arc::new(AtomicBool::new(false));
    let scan_probes_seen = Arc::new(AtomicUsize::new(0));

    let fd0 = Arc::clone(&fail_describe);
    let fs0 = Arc::clone(&fail_show_dicts);
    let sc0 = Arc::clone(&scan_probes_seen);
    let p0 = spawn_dict_fault_proxy(a0.clone(), move |_method, path, body| {
        if path == "/api/v1/query" {
            if body.contains("DESCRIBE TABLE") && fd0.load(Ordering::Acquire) {
                return DictProxyAction::Fail(
                    503,
                    "Service Unavailable",
                    r#"{"error":"injected DESCRIBE TABLE 503"}"#.into(),
                );
            }
            if body.contains("SHOW DICTIONARIES") && fs0.load(Ordering::Acquire) {
                return DictProxyAction::Fail(
                    503,
                    "Service Unavailable",
                    r#"{"error":"injected SHOW DICTIONARIES 503"}"#.into(),
                );
            }
            if body.contains("cityHash64(") {
                sc0.fetch_add(1, Ordering::Relaxed);
            }
        }
        DictProxyAction::Pass
    });

    let (_c, coord) = spawn_coordinator(&[p0.addr.clone(), a1.clone()], &[]);

    // 1. Proxy fails ONLY `DESCRIBE TABLE` on `span_id` dictionary over a `trace_id` table whose
    //    rows differ across shards: must accept with HTTP 200 and `"could not be compared"`
    //    warning (NEVER refuse with 400).
    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE span_meta (trace_id String, span_id String, parent_span_id String, label String) \
         ENGINE = MergeTree ORDER BY (trace_id, span_id)",
    );
    assert_eq!(st, 200, "create span_meta: {body}");
    assert_eq!(
        post_sql(
            &a0,
            "INSERT INTO span_meta VALUES ('00000000000000000000000000000001','0000000000000001','0000000000000101','lbl_a')"
        )
        .0,
        200
    );
    assert_eq!(
        post_sql(
            &a1,
            "INSERT INTO span_meta VALUES ('00000000000000000000000000000002','0000000000000002','0000000000000102','lbl_b')"
        )
        .0,
        200
    );

    scan_probes_seen.store(0, Ordering::Relaxed);
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY span_err_d (span_id String, label String DEFAULT '') PRIMARY KEY span_id \
         SOURCE(CLICKHOUSE(TABLE 'span_meta')) LAYOUT(HASHED()) LIFETIME(0)",
    );
    assert_eq!(
        st, 200,
        "503 on DESCRIBE TABLE for span_id dict must accept with 200+warning, not 400: {body}"
    );
    let doc = json::parse(&body).expect("parse json");
    let warnings = doc
        .get("warnings")
        .and_then(|v| v.as_array())
        .expect("expected warnings array on DESCRIBE TABLE 503");
    assert!(
        warnings.iter().filter_map(|v| v.as_str()).any(|w| {
            w.contains("dictionary 'span_err_d'")
                && w.contains("the rows of span_meta could not be compared across the shards:")
        }),
        "expected 'could not be compared' warning for DESCRIBE TABLE 503: {warnings:?}"
    );
    assert_eq!(
        scan_probes_seen.load(Ordering::Relaxed),
        0,
        "DESCRIBE TABLE must run before any distinct-row scan probe"
    );

    // 2. Positive control: with DESCRIBE TABLE healthy, `parent_span_id` over `span_meta` (which
    //    has `trace_id`) finishes after DESCRIBE TABLE with 200, no warning, and ZERO scan probes!
    fail_describe.store(false, Ordering::Release);
    scan_probes_seen.store(0, Ordering::Relaxed);
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY parent_fast_d (parent_span_id String, label String DEFAULT '') PRIMARY KEY parent_span_id \
         SOURCE(CLICKHOUSE(TABLE 'span_meta')) LAYOUT(HASHED()) LIFETIME(0)",
    );
    assert_eq!(st, 200, "healthy DESCRIBE TABLE span_meta must succeed: {body}");
    assert!(
        json::parse(&body).unwrap().get("warnings").is_none(),
        "co-located parent_span_id dict must omit warnings: {body}"
    );
    assert_eq!(
        scan_probes_seen.load(Ordering::Relaxed),
        0,
        "DESCRIBE TABLE proving trace_id must skip the distinct-row comparison scan"
    );

    // 3. Proxy fails ONLY `SHOW DICTIONARIES` on `CREATE DICTIONARY IF NOT EXISTS` over an
    //    existing dictionary backed by a split unlisted table: must return 200 with
    //    `"could not be compared"` warning (NOT 400).
    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create accounts: {body}");
    assert_eq!(
        post_sql(&a0, "INSERT INTO accounts VALUES ('u1','pro')").0,
        200
    );
    let direct_dict = "CREATE DICTIONARY acc_exists (user_id String, plan String) PRIMARY KEY user_id \
                       SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)";
    assert_eq!(post_sql(&a0, direct_dict).0, 200);
    assert_eq!(post_sql(&a1, direct_dict).0, 200);

    fail_show_dicts.store(true, Ordering::Release);
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY IF NOT EXISTS acc_exists (user_id String, plan String) PRIMARY KEY user_id \
         SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
    );
    assert_eq!(
        st, 200,
        "503 on SHOW DICTIONARIES for IF NOT EXISTS must return 200+warning, not 400: {body}"
    );
    let doc2 = json::parse(&body).expect("parse json");
    let warnings2 = doc2
        .get("warnings")
        .and_then(|v| v.as_array())
        .expect("expected warnings array on SHOW DICTIONARIES 503");
    assert!(
        warnings2.iter().filter_map(|v| v.as_str()).any(|w| {
            w.contains("dictionary 'acc_exists'")
                && w.contains("the rows of accounts could not be compared across the shards:")
        }),
        "expected 'could not be compared' warning for SHOW DICTIONARIES 503: {warnings2:?}"
    );

    drop(p0);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn split_dict_hanging_shard_10s_budget_direct_and_migration() {
    let dir = make_temp_dir("dict_hang_10s");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s1b, a1b) = spawn_shard(&dir, "s1b");

    // Configure TWO hanging proxy endpoints (over two distinct replicas of shard 1) to verify
    // one shared 10-second deadline across all replicas (not 10s per replica or 60s per replica).
    let hang_proxy_a = spawn_dict_fault_proxy(a1.clone(), |_method, path, body| {
        if path == "/api/v1/query" && body.contains("cityHash64(") {
            return DictProxyAction::Hang;
        }
        DictProxyAction::Pass
    });
    let hang_proxy_b = spawn_dict_fault_proxy(a1b.clone(), |_method, path, body| {
        if path == "/api/v1/query" && body.contains("cityHash64(") {
            return DictProxyAction::Hang;
        }
        DictProxyAction::Pass
    });

    let spec = format!(
        "0=http://{a0},1=http://{}|http://{}",
        hang_proxy_a.addr, hang_proxy_b.addr
    );
    let (_c, coord) = spawn_coord_with_spec(&spec, &[]);

    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create accounts: {body}");
    assert_eq!(post_sql(&a0, "INSERT INTO accounts VALUES ('u1','pro')").0, 200);

    // 1. Direct CREATE DICTIONARY over split unlisted `accounts` with hanging shard 1:
    //    must accept with HTTP 200 + "could not be compared" warning within ~10s.
    let t0 = std::time::Instant::now();
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY hang_direct_d (user_id String, plan String) PRIMARY KEY user_id \
         SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
    );
    let elapsed_direct = t0.elapsed();
    assert_eq!(
        st, 200,
        "direct CREATE DICTIONARY with hanging shard must return 200+warning: {body}"
    );
    assert!(
        elapsed_direct < Duration::from_secs(18),
        "direct check must finish within ~10s total budget across replicas, took {elapsed_direct:?}"
    );
    let doc = json::parse(&body).expect("parse direct json");
    let warnings = doc
        .get("warnings")
        .and_then(|v| v.as_array())
        .expect("expected warnings array on hanging shard");
    assert!(
        warnings.iter().filter_map(|v| v.as_str()).any(|w| {
            w.contains("dictionary 'hang_direct_d'")
                && w.contains("the rows of accounts could not be compared across the shards:")
        }),
        "expected 'could not be compared' warning for direct hanging shard: {warnings:?}"
    );

    // 2. One migration creating TWO dictionaries over `accounts`: total check budget across ALL
    //    dictionaries of the migration must still stay within ~10s (not 20s or 120s).
    let mig_payload = r#"{"version":"951","name":"two_dicts_hang","checksum":"abcd0951","statements":["CREATE DICTIONARY hang_mig_d1 (user_id String, plan String) PRIMARY KEY user_id SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)","CREATE DICTIONARY hang_mig_d2 (user_id String, plan String) PRIMARY KEY user_id SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)"]}"#;
    let t1 = std::time::Instant::now();
    let (st, body) = http_request(
        &coord,
        "POST",
        "/api/v1/admin/migrations/record",
        mig_payload,
    );
    let elapsed_mig = t1.elapsed();
    assert_eq!(
        st, 200,
        "migration with hanging shard must return 200+warnings: {body}"
    );
    assert!(
        elapsed_mig < Duration::from_secs(18),
        "migration with two dictionaries must share one 10s total budget, took {elapsed_mig:?}"
    );
    let mdoc = json::parse(&body).expect("parse migration json");
    let mwarnings = mdoc
        .get("warnings")
        .and_then(|v| v.as_array())
        .expect("expected warnings array on hanging migration");
    for dname in ["hang_mig_d1", "hang_mig_d2"] {
        assert!(
            mwarnings.iter().filter_map(|v| v.as_str()).any(|w| {
                w.contains(&format!("dictionary '{dname}'"))
                    && w.contains("the rows of accounts could not be compared across the shards:")
            }),
            "expected 'could not be compared' warning for {dname}: {mwarnings:?}"
        );
    }

    drop(hang_proxy_a);
    drop(hang_proxy_b);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn split_dict_builtin_table_names_not_refused_as_split() {
    let dir = make_temp_dir("dict_builtin_names");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_c, coord) = spawn_coordinator(&[a0.clone(), a1.clone()], &[]);

    // Seed built-in `memories` rows on shard 0 ONLY (so built-in `memories` differs between shards
    // while no physical custom table named `memories` exists).
    let (st, body) = http_request(
        &a0,
        "POST",
        "/api/v1/memories",
        r#"{"content":"only-on-shard-0","user_id":"u1"}"#,
    );
    assert!(
        (200..300).contains(&st),
        "insert built-in memory on shard 0: {st} {body}"
    );
    assert_eq!(count_rows(&a0, "SELECT count() FROM memories"), 1);
    assert_eq!(count_rows(&a1, "SELECT count() FROM memories"), 0);

    // Built-in table names (`memories`, `datasets`, `media`) must consult `system.tables` and
    // treat absent physical custom tables as empty rather than scanning built-in rows and refusing
    // with HTTP 400 + TRUNCATE advice.
    for (dict_name, tbl) in [
        ("mem_d", "memories"),
        ("ds_d", "datasets"),
        ("media_d", "media"),
    ] {
        let sql = format!(
            "CREATE DICTIONARY {dict_name} (id String, content String DEFAULT '') PRIMARY KEY id \
             SOURCE(CLICKHOUSE(TABLE '{tbl}')) LAYOUT(HASHED()) LIFETIME(0)"
        );
        let (st, body) = post_sql(&coord, &sql);
        assert_eq!(
            st, 200,
            "CREATE DICTIONARY over built-in name '{tbl}' without physical custom table must not return 400: {body}"
        );
        assert!(
            body.contains("which is empty across shards")
                && !body.contains("could not be compared")
                && !body.contains("TRUNCATE"),
            "built-in name '{tbl}' must warn empty-across-shards without TRUNCATE advice: {body}"
        );
    }

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn split_dict_create_during_real_shard_addition() {
    use std::sync::{Arc, Condvar, Mutex};

    let dir = make_temp_dir("dict_real_shard_add");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");
    let (_s2, a2) = spawn_shard(&dir, "s2");

    // Gate proxy in front of shard 0 pauses ONLY the first rebalance backfill export request so
    // `POST /api/v1/cluster/rebalance` stays genuinely in `Backfilling` with `dual_write_active`
    // true while we run `CREATE DICTIONARY` statements through the real coordinator.
    let gate = Arc::new((Mutex::new((false, false)), Condvar::new()));
    let gate_p = Arc::clone(&gate);
    let p0 = spawn_dict_fault_proxy(a0.clone(), move |method, path, _body| {
        if method == "GET" && path.starts_with("/api/v1/internal/shard/export") && !path.contains("rebalance-preflight") {
            let (lock, cv) = &*gate_p;
            let mut st = lock.lock().unwrap();
            if !st.0 {
                st.0 = true;
                cv.notify_all();
                let deadline = std::time::Instant::now() + Duration::from_secs(30);
                while !st.1 && std::time::Instant::now() < deadline {
                    let (g, _) = cv.wait_timeout(st, Duration::from_millis(200)).unwrap();
                    st = g;
                }
            }
        }
        DictProxyAction::Pass
    });

    let state_dir = dir.join("coord_state");
    let state_dir_s = state_dir.to_str().unwrap().to_string();
    let spec = format!("0=http://{},1=http://{a1}", p0.addr);
    let (_c, coord) = spawn_coord_with_spec(&spec, &["--state-dir", &state_dir_s]);

    // Ingest spans so rebalance backfill actually runs `/api/v1/internal/shard/export`.
    ingest_u1_spans_across_two_shards(&coord, &a0, &a1, 20);

    // 1. Unlisted `accounts` holds identical rows on both ring shards `s0` & `s1`, absent on `s2`.
    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create accounts: {body}");
    assert_eq!(post_sql(&a0, "INSERT INTO accounts VALUES ('u1','pro')").0, 200);
    assert_eq!(post_sql(&a1, "INSERT INTO accounts VALUES ('u1','pro')").0, 200);

    // 2. Unlisted `split_tbl` has rows on `s0` only, and dictionary `existing_d` already exists on
    //    both ring shards `s0` & `s1` (absent on `s2`) to test Point 3 `IF NOT EXISTS` during
    //    active shard addition.
    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE split_tbl (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create split_tbl: {body}");
    assert_eq!(post_sql(&a0, "INSERT INTO split_tbl VALUES ('u1','pro')").0, 200);
    let direct_existing = "CREATE DICTIONARY existing_d (user_id String, plan String) PRIMARY KEY user_id \
                           SOURCE(CLICKHOUSE(TABLE 'split_tbl')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)";
    assert_eq!(post_sql(&a0, direct_existing).0, 200);
    assert_eq!(post_sql(&a1, direct_existing).0, 200);

    // Start real shard addition on a background thread.
    let coord_bg = coord.clone();
    let rebal_body = format!(r#"{{"shard_id":2,"endpoints":["http://{a2}"]}}"#);
    let rebal_thread = std::thread::spawn(move || {
        http_request(&coord_bg, "POST", "/api/v1/cluster/rebalance", &rebal_body)
    });

    // Wait until backfill export reaches the gate proxy (rebalance is genuinely in flight).
    {
        let (lock, cv) = &*gate;
        let mut st = lock.lock().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(20);
        while !st.0 && std::time::Instant::now() < deadline {
            let (g, _) = cv.wait_timeout(st, Duration::from_millis(100)).unwrap();
            st = g;
        }
        assert!(st.0, "rebalance backfill never hit shard export gate");
    }
    let (st_rs, rs_body) = http_request(&coord, "GET", "/api/v1/cluster/rebalance/status", "");
    assert_eq!(st_rs, 200, "rebalance status: {rs_body}");
    assert!(
        rs_body.contains("\"dual_write_active\":true"),
        "expected dual_write_active=true during real shard addition: {rs_body}"
    );

    // (a) CREATE DICTIONARY while shard 2 is really being added: ring shards match, only new shard
    //     differs -> HTTP 200 with unlisted rebalance advice (NOT 400!).
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY acc_rebal (user_id String, plan String) PRIMARY KEY user_id \
         SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
    );
    assert_eq!(
        st, 200,
        "CREATE DICTIONARY during real shard addition must return 200 with rebalance warning: {body}"
    );
    let doc = json::parse(&body).expect("parse acc_rebal json");
    let warnings = doc
        .get("warnings")
        .and_then(|v| v.as_array())
        .expect("expected rebalance warnings array");
    assert!(
        warnings.iter().filter_map(|v| v.as_str()).any(|w| {
            let committed_before_restart = match (w.find("COMMITTED"), w.find("restart")) {
                (Some(c), Some(r)) => c < r,
                _ => false,
            };
            w.contains("dictionary 'acc_rebal'")
                && w.contains("wait for COMMITTED; then take the rows from their source or from one of the old shards, add accounts to --broadcast-dimension-tables, restart every coordinator, TRUNCATE and load accounts again, then reload the dictionary")
                && committed_before_restart
                && !w.contains("could not be compared")
        }),
        "expected unlisted rebalance advice with COMMITTED before restart during real shard addition: {warnings:?}"
    );

    // (b) CREATE DICTIONARY IF NOT EXISTS while shard 2 is really being added: all ring shards
    //     already have `existing_d` and only new shard `s2` does not -> HTTP 200 with rebalance
    //     warning (NEVER 400!).
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY IF NOT EXISTS existing_d (user_id String, plan String) PRIMARY KEY user_id \
         SOURCE(CLICKHOUSE(TABLE 'split_tbl')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
    );
    assert_eq!(
        st, 200,
        "IF NOT EXISTS present on all ring shards during shard add must return 200 with rebalance warning: {body}"
    );
    let doc2 = json::parse(&body).expect("parse existing_d json");
    let warnings2 = doc2
        .get("warnings")
        .and_then(|v| v.as_array())
        .expect("expected rebalance warnings array for IF NOT EXISTS during shard add");
    assert!(
        warnings2.iter().filter_map(|v| v.as_str()).any(|w| {
            w.contains("dictionary 'existing_d'")
                && w.contains("the dictionary exists on every shard of the ring; a shard is being added, reload the dictionary after COMMITTED")
                && !w.contains("TRUNCATE")
                && !w.contains("restart")
                && !w.contains("could not be compared")
        }),
        "expected IF NOT EXISTS rebalance warning without TRUNCATE during real shard addition: {warnings2:?}"
    );

    // Release gate and confirm the real rebalance commits cleanly.
    {
        let (lock, cv) = &*gate;
        let mut st = lock.lock().unwrap();
        st.1 = true;
        cv.notify_all();
    }
    let (st_reb, body_reb) = rebal_thread.join().expect("join rebalance thread");
    assert_eq!(st_reb, 200, "real shard addition must finish with 200: {body_reb}");
    assert!(
        body_reb.contains("COMMITTED"),
        "real shard addition must reach COMMITTED: {body_reb}"
    );

    drop(p0);
    let _ = std::fs::remove_dir_all(&dir);
}


#[test]
fn builtin_alias_names_allowed_for_ddl_cte_and_dict_describe() {
    // Part A: CREATE TABLE calls, CREATE VIEW media, CREATE MATERIALIZED VIEW streams return 200,
    // and a role with GRANT SELECT ON spans only can run `WITH calls AS (SELECT * FROM spans)`.
    {
        let dir = make_temp_dir("builtin_alias_ddl_cte");
        let admin_key = "alias_admin_key";
        let reader_key = "alias_span_reader_key";
        let keys_file = dir.join("keys.txt");
        std::fs::write(&keys_file, format!("admin:{admin_key}\n")).unwrap();
        let (_s0, addr) = spawn_keyed_shard(&dir, "s0", &keys_file);
        let admin = format!("Bearer {admin_key}");
        let reader = format!("Bearer {reader_key}");

        let post_as = |auth: &str, sql: &str| -> (u16, String) {
            let body = format!(
                r#"{{"query":{}}}"#,
                json::JsonValue::String(sql.into()).to_canonical_string()
            );
            request_with_key(&addr, "POST", "/api/v1/query", auth, &body)
        };

        let (st, body) = post_as(&admin, "CREATE TABLE calls (id INT, agent TEXT)");
        assert_eq!(st, 200, "CREATE TABLE calls must return 200: {body}");

        let (st, body) = post_as(&admin, "CREATE VIEW media AS SELECT id, agent FROM calls");
        assert_eq!(st, 200, "CREATE VIEW media must return 200: {body}");

        let (st, body) = post_as(
            &admin,
            "CREATE MATERIALIZED VIEW streams ENGINE = AggregatingMergeTree() ORDER BY model AS \
             SELECT model, countState() AS c FROM spans GROUP BY model",
        );
        assert_eq!(
            st, 200,
            "CREATE MATERIALIZED VIEW streams must return 200: {body}"
        );

        let (st, body) = request_with_key(
            &addr,
            "POST",
            "/api/v1/spans",
            &admin,
            r#"{"trace_id":"t-cte-1","span_id":"s-cte-1","name":"op","model":"m1","start_time_ns":1000,"end_time_ns":2000}"#,
        );
        assert!(
            (200..300).contains(&st),
            "ingest span for CTE role test: {st} {body}"
        );

        let (st, body) = post_as(
            &admin,
            &format!("CREATE ROLE span_only_role API_KEY '{reader_key}'"),
        );
        assert_eq!(st, 200, "create span_only_role: {body}");
        let (st, body) = post_as(&admin, "GRANT SELECT ON spans TO span_only_role");
        assert_eq!(st, 200, "grant select on spans: {body}");

        let (st, body) = post_as(
            &reader,
            "WITH calls AS (SELECT * FROM spans) SELECT count(*) FROM calls",
        );
        assert_eq!(
            st, 200,
            "role with GRANT SELECT ON spans only must run WITH calls AS (...) CTE: {body}"
        );
        let parsed = json::parse(&body).expect("parse CTE count json");
        let rows = parsed
            .get("rows")
            .and_then(|v| v.as_array())
            .expect("CTE response rows");
        assert_eq!(rows.len(), 1, "expected 1 count row: {body}");
        let cnt = match &rows[0] {
            json::JsonValue::Object(m) => m.values().next().and_then(|v| v.as_u64()),
            json::JsonValue::Array(a) => a.first().and_then(|v| v.as_u64()),
            _ => None,
        };
        assert_eq!(cnt, Some(1), "expected count(*) == 1: {body}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    // Part B: DESCRIBE TABLE media of a dictionary named `media` shows the dictionary.
    {
        let dir = make_temp_dir("builtin_alias_dict_describe");
        let (_s0, addr) = spawn_shard(&dir, "s0");

        let (st, body) = post_sql(
            &addr,
            "CREATE DICTIONARY media (dict_key String, dict_val String DEFAULT '') \
             PRIMARY KEY dict_key SOURCE(INLINE()) LAYOUT(HASHED()) LIFETIME(0)",
        );
        assert_eq!(st, 200, "CREATE DICTIONARY media must return 200: {body}");

        let (st, body) = post_sql(&addr, "DESCRIBE TABLE media");
        assert_eq!(st, 200, "DESCRIBE TABLE media must return 200: {body}");
        assert!(
            body.contains("dict_key") && body.contains("dict_val"),
            "DESCRIBE TABLE media must show dictionary columns (not built-in media_assets): {body}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[test]
fn split_dict_first_replica_hangs_second_answers_400() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    let dir = make_temp_dir("dict_hang_failover_400");
    let (_s0, a0) = spawn_shard(&dir, "s0");
    let (_s1, a1) = spawn_shard(&dir, "s1");

    let hung_probes = Arc::new(AtomicUsize::new(0));
    let hung_probes_p = Arc::clone(&hung_probes);
    let hang_proxy = spawn_dict_fault_proxy(a1.clone(), move |_method, path, body| {
        if path == "/api/v1/query" && body.contains("cityHash64(") {
            hung_probes_p.fetch_add(1, Ordering::SeqCst);
            return DictProxyAction::Hang;
        }
        DictProxyAction::Pass
    });

    // Shard 1 lists the hanging proxy FIRST and the healthy replica SECOND.
    let spec = format!("0=http://{a0},1=http://{}|http://{a1}", hang_proxy.addr);
    let (_c, coord) = spawn_coord_with_spec(&spec, &[]);

    let (st, body) = post_sql(
        &coord,
        "CREATE TABLE accounts (user_id String, plan String) ENGINE = MergeTree ORDER BY user_id",
    );
    assert_eq!(st, 200, "create accounts: {body}");
    assert_eq!(post_sql(&a0, "INSERT INTO accounts VALUES ('u1','pro')").0, 200);
    assert_eq!(post_sql(&a1, "INSERT INTO accounts VALUES ('u2','free')").0, 200);

    let t0 = std::time::Instant::now();
    let (st, body) = post_sql(
        &coord,
        "CREATE DICTIONARY failover_d (user_id String, plan String) PRIMARY KEY user_id \
         SOURCE(CLICKHOUSE(TABLE 'accounts')) LAYOUT(COMPLEX_KEY_HASHED()) LIFETIME(0)",
    );
    let elapsed = t0.elapsed();
    assert!(
        hung_probes.load(Ordering::SeqCst) >= 1,
        "first replica must actually be tried and hang before failing over"
    );
    assert_eq!(
        st, 400,
        "when first replica hangs and second answers with different rows, coordinator must refuse with 400: {body}"
    );
    assert!(
        elapsed < Duration::from_secs(18),
        "failover across hanging first replica must complete within the 10s budget, took {elapsed:?}"
    );

    drop(hang_proxy);
    let _ = std::fs::remove_dir_all(&dir);
}
