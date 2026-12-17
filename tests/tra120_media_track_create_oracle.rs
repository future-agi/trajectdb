//! TRA-120: `POST /api/v1/media/tracks` must reject client-supplied `chunks`,
//! `last_keyframe_hash`, and `last_keyframe_dhash` (on both create and owner
//! re-POST) so another tenant cannot probe or extract foreign video frames.
//! An owner re-POST only updates metadata: the chunk list, keyframe state and
//! counters that appends maintain survive, also across concurrent appends and
//! a restart.

use std::collections::HashSet;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::multimodal::compute_dhash64;
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{DbConfig, SpanId, TrajectDb};

const ADMIN_KEY: &str = "admin-master-key";

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra120_{label}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn http(addr: &str, method: &str, path: &str, key: &str, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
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

#[test]
fn tra120_rejects_forged_keyframe_and_chunk_hashes_on_create_and_repost() {
    let dir = temp_dir("oracle");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    let db = TrajectDb::open(cfg).unwrap();
    add_tenant_role(&db, "tenant_a", "key-a", "tenant_a");
    add_tenant_role(&db, "tenant_b", "key-b", "tenant_b");

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // Seed Tenant A's video track and a 64x64 RGB24 frame (12,288 bytes).
    let (st, b) = http(
        &addr,
        "POST",
        "/api/v1/media/tracks",
        "key-a",
        r#"{"track_id":"tA","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"attributes":{"project_id":"tenant_a"}}"#,
    );
    assert_eq!(st, 201, "create tA: {b}");

    let frame_a: Vec<u8> = (0..12_288).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
    let frame_a_b64 = base64_encode(&frame_a);
    let (st, b) = http(
        &addr,
        "POST",
        "/api/v1/media/tracks/tA/chunks",
        "key-a",
        &format!(r#"{{"start_ms":0,"end_ms":33,"data_b64":"{frame_a_b64}"}}"#),
    );
    assert_eq!(st, 201, "append frame A: {b}");
    let h_a = json::parse(&b)
        .unwrap()
        .get("blob_hash")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    // 1. Tenant B attempts to forge last_keyframe_hash = H_A on new track tB.
    let forge_kf = format!(
        r#"{{"track_id":"tB","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"last_keyframe_hash":"{h_a}","last_keyframe_dhash":"0000000000000000","attributes":{{"project_id":"tenant_b"}}}}"#
    );
    let (st, _) = http(&addr, "POST", "/api/v1/media/tracks", "key-b", &forge_kf);
    assert!(
        (400..500).contains(&st),
        "forged last_keyframe_hash must be 4xx, got {st}"
    );

    // 2. Tenant B attempts to forge chunks[] referencing H_A on new track tB_chunks.
    let forge_chunks = format!(
        r#"{{"track_id":"tB_chunks","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"chunks":[{{"blob_hash":"{h_a}","encoding":"RAW_LZ4","raw_bytes":12288}}],"attributes":{{"project_id":"tenant_b"}}}}"#
    );
    let (st, _) = http(&addr, "POST", "/api/v1/media/tracks", "key-b", &forge_chunks);
    assert!(
        (400..500).contains(&st),
        "forged chunks[] must be 4xx, got {st}"
    );
    let (st_slice, _) = http(
        &addr,
        "GET",
        "/api/v1/media/tracks/tB_chunks/slice?start_ms=0&end_ms=1000&format=json",
        ADMIN_KEY,
        "",
    );
    assert_eq!(st_slice, 404, "tB_chunks must not exist");

    // 3. Tenant B attempts XOR-delta oracle with a guess frame G and its dhash64.
    let mut guess = frame_a.clone();
    guess[0] ^= 0x55;
    let guess_dhash = format!("{:016x}", compute_dhash64(&guess, 64, 64));
    let forge_xor = format!(
        r#"{{"track_id":"tB2","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"last_keyframe_hash":"{h_a}","last_keyframe_dhash":"{guess_dhash}","attributes":{{"project_id":"tenant_b"}}}}"#
    );
    let (st, _) = http(&addr, "POST", "/api/v1/media/tracks", "key-b", &forge_xor);
    assert!(
        (400..500).contains(&st),
        "forged XOR base must be 4xx, got {st}"
    );

    // 4. Tenant B creates a legitimate track tB_own, then re-POSTs it with forged hashes/chunks.
    let (st, b) = http(
        &addr,
        "POST",
        "/api/v1/media/tracks",
        "key-b",
        r#"{"track_id":"tB_own","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"attributes":{"project_id":"tenant_b"}}"#,
    );
    assert_eq!(st, 201, "create tB_own: {b}");
    let repost_kf = format!(
        r#"{{"track_id":"tB_own","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"last_keyframe_hash":"{h_a}","last_keyframe_dhash":"{guess_dhash}","attributes":{{"project_id":"tenant_b"}}}}"#
    );
    let (st, _) = http(&addr, "POST", "/api/v1/media/tracks", "key-b", &repost_kf);
    assert!(
        (400..500).contains(&st),
        "owner re-POST with forged last_keyframe_hash must be 4xx, got {st}"
    );
    let repost_chunks = format!(
        r#"{{"track_id":"tB_own","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"chunks":[{{"blob_hash":"{h_a}","encoding":"RAW_LZ4","raw_bytes":12288}}],"attributes":{{"project_id":"tenant_b"}}}}"#
    );
    let (st, _) = http(&addr, "POST", "/api/v1/media/tracks", "key-b", &repost_chunks);
    assert!(
        (400..500).contains(&st),
        "owner re-POST with forged chunks[] must be 4xx, got {st}"
    );

    // 5. Positive control: Tenant A appending frame_a twice to tA still deduplicates on the second append.
    let (st, b2) = http(
        &addr,
        "POST",
        "/api/v1/media/tracks/tA/chunks",
        "key-a",
        &format!(r#"{{"start_ms":33,"end_ms":66,"data_b64":"{frame_a_b64}"}}"#),
    );
    assert_eq!(st, 201, "second append to tA: {b2}");
    let v2 = json::parse(&b2).unwrap();
    assert_eq!(
        v2.get("deduplicated").and_then(|x| x.as_bool()),
        Some(true),
        "legitimate owner duplicate frame must still deduplicate"
    );

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[derive(Debug)]
struct ChunkReply {
    deduplicated: Option<bool>,
    stored_bytes: Option<i64>,
    blob_hash: Option<String>,
}

fn create_track(addr: &str, key: &str, body: &str) {
    let (st, b) = http(addr, "POST", "/api/v1/media/tracks", key, body);
    assert_eq!(st, 201, "create track {body}: {b}");
}

fn append_chunk(addr: &str, key: &str, track_id: &str, start_ms: u64, data: &[u8]) -> ChunkReply {
    let body = format!(
        r#"{{"start_ms":{start_ms},"end_ms":{},"data_b64":"{}"}}"#,
        start_ms + 33,
        base64_encode(data)
    );
    let path = format!("/api/v1/media/tracks/{track_id}/chunks");
    let (st, b) = http(addr, "POST", &path, key, &body);
    assert_eq!(st, 201, "append to {track_id} with {key}: {b}");
    let v = json::parse(&b).unwrap();
    ChunkReply {
        deduplicated: v.get("deduplicated").and_then(|x| x.as_bool()),
        stored_bytes: v.get("stored_bytes").and_then(|x| x.as_i64()),
        blob_hash: v
            .get("blob_hash")
            .and_then(|x| x.as_str())
            .map(str::to_string),
    }
}

/// Closure follow-up (acceptance 1 and 4, "either way" clause): a clean track with no forged
/// hashes must not reveal global dedup either. Tenant B appending Tenant A's exact frame, PCM
/// audio or opaque chunk to B's own clean track gets the same `deduplicated` / `stored_bytes`
/// as a first-ever upload, both on a new track and after an owner re-POST. A match against the
/// caller's own previous keyframe still deduplicates, and admin replies keep the real result.
#[test]
fn tra120_clean_track_append_never_reveals_cross_tenant_dedup() {
    let dir = temp_dir("clean_track");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    let db = TrajectDb::open(cfg).unwrap();
    add_tenant_role(&db, "tenant_a", "key-a", "tenant_a");
    add_tenant_role(&db, "tenant_b", "key-b", "tenant_b");

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // --- VIDEO path (keyframe / global intern branch) ---
    let video_a = r#"{"track_id":"vA","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"attributes":{"project_id":"tenant_a"}}"#;
    let video_b = r#"{"track_id":"vB","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"attributes":{"project_id":"tenant_b"}}"#;
    create_track(&addr, "key-a", video_a);
    let frame_a: Vec<u8> = (0..12_288).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
    let a_first = append_chunk(&addr, "key-a", "vA", 0, &frame_a);
    assert_eq!(a_first.deduplicated, Some(false), "first-ever upload of F_A: {a_first:?}");
    let h_a = a_first.blob_hash.clone().expect("blob_hash on A's append");

    // Repro steps 2-3 without any forged field: B creates a clean track and appends F_A.
    create_track(&addr, "key-b", video_b);
    let b_first = append_chunk(&addr, "key-b", "vB", 0, &frame_a);
    let leaks_h_a =
        b_first.deduplicated == Some(true) && b_first.blob_hash.as_deref() == Some(h_a.as_str());
    assert!(!leaks_h_a, "clean-track oracle: B's append of F_A reported dedup against H_A: {b_first:?}");
    assert_eq!(b_first.deduplicated, Some(false), "B must see a first upload: {b_first:?}");
    assert_eq!(
        b_first.stored_bytes, a_first.stored_bytes,
        "B's reply must be indistinguishable from A's first upload"
    );
    assert_eq!(b_first.stored_bytes, Some(frame_a.len() as i64));

    // B's second F_A matches B's OWN previous keyframe on vB: track-local dedup is still reported.
    let b_repeat = append_chunk(&addr, "key-b", "vB", 33, &frame_a);
    assert_eq!(b_repeat.deduplicated, Some(true), "own-track repeat: {b_repeat:?}");
    assert_eq!(b_repeat.stored_bytes, Some(0));

    // Acceptance 4: an owner re-POST only updates metadata. vB keeps the keyframe that B's own
    // appends selected, so another F_A repeats B's own frame and reveals nothing about A.
    create_track(&addr, "key-b", video_b);
    let b_after_repost = append_chunk(&addr, "key-b", "vB", 66, &frame_a);
    assert_eq!(
        b_after_repost.deduplicated,
        Some(true),
        "after owner re-POST, vB keeps its own keyframe: {b_after_repost:?}"
    );
    assert_eq!(b_after_repost.stored_bytes, Some(0));
    // A clean B track that never stored F_A must still look fresh after an owner re-POST.
    let video_b_fresh = r#"{"track_id":"vB_fresh","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"attributes":{"project_id":"tenant_b"}}"#;
    create_track(&addr, "key-b", video_b_fresh);
    create_track(&addr, "key-b", video_b_fresh);
    let b_fresh = append_chunk(&addr, "key-b", "vB_fresh", 0, &frame_a);
    assert_eq!(
        b_fresh.deduplicated,
        Some(false),
        "after owner re-POST of a clean track, B's append of F_A must not reveal dedup: {b_fresh:?}"
    );
    assert_eq!(b_fresh.stored_bytes, a_first.stored_bytes);
    // The stored header counts the global dedup; a non-admin re-POST reply must not show it.
    assert_eq!(db.get_media_track_meta("vB_fresh").unwrap().dedup_chunks, 1);
    let (st, b) = http(&addr, "POST", "/api/v1/media/tracks", "key-b", video_b_fresh);
    assert_eq!(st, 201, "re-POST vB_fresh: {b}");
    let reply = json::parse(&b).unwrap();
    for field in ["dedup_chunks", "stored_bytes_total", "raw_bytes_total", "total_duration_ms"] {
        assert_eq!(
            reply.get(field).and_then(|v| v.as_i64()),
            Some(0),
            "non-admin re-POST reply field {field}: {b}"
        );
    }
    assert!(reply.get("last_keyframe_hash").is_none(), "keyframe in reply: {b}");
    assert!(reply.get("last_keyframe_dhash").is_none(), "keyframe dhash in reply: {b}");

    // --- PCM16 audio path ---
    create_track(
        &addr,
        "key-a",
        r#"{"track_id":"aA","modality":"AUDIO","codec":"pcm16","sample_rate_hz":16000,"channels":1,"attributes":{"project_id":"tenant_a"}}"#,
    );
    create_track(
        &addr,
        "key-b",
        r#"{"track_id":"aB","modality":"AUDIO","codec":"pcm16","sample_rate_hz":16000,"channels":1,"attributes":{"project_id":"tenant_b"}}"#,
    );
    let tone: Vec<u8> = (0..1_600i32)
        .flat_map(|i| ((((i * 97) % 2_000) - 1_000) as i16).to_le_bytes())
        .collect();
    let a_pcm = append_chunk(&addr, "key-a", "aA", 0, &tone);
    assert_eq!(a_pcm.deduplicated, Some(false), "first-ever PCM upload: {a_pcm:?}");
    let b_pcm = append_chunk(&addr, "key-b", "aB", 0, &tone);
    assert_eq!(
        b_pcm.deduplicated,
        Some(false),
        "PCM path must not reveal A's audio to B: {b_pcm:?}"
    );
    assert_eq!(b_pcm.stored_bytes, a_pcm.stored_bytes);

    // --- Opaque (non-visual, non-PCM) path ---
    create_track(
        &addr,
        "key-a",
        r#"{"track_id":"oA","modality":"AUDIO","codec":"opus","attributes":{"project_id":"tenant_a"}}"#,
    );
    create_track(
        &addr,
        "key-b",
        r#"{"track_id":"oB","modality":"AUDIO","codec":"opus","attributes":{"project_id":"tenant_b"}}"#,
    );
    let opus = b"tenant-a-confidential-opus-packet-".repeat(40);
    let a_opus = append_chunk(&addr, "key-a", "oA", 0, &opus);
    assert_eq!(a_opus.deduplicated, Some(false), "first-ever opaque upload: {a_opus:?}");
    let b_opus = append_chunk(&addr, "key-b", "oB", 0, &opus);
    assert_eq!(
        b_opus.deduplicated,
        Some(false),
        "opaque path must not reveal A's chunk to B: {b_opus:?}"
    );
    assert_eq!(b_opus.stored_bytes, a_opus.stored_bytes);
    assert_eq!(b_opus.stored_bytes, Some(opus.len() as i64));

    // Control 5: A appending F_A again to its own track still deduplicates.
    let a_repeat = append_chunk(&addr, "key-a", "vA", 33, &frame_a);
    assert_eq!(a_repeat.deduplicated, Some(true), "owner repeat on vA: {a_repeat:?}");
    assert_eq!(a_repeat.stored_bytes, Some(0));

    // Admin replies keep the real global result: the shared store still deduplicates on disk.
    create_track(
        &addr,
        ADMIN_KEY,
        r#"{"track_id":"vAdmin","modality":"VIDEO","codec":"rgb24","width":64,"height":64}"#,
    );
    let admin = append_chunk(&addr, ADMIN_KEY, "vAdmin", 0, &frame_a);
    assert_eq!(admin.deduplicated, Some(true), "admin sees global dedup: {admin:?}");
    assert_eq!(admin.stored_bytes, Some(0));

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

const SCREEN_TRACK_A: &str = r#"{"track_id":"screen","modality":"SCREEN","codec":"rgb24","width":64,"height":64,"attributes":{"project_id":"tenant_a"}}"#;

/// A 64x64 RGB24 test frame (12,288 bytes).
fn screen_frame() -> Vec<u8> {
    (0..12_288).map(|i| (i % 256) as u8).collect()
}

/// A metadata re-POST merges into the stored header. The chunks, keyframe state and counters
/// kept by appends survive, and fields the request does not name keep their stored values.
/// Client counter values never replace the server's counters, on update or on create.
#[test]
fn tra120_metadata_repost_keeps_appended_state() {
    let dir = temp_dir("metadata_merge");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    let db = TrajectDb::open(cfg).unwrap();
    add_tenant_role(&db, "tenant_a", "key-a", "tenant_a");

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    create_track(&addr, "key-a", SCREEN_TRACK_A);
    let frame = screen_frame();
    let first = append_chunk(&addr, "key-a", "screen", 0, &frame);
    let repeat = append_chunk(&addr, "key-a", "screen", 33, &frame);
    assert_eq!(repeat.deduplicated, Some(true), "own-track repeat: {repeat:?}");
    let before = db.get_media_track_meta("screen").unwrap();
    assert_eq!(before.last_keyframe_hash.map(|h| h.to_hex()), first.blob_hash);
    assert_eq!(before.dedup_chunks, 1);
    assert_eq!(before.raw_bytes_total, 2 * frame.len() as u64);

    create_track(&addr, "key-a", r#"{"track_id":"screen","track_name":"demo"}"#);
    let mut expected = before;
    expected.track_name = "demo".into();
    assert_eq!(db.get_media_track_meta("screen").unwrap(), expected);
    assert_eq!(db.get_media_track("screen").unwrap().chunks.len(), 2);

    // Counters are server-managed. Made-up values, an empty chunk list and null keyframe
    // fields in an update leave the stored header unchanged.
    create_track(
        &addr,
        "key-a",
        r#"{"track_id":"screen","total_duration_ms":5,"raw_bytes_total":1,"stored_bytes_total":1,"compression_ratio":9.0,"dedup_chunks":40,"silence_chunks":41,"delta_chunks":42,"chunks":[],"last_keyframe_hash":null,"last_keyframe_dhash":null}"#,
    );
    assert_eq!(db.get_media_track_meta("screen").unwrap(), expected);
    assert_eq!(db.get_media_track("screen").unwrap().chunks.len(), 2);

    // A new track starts from zero whatever counters the request carries.
    create_track(
        &addr,
        "key-a",
        r#"{"track_id":"fresh","modality":"SCREEN","codec":"rgb24","width":64,"height":64,"total_duration_ms":5,"raw_bytes_total":1,"stored_bytes_total":1,"dedup_chunks":40,"silence_chunks":41,"delta_chunks":42,"attributes":{"project_id":"tenant_a"}}"#,
    );
    let fresh = db.get_media_track_meta("fresh").unwrap();
    assert_eq!(
        (
            fresh.total_duration_ms,
            fresh.raw_bytes_total,
            fresh.stored_bytes_total,
            fresh.dedup_chunks,
            fresh.silence_chunks,
            fresh.delta_chunks,
        ),
        (0, 0, 0, 0, 0, 0)
    );
    assert!(fresh.last_keyframe_hash.is_none());

    // Appends continue from the kept keyframe and counters.
    let third = append_chunk(&addr, "key-a", "screen", 66, &frame);
    assert_eq!(third.deduplicated, Some(true), "keyframe kept across re-POST: {third:?}");
    let after = db.get_media_track_meta("screen").unwrap();
    assert_eq!(after.track_name, "demo");
    assert_eq!(after.dedup_chunks, 2);
    assert_eq!(after.raw_bytes_total, 3 * frame.len() as u64);
    assert_eq!(after.total_duration_ms, 99);
    assert_eq!(db.get_media_track("screen").unwrap().chunks.len(), 3);

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Metadata edits that race with a recording neither drop an append's counters nor reset
/// the keyframe the next append compares against.
#[test]
fn tra120_metadata_edits_preserve_concurrent_appends() {
    let dir = temp_dir("metadata_concurrent");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    let db = TrajectDb::open(cfg).unwrap();
    add_tenant_role(&db, "tenant_a", "key-a", "tenant_a");

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    create_track(&addr, "key-a", SCREEN_TRACK_A);
    let frame = screen_frame();
    let first = append_chunk(&addr, "key-a", "screen", 0, &frame);
    std::thread::scope(|s| {
        let recording = s.spawn(|| {
            for index in 1..13u64 {
                let reply = append_chunk(&addr, "key-a", "screen", index * 33, &frame);
                assert_eq!(reply.deduplicated, Some(true), "append {index}: {reply:?}");
            }
        });
        for index in 0..12 {
            create_track(
                &addr,
                "key-a",
                &format!(r#"{{"track_id":"screen","track_name":"demo-{index}"}}"#),
            );
        }
        recording.join().unwrap();
    });

    let track = db.get_media_track("screen").unwrap();
    assert_eq!(track.track_name, "demo-11");
    assert_eq!(
        track.chunks.iter().map(|c| c.chunk_index).collect::<Vec<_>>(),
        (0..13u32).collect::<Vec<_>>()
    );
    assert_eq!(track.last_keyframe_hash.map(|h| h.to_hex()), first.blob_hash);
    assert_eq!(track.dedup_chunks, 12);
    assert_eq!(track.raw_bytes_total, 13 * frame.len() as u64);
    assert_eq!(track.total_duration_ms, 13 * 33);
    assert_eq!(
        track.attributes.get("project_id").and_then(|v| v.as_str()),
        Some("tenant_a")
    );

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// Re-POSTing the full metadata or a single field keeps the recorded frames, keyframe and
/// counters. They survive a restart, and the next changed frame still encodes as an XOR delta
/// against the kept keyframe.
#[test]
fn tra120_repost_keeps_recorded_frames_and_counters_after_restart() {
    let dir = temp_dir("metadata_restart");
    let open = || {
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec![ADMIN_KEY.into()];
        TrajectDb::open(cfg).unwrap()
    };
    let metadata = r#"{"track_id":"screen","trace_id":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","start_ns":1730000000000000000,"modality":"SCREEN","codec":"rgb24","width":64,"height":64}"#;
    let frame = screen_frame();

    let db = open();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    create_track(&srv.addr, ADMIN_KEY, metadata);
    let first = append_chunk(&srv.addr, ADMIN_KEY, "screen", 0, &frame);
    let duplicate = append_chunk(&srv.addr, ADMIN_KEY, "screen", 33, &frame);
    assert_eq!(duplicate.deduplicated, Some(true), "own keyframe repeat: {duplicate:?}");
    assert_eq!(duplicate.blob_hash, first.blob_hash);
    let snapshot = db.get_media_track("screen").unwrap();
    assert_eq!(snapshot.chunks.len(), 2);
    assert_eq!(snapshot.raw_bytes_total, 2 * frame.len() as u64);
    assert_eq!(snapshot.dedup_chunks, 1);
    assert_eq!(snapshot.last_keyframe_hash.map(|h| h.to_hex()), first.blob_hash);

    create_track(&srv.addr, ADMIN_KEY, metadata);
    assert_eq!(db.get_media_track("screen").unwrap(), snapshot, "full metadata re-POST");
    create_track(&srv.addr, ADMIN_KEY, r#"{"track_id":"screen","track_name":"demo"}"#);
    let mut current = snapshot;
    current.track_name = "demo".into();
    assert_eq!(db.get_media_track("screen").unwrap(), current, "track_name re-POST");
    srv.stop();
    drop(db);

    let db = open();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    assert_eq!(db.get_media_track("screen").unwrap(), current, "after restart");
    let mut changed = frame.clone();
    *changed.last_mut().unwrap() = b'X';
    append_chunk(&srv.addr, ADMIN_KEY, "screen", 66, &changed);
    let updated = db.get_media_track("screen").unwrap();
    let third = &updated.chunks[2];
    assert_eq!(third.chunk_index, 2);
    assert_eq!(third.encoding.as_str(), "FRAME_XOR_DELTA");
    assert_eq!(third.keyframe_hash.map(|h| h.to_hex()), first.blob_hash);
    let (_, clips) = db.slice_media_track_raw("screen", 0, 99).unwrap();
    let clips: Vec<Vec<u8>> = clips.into_iter().map(|(_, bytes)| bytes).collect();
    assert_eq!(clips, vec![frame.clone(), frame, changed]);
    assert_eq!(updated.total_duration_ms, 99);
    assert_eq!(updated.raw_bytes_total, 3 * 12_288);
    assert_eq!(updated.dedup_chunks, 1);
    assert_eq!(updated.delta_chunks, 1);

    srv.stop();
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
