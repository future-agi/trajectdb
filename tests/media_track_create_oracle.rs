//! `POST /api/v1/media/tracks` must reject client-supplied `chunks`,
//! `last_keyframe_hash`, and `last_keyframe_dhash` (on both create and owner
//! re-POST) so another tenant cannot probe or extract foreign video frames.
//! An owner re-POST only updates metadata: the chunk list, keyframe state and
//! counters that appends maintain survive, also across concurrent appends and
//! a restart.

use std::collections::{HashMap, HashSet};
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
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgAuthMode, PgWireConfig};
use trajectdb::{DbConfig, Span, SpanId, TraceId, TrajectDb};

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
fn rejects_forged_keyframe_and_chunk_hashes_on_create_and_repost() {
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
fn clean_track_append_never_reveals_cross_tenant_dedup() {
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

const PHYSICAL_STATS_SQL: &str = "SELECT dedup_chunks, stored_bytes_total, compression_ratio, \
     raw_bytes_total, delta_chunks FROM media_tracks WHERE track_id = 'vB'";

/// A span of `project` in `trace_id`. SQL over `media_tracks` inherits span row-level security
/// through the track's trace (`linked_span_rls`), so a tenant role reads a track only when its
/// trace holds the tenant's spans: tracks a tenant reads through SQL are created in such a trace.
fn tenant_span(trace_id: TraceId, project: &str) -> Span {
    let start_ns = now_unix_nanos();
    let mut sp = Span {
        trace_id,
        span_id: SpanId::new_random(),
        name: "media-session".into(),
        start_ns,
        end_ns: start_ns + 100,
        ..Span::default()
    };
    sp.attributes
        .insert("project_id".into(), json::JsonValue::String(project.into()));
    sp
}

/// Decodes an HTTP/1.1 chunked body; any other body is returned unchanged.
fn dechunk(body: &str) -> String {
    let mut out = String::new();
    let mut rest = body;
    loop {
        let Some((size_line, after)) = rest.split_once("\r\n") else {
            return body.to_string();
        };
        let Ok(size) = usize::from_str_radix(size_line.trim(), 16) else {
            return body.to_string();
        };
        if size == 0 {
            return out;
        }
        if after.len() < size {
            return body.to_string();
        }
        out.push_str(&after[..size]);
        rest = after[size..].strip_prefix("\r\n").unwrap_or(&after[size..]);
    }
}

/// Reads one named column from an `/api/v1/query` reply row, which may be an object keyed by
/// column name or an array in `columns` order.
fn reply_cell(reply: &json::JsonValue, col: &str) -> json::JsonValue {
    let rows = reply.get("rows").and_then(|r| r.as_array()).expect("rows in reply");
    assert_eq!(rows.len(), 1, "exactly one vB row expected: {reply:?}");
    let row = &rows[0];
    if let Some(v) = row.get(col) {
        return v.clone();
    }
    let cols = reply.get("columns").and_then(|c| c.as_array()).expect("columns in reply");
    let idx = cols
        .iter()
        .position(|c| c.as_str() == Some(col))
        .unwrap_or_else(|| panic!("column {col} missing: {reply:?}"));
    row.as_array().expect("row array")[idx].clone()
}

/// SQL over `media_tracks` must not reveal cross-tenant deduplication either. `dedup_chunks`,
/// `stored_bytes_total` and `compression_ratio` depend on bytes other tenants stored, so every
/// caller except an admin without row-level security reads NULL for them, in the select list
/// and in WHERE. Admins keep the physical values, and the stored counters are unchanged.
#[test]
fn media_tracks_sql_masks_physical_stats_for_non_admin() {
    let dir = temp_dir("sql_mask");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    let db = TrajectDb::open(cfg).unwrap();
    add_tenant_role(&db, "tenant_a", "key-a", "tenant_a");
    add_tenant_role(&db, "tenant_b", "key-b", "tenant_b");
    // An admin role that is also scoped by row-level security still reads masked values.
    db.create_role(RoleDef {
        role_name: "scoped_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("key-scoped-admin".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_scoped_admin".into(),
        role_name: "scoped_admin".into(),
        table_name: "*".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_b".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    // `media_tracks` rows are filtered by `spans` policies, so an admin role whose only policy
    // is on `spans` is row-level scoped too and must read masked values.
    db.create_role(RoleDef {
        role_name: "spans_scoped_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("key-spans-scoped-admin".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_spans_scoped_admin".into(),
        role_name: "spans_scoped_admin".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_b".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    // A policy on `traces` scopes media writes, so SQL masks for that role too: the HTTP
    // replies and SQL follow one rule.
    db.create_role(RoleDef {
        role_name: "traces_scoped_admin".into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some("key-traces-scoped-admin".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_traces_scoped_admin".into(),
        role_name: "traces_scoped_admin".into(),
        table_name: "traces".into(),
        filter_column: "project_id".into(),
        filter_value: "tenant_b".into(),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    create_track(
        &addr,
        "key-a",
        r#"{"track_id":"vA","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"attributes":{"project_id":"tenant_a"}}"#,
    );
    // vB lives in a trace that holds a tenant_b span, so tenant_b's roles can read it in SQL.
    let trace_b = TraceId::new_random();
    db.ingest_spans(vec![tenant_span(trace_b, "tenant_b")]).unwrap();
    create_track(
        &addr,
        "key-b",
        &format!(
            r#"{{"track_id":"vB","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"trace_id":"{}","attributes":{{"project_id":"tenant_b"}}}}"#,
            trace_b.to_hex()
        ),
    );
    let frame_a: Vec<u8> = (0..12_288).map(|i| ((i * 37 + 13) & 0xff) as u8).collect();
    append_chunk(&addr, "key-a", "vA", 0, &frame_a);
    append_chunk(&addr, "key-b", "vB", 0, &frame_a);
    // The shared store deduplicated B's chunk against A's: the stored header records it.
    let stored = db.get_media_track_meta("vB").unwrap();
    assert_eq!((stored.dedup_chunks, stored.stored_bytes_total), (1, 0));

    use json::JsonValue as J;
    let raw = J::Int(frame_a.len() as i64);

    // Direct API, tenant role and RLS-scoped admin roles (policy on `*`, on `spans` only or on
    // `traces` only): masked.
    for role in ["tenant_b", "scoped_admin", "spans_scoped_admin", "traces_scoped_admin"] {
        let res = db.query_as_role(PHYSICAL_STATS_SQL, Some(role)).unwrap();
        assert_eq!(
            res.rows,
            vec![vec![J::Null, J::Null, J::Null, raw.clone(), J::Int(0)]],
            "{role} must read NULL physical stats: {:?}",
            res.columns
        );
        // The masked value is what WHERE sees, so a filter cannot recover it.
        for probe in [
            "SELECT track_id FROM media_tracks WHERE track_id = 'vB' AND dedup_chunks = 1",
            "SELECT track_id FROM media_tracks WHERE track_id = 'vB' AND stored_bytes_total = 0",
            "SELECT track_id FROM media_tracks WHERE track_id = 'vB' AND compression_ratio > 1",
        ] {
            assert!(
                db.query_as_role(probe, Some(role)).unwrap().rows.is_empty(),
                "{role}: {probe}"
            );
        }
        let is_null = db
            .query_as_role(
                "SELECT track_id FROM media_tracks WHERE track_id = 'vB' AND dedup_chunks IS NULL",
                Some(role),
            )
            .unwrap();
        assert_eq!(is_null.rows.len(), 1, "{role}: masked column must be NULL in WHERE");
    }

    // Admin (no role) keeps the physical values.
    let admin = db.query(PHYSICAL_STATS_SQL).unwrap();
    assert_eq!(admin.rows.len(), 1);
    assert_eq!(admin.rows[0][0], J::Int(1), "admin dedup_chunks");
    assert_eq!(admin.rows[0][1], J::Int(0), "admin stored_bytes_total");
    assert_eq!(admin.rows[0][2], J::Float(frame_a.len() as f64), "admin compression_ratio");
    assert_eq!(admin.rows[0][3], raw);

    // HTTP SQL endpoint: tenant key masked, admin key physical.
    let body = format!(r#"{{"query":"{PHYSICAL_STATS_SQL}"}}"#);
    let (st, b) = http(&addr, "POST", "/api/v1/query", "key-b", &body);
    assert_eq!(st, 200, "tenant /api/v1/query: {b}");
    let reply = json::parse(&dechunk(&b)).unwrap();
    for col in ["dedup_chunks", "stored_bytes_total", "compression_ratio"] {
        assert_eq!(reply_cell(&reply, col), J::Null, "tenant HTTP {col}: {b}");
    }
    assert_eq!(reply_cell(&reply, "raw_bytes_total"), raw, "tenant HTTP raw_bytes_total: {b}");
    let (st, b) = http(&addr, "POST", "/api/v1/query", ADMIN_KEY, &body);
    assert_eq!(st, 200, "admin /api/v1/query: {b}");
    let reply = json::parse(&dechunk(&b)).unwrap();
    assert_eq!(reply_cell(&reply, "dedup_chunks"), J::Int(1), "admin HTTP: {b}");
    assert_eq!(reply_cell(&reply, "stored_bytes_total"), J::Int(0), "admin HTTP: {b}");

    // ClickHouse HTTP interface: the tenant reads null, the admin reads the stored count.
    let ch_path = "/?query=SELECT%20dedup_chunks%2C%20stored_bytes_total%20FROM%20media_tracks%20\
                   WHERE%20track_id%20%3D%20%27vB%27%20FORMAT%20JSONEachRow";
    let (st, b) = http(&addr, "GET", ch_path, "key-b", "");
    assert_eq!(st, 200, "tenant ClickHouse HTTP: {b}");
    let line = json::parse(dechunk(&b).trim()).unwrap();
    assert_eq!(line.get("dedup_chunks"), Some(&J::Null), "tenant ClickHouse HTTP: {b}");
    assert_eq!(line.get("stored_bytes_total"), Some(&J::Null), "tenant ClickHouse HTTP: {b}");
    let (st, b) = http(&addr, "GET", ch_path, ADMIN_KEY, "");
    assert_eq!(st, 200, "admin ClickHouse HTTP: {b}");
    let line = json::parse(dechunk(&b).trim()).unwrap();
    let admin_dedup = line.get("dedup_chunks").cloned().unwrap_or(J::Null);
    assert!(
        admin_dedup == J::Int(1) || admin_dedup == J::String("1".into()),
        "admin ClickHouse HTTP dedup_chunks: {b}"
    );

    // PostgreSQL wire: the tenant reads NULL (a cell of length -1), the admin the stored values.
    let mut pg_cfg = PgWireConfig::new("127.0.0.1:0");
    pg_cfg.auth_mode = PgAuthMode::Cleartext;
    let pg = spawn_pgwire_server_with_config(db.clone(), pg_cfg).unwrap();
    let pg_sql = "SELECT dedup_chunks, stored_bytes_total, compression_ratio, raw_bytes_total \
                  FROM media_tracks WHERE track_id = 'vB'";
    let tenant_rows = pg_simple_query(&pg.addr, "tenant_b", "key-b", pg_sql);
    assert_eq!(
        tenant_rows,
        vec![vec![None, None, None, Some(frame_a.len().to_string())]],
        "tenant PGwire must read NULL physical stats"
    );
    let admin_rows = pg_simple_query(&pg.addr, "default", ADMIN_KEY, pg_sql);
    assert_eq!(admin_rows.len(), 1, "admin PGwire: {admin_rows:?}");
    assert_eq!(admin_rows[0][0].as_deref(), Some("1"), "admin PGwire dedup_chunks: {admin_rows:?}");
    assert_eq!(admin_rows[0][1].as_deref(), Some("0"), "admin PGwire stored_bytes_total: {admin_rows:?}");
    pg.stop();

    // Track listing and slices return per-chunk `deduplicated` / `stored_bytes`; tenant roles
    // cannot read them at all and must use the masked SQL view.
    let (st, _) = http(&addr, "GET", "/api/v1/media/tracks", "key-b", "");
    assert_eq!(st, 403, "tenant track listing must stay forbidden");
    let (st, _) = http(
        &addr,
        "GET",
        "/api/v1/media/tracks/vB/slice?start_ms=0&end_ms=100&format=json",
        "key-b",
        "",
    );
    assert_eq!(st, 403, "tenant track slice must stay forbidden");

    // Masking never changes what is stored.
    assert_eq!(db.get_media_track_meta("vB").unwrap(), stored);

    // The masked columns are declared Nullable, so typed interfaces carry NULL rather than 0.
    let described = db.query("DESCRIBE TABLE media_tracks").unwrap();
    let type_of = |col: &str| {
        described
            .rows
            .iter()
            .find(|r| r.first() == Some(&J::String(col.into())))
            .and_then(|r| r.get(1).cloned())
            .unwrap_or_else(|| panic!("DESCRIBE media_tracks lacks {col}: {:?}", described.rows))
    };
    assert_eq!(type_of("dedup_chunks"), J::String("Nullable(UInt64)".into()));
    assert_eq!(type_of("stored_bytes_total"), J::String("Nullable(UInt64)".into()));
    assert_eq!(type_of("compression_ratio"), J::String("Nullable(Float64)".into()));
    assert_eq!(type_of("raw_bytes_total"), J::String("UInt64".into()));

    // An admin role whose media writes are scoped by row-level security (policy on `*`, on
    // `spans` only or on `traces` only) gets the same write replies as a tenant role: appending
    // A's frame to a clean track reports a first upload, and a re-POST reports zero counters.
    // The shared store still deduplicates the chunk.
    for (key, track_id) in [
        ("key-scoped-admin", "vS1"),
        ("key-spans-scoped-admin", "vS2"),
        ("key-traces-scoped-admin", "vS3"),
    ] {
        let body = format!(
            r#"{{"track_id":"{track_id}","modality":"VIDEO","codec":"rgb24","width":64,"height":64,"attributes":{{"project_id":"tenant_b"}}}}"#
        );
        create_track(&addr, key, &body);
        let reply = append_chunk(&addr, key, track_id, 0, &frame_a);
        assert_eq!(
            reply.deduplicated,
            Some(false),
            "{key}: append reply must not reveal A's frame: {reply:?}"
        );
        assert_eq!(reply.stored_bytes, Some(frame_a.len() as i64), "{key}: {reply:?}");
        assert_eq!(
            db.get_media_track_meta(track_id).unwrap().dedup_chunks,
            1,
            "{key}: the shared store deduplicates the chunk"
        );
        let (st, b) = http(&addr, "POST", "/api/v1/media/tracks", key, &body);
        assert_eq!(st, 201, "{key}: re-POST {track_id}: {b}");
        let reposted = json::parse(&b).unwrap();
        for field in ["dedup_chunks", "stored_bytes_total", "raw_bytes_total"] {
            assert_eq!(
                reposted.get(field).and_then(|v| v.as_i64()),
                Some(0),
                "{key}: re-POST reply field {field}: {b}"
            );
        }
        // The listing and slice return per-chunk `deduplicated` / `stored_bytes`: refused, as
        // for tenant roles.
        let (st, b) = http(&addr, "GET", "/api/v1/media/tracks", key, "");
        assert_eq!(st, 403, "{key}: track listing must be refused: {b}");
        let slice_path = format!("/api/v1/media/tracks/{track_id}/slice?start_ms=0&end_ms=100&format=json");
        let (st, b) = http(&addr, "GET", &slice_path, key, "");
        assert_eq!(st, 403, "{key}: track slice must be refused: {b}");
    }
    // An admin without row-level security still lists tracks.
    let (st, b) = http(&addr, "GET", "/api/v1/media/tracks", ADMIN_KEY, "");
    assert_eq!(st, 200, "admin track listing: {b}");

    // `SYNC MULTIMODAL` and `GET /api/v1/multimodal/sync/{trace_id}` summarize each media chunk.
    // The summary carries the shared store's `stored=` and `dedup=` only for callers that read
    // the physical statistics; for RLS-scoped admin roles it keeps the track's own values only.
    let trace_hex = stored.trace_id.to_hex();
    let sync_sql = format!("SYNC MULTIMODAL '{trace_hex}'");
    let sql_summary = |rows: &[Vec<J>]| -> String {
        rows.iter()
            .find(|r| r.get(3) == Some(&J::String("vB#0".into())))
            .and_then(|r| r.get(4))
            .and_then(|v| v.as_str())
            .unwrap_or_else(|| panic!("no vB#0 event in SYNC MULTIMODAL: {rows:?}"))
            .to_string()
    };
    let admin_summary = sql_summary(&db.query(&sync_sql).unwrap().rows);
    assert!(
        admin_summary.contains("stored=0B") && admin_summary.contains("dedup=true"),
        "admin SYNC MULTIMODAL keeps the physical values: {admin_summary}"
    );
    for role in ["scoped_admin", "spans_scoped_admin", "traces_scoped_admin"] {
        let summary = sql_summary(&db.query_as_role(&sync_sql, Some(role)).unwrap().rows);
        assert!(
            !summary.contains("stored=") && !summary.contains("dedup="),
            "{role}: SYNC MULTIMODAL must not reveal shared-store statistics: {summary}"
        );
        assert!(
            summary.contains(&format!("raw={}B", frame_a.len())),
            "{role}: the track's own values stay: {summary}"
        );
    }
    let sync_path = format!("/api/v1/multimodal/sync/{trace_hex}");
    let (st, b) = http(&addr, "GET", &sync_path, ADMIN_KEY, "");
    assert_eq!(st, 200, "admin multimodal sync: {b}");
    let admin_http = sync_event_summary(&json::parse(&dechunk(&b)).unwrap(), "vB#0");
    assert!(
        admin_http.contains("stored=0B") && admin_http.contains("dedup=true"),
        "admin multimodal sync keeps the physical values: {admin_http}"
    );
    for key in ["key-scoped-admin", "key-spans-scoped-admin", "key-traces-scoped-admin"] {
        let (st, b) = http(&addr, "GET", &sync_path, key, "");
        // A refusal reveals nothing either; a reply must leave the statistics out.
        if st == 403 {
            continue;
        }
        assert_eq!(st, 200, "{key}: multimodal sync: {b}");
        let summary = sync_event_summary(&json::parse(&dechunk(&b)).unwrap(), "vB#0");
        assert!(
            !summary.contains("stored=") && !summary.contains("dedup="),
            "{key}: multimodal sync must not reveal shared-store statistics: {summary}"
        );
    }

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

/// SplitMix64, so each generated sequence can be replayed from its seed.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n
    }
}

#[derive(Clone, Copy, Debug)]
enum MediaKind {
    Video,
    Pcm,
    Opaque,
}

impl MediaKind {
    fn letter(self) -> char {
        match self {
            MediaKind::Video => 'v',
            MediaKind::Pcm => 'p',
            MediaKind::Opaque => 'o',
        }
    }

    /// The create body of `track_id` for `project`, in trace `trace_hex` when given (otherwise
    /// the server picks a random trace).
    fn track_body(self, track_id: &str, project: &str, trace_hex: Option<&str>) -> String {
        let (modality, codec, extra) = match self {
            MediaKind::Video => ("VIDEO", "rgb24", r#","width":64,"height":64"#),
            MediaKind::Pcm => ("AUDIO", "pcm16", r#","sample_rate_hz":16000,"channels":1"#),
            MediaKind::Opaque => ("AUDIO", "opus", ""),
        };
        let trace = trace_hex
            .map(|hex| format!(r#","trace_id":"{hex}""#))
            .unwrap_or_default();
        format!(
            r#"{{"track_id":"{track_id}","modality":"{modality}","codec":"{codec}"{extra}{trace},"attributes":{{"project_id":"{project}"}}}}"#
        )
    }

    /// Chunk `pick` (0..4) of sequence `seq`. Both tenants draw from the same four chunks per
    /// kind, so cross-tenant repeats, own-track repeats, near-identical video frames (XOR delta)
    /// and silent audio all occur.
    fn payload(self, seq: u64, pick: u64) -> Vec<u8> {
        let base = seq * 4 + (pick % 2);
        match (self, pick) {
            (MediaKind::Video, 3) => vec![0u8; 12_288],
            (MediaKind::Video, _) => {
                let mul = 37 + base % 11;
                let mut frame: Vec<u8> =
                    (0..12_288u64).map(|i| ((i * mul + base) & 0xff) as u8).collect();
                if pick == 2 {
                    for b in frame.iter_mut().take(96) {
                        *b ^= 0x5a;
                    }
                }
                frame
            }
            (MediaKind::Pcm, 3) => vec![0u8; 3_200],
            (MediaKind::Pcm, _) => {
                let step = 97 + (base % 13) as i32;
                let nudge = i32::from(pick == 2);
                (0..1_600i32)
                    .flat_map(|i| ((((i * step) % 2_000) - 1_000 + nudge) as i16).to_le_bytes())
                    .collect()
            }
            (MediaKind::Opaque, _) => format!("opaque-packet-{base}-{pick}-").into_bytes().repeat(40),
        }
    }
}

/// Append `data` to `track` at that track's next start time in `starts`, returning the reply's
/// `deduplicated`, `stored_bytes` and `blob_hash`.
fn append_next(
    addr: &str,
    starts: &mut HashMap<String, u64>,
    key: &str,
    track: &str,
    data: &[u8],
) -> (Option<bool>, Option<i64>, Option<String>) {
    let start = starts.entry(track.to_string()).or_insert(0);
    let reply = append_chunk(addr, key, track, *start, data);
    *start += 40;
    (reply.deduplicated, reply.stored_bytes, reply.blob_hash)
}

/// The `media_tracks` columns a tenant reads about its tracks' media, without `trace_id`.
const TENANT_VIEW_SQL_COLS: &str = "track_id, modality, codec, chunk_count, total_duration_ms, \
     raw_bytes_total, stored_bytes_total, compression_ratio, dedup_chunks, silence_chunks, \
     silence_ratio, delta_chunks";

/// Non-interference over generated two-tenant upload sequences: what tenant B reads about its
/// own tracks must not depend on what tenant A uploaded. Store X receives A's and B's appends
/// interleaved; store Y receives only B's appends, in the same order. B's append replies and
/// B's `media_tracks` rows must be identical in X and Y for every sequence. Every sequence also
/// has B append a chunk A uploaded just before, and an admin, who reads the physical values,
/// sees that difference between X and Y.
#[test]
fn media_tracks_tenant_view_does_not_depend_on_other_tenants_uploads() {
    const SEQUENCES: u64 = 100;
    const RANDOM_OPS: usize = 10;
    let kinds = [MediaKind::Video, MediaKind::Pcm, MediaKind::Opaque];

    let open = |label: &str| {
        let dir = temp_dir(label);
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec![ADMIN_KEY.into()];
        let db = TrajectDb::open(cfg).unwrap();
        add_tenant_role(&db, "tenant_a", "key-a", "tenant_a");
        add_tenant_role(&db, "tenant_b", "key-b", "tenant_b");
        let srv =
            spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
        (dir, db, srv)
    };
    let (dir_x, db_x, srv_x) = open("noninterference_x");
    let (dir_y, db_y, srv_y) = open("noninterference_y");
    let (addr_x, addr_y) = (srv_x.addr.clone(), srv_y.addr.clone());
    // B's tracks live in one trace that holds the same tenant_b span in both stores, so B reads
    // them through SQL in X and in Y.
    let trace_b = TraceId::new_random();
    let span_b = tenant_span(trace_b, "tenant_b");
    db_x.ingest_spans(vec![span_b.clone()]).unwrap();
    db_y.ingest_spans(vec![span_b]).unwrap();
    let trace_b_hex = trace_b.to_hex();
    let mut next_start_x: HashMap<String, u64> = HashMap::new();
    let mut next_start_y: HashMap<String, u64> = HashMap::new();
    let mut admin_sees_difference = 0u64;

    for seq in 0..SEQUENCES {
        let seed = 0x6d65_6469_615f_7631 ^ seq;
        let mut rng = SplitMix64(seed);
        let a_track = |kind: MediaKind| format!("ta{seq:03}{}", kind.letter());
        let b_track = |kind: MediaKind, slot: u64| format!("tb{seq:03}{}{slot}", kind.letter());
        let mut b_tracks = Vec::new();
        for kind in kinds {
            create_track(&addr_x, "key-a", &kind.track_body(&a_track(kind), "tenant_a", None));
            for slot in 0..2 {
                let id = b_track(kind, slot);
                let body = kind.track_body(&id, "tenant_b", Some(&trace_b_hex));
                create_track(&addr_x, "key-b", &body);
                create_track(&addr_y, "key-b", &body);
                b_tracks.push(id);
            }
        }

        // (tenant B?, track slot, kind, chunk pick). It starts with B appending to a fresh track
        // the chunk A has just uploaded.
        let mut ops: Vec<(bool, u64, MediaKind, u64)> =
            vec![(false, 0, MediaKind::Video, 0), (true, 0, MediaKind::Video, 0)];
        for _ in 0..RANDOM_OPS {
            let is_b = rng.below(2) == 1;
            let kind = kinds[rng.below(3) as usize];
            ops.push((is_b, rng.below(2), kind, rng.below(4)));
        }

        let mut replies_x = Vec::new();
        for &(is_b, slot, kind, pick) in &ops {
            let data = kind.payload(seq, pick);
            if is_b {
                let track = b_track(kind, slot);
                replies_x.push(append_next(&addr_x, &mut next_start_x, "key-b", &track, &data));
            } else {
                append_next(&addr_x, &mut next_start_x, "key-a", &a_track(kind), &data);
            }
        }
        let mut replies_y = Vec::new();
        for &(is_b, slot, kind, pick) in &ops {
            if is_b {
                let track = b_track(kind, slot);
                let data = kind.payload(seq, pick);
                replies_y.push(append_next(&addr_y, &mut next_start_y, "key-b", &track, &data));
            }
        }
        assert_eq!(
            replies_x, replies_y,
            "seed {seed:#x}: B's append replies depend on A's uploads; ops {ops:?}"
        );

        let ids = b_tracks
            .iter()
            .map(|id| format!("'{id}'"))
            .collect::<Vec<_>>()
            .join(", ");
        let sql = format!(
            "SELECT {TENANT_VIEW_SQL_COLS} FROM media_tracks WHERE track_id IN ({ids}) ORDER BY track_id"
        );
        let view_x = db_x.query_as_role(&sql, Some("tenant_b")).unwrap().rows;
        let view_y = db_y.query_as_role(&sql, Some("tenant_b")).unwrap().rows;
        assert_eq!(view_x.len(), b_tracks.len(), "seed {seed:#x}: B must read its tracks: {view_x:?}");
        assert_eq!(
            view_x, view_y,
            "seed {seed:#x}: B's media_tracks rows depend on A's uploads; ops {ops:?}"
        );
        if db_x.query(&sql).unwrap().rows != db_y.query(&sql).unwrap().rows {
            admin_sees_difference += 1;
        }
    }
    // Control: the shared store did deduplicate B's chunks against A's, so the equal tenant
    // views above are not trivially equal.
    assert_eq!(
        admin_sees_difference, SEQUENCES,
        "the admin view must show A's uploads in B's physical stats in every sequence"
    );

    srv_x.stop();
    srv_y.stop();
    let _ = std::fs::remove_dir_all(&dir_x);
    let _ = std::fs::remove_dir_all(&dir_y);
}

/// The `summary` of the event for `entity_id` in a `GET /api/v1/multimodal/sync` reply.
fn sync_event_summary(reply: &json::JsonValue, entity_id: &str) -> String {
    reply
        .get("events")
        .and_then(|e| e.as_array())
        .and_then(|events| {
            events
                .iter()
                .find(|ev| ev.get("entity_id").and_then(|v| v.as_str()) == Some(entity_id))
        })
        .and_then(|ev| ev.get("summary"))
        .and_then(|v| v.as_str())
        .unwrap_or_else(|| panic!("no {entity_id} event in multimodal sync reply: {reply:?}"))
        .to_string()
}

/// One simple-protocol query over PostgreSQL wire with cleartext password authentication.
/// Returns the text cells of every DataRow, `None` for NULL.
fn pg_simple_query(addr: &str, user: &str, password: &str, sql: &str) -> Vec<Vec<Option<String>>> {
    fn read_msg(s: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 5];
        s.read_exact(&mut hdr).unwrap();
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        let mut payload = vec![0u8; len.saturating_sub(4)];
        s.read_exact(&mut payload).unwrap();
        (hdr[0], payload)
    }
    fn write_msg(s: &mut TcpStream, tag: u8, body: &[u8]) {
        let mut msg = vec![tag];
        msg.extend_from_slice(&((4 + body.len()) as u32).to_be_bytes());
        msg.extend_from_slice(body);
        s.write_all(&msg).unwrap();
    }

    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut params = Vec::new();
    for (k, v) in [("user", user), ("database", "default")] {
        params.extend_from_slice(k.as_bytes());
        params.push(0);
        params.extend_from_slice(v.as_bytes());
        params.push(0);
    }
    params.push(0);
    let mut startup = Vec::new();
    startup.extend_from_slice(&((8 + params.len()) as u32).to_be_bytes());
    startup.extend_from_slice(&196_608u32.to_be_bytes());
    startup.extend_from_slice(&params);
    s.write_all(&startup).unwrap();
    loop {
        let (tag, payload) = read_msg(&mut s);
        match tag {
            b'R' if payload.starts_with(&3u32.to_be_bytes()) => {
                let mut pw = password.as_bytes().to_vec();
                pw.push(0);
                write_msg(&mut s, b'p', &pw);
            }
            b'E' => panic!("PGwire login as {user} failed: {}", String::from_utf8_lossy(&payload)),
            b'Z' => break,
            _ => {}
        }
    }

    let mut query = sql.as_bytes().to_vec();
    query.push(0);
    write_msg(&mut s, b'Q', &query);
    let mut rows = Vec::new();
    loop {
        let (tag, payload) = read_msg(&mut s);
        match tag {
            b'D' => {
                let ncols = u16::from_be_bytes([payload[0], payload[1]]) as usize;
                let mut pos = 2;
                let mut row = Vec::with_capacity(ncols);
                for _ in 0..ncols {
                    let len = i32::from_be_bytes([
                        payload[pos],
                        payload[pos + 1],
                        payload[pos + 2],
                        payload[pos + 3],
                    ]);
                    pos += 4;
                    if len < 0 {
                        row.push(None);
                    } else {
                        let end = pos + len as usize;
                        row.push(Some(String::from_utf8_lossy(&payload[pos..end]).into_owned()));
                        pos = end;
                    }
                }
                rows.push(row);
            }
            b'E' => panic!("PGwire query as {user} failed: {}", String::from_utf8_lossy(&payload)),
            b'Z' => break,
            _ => {}
        }
    }
    rows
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
fn metadata_repost_keeps_appended_state() {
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
fn metadata_edits_preserve_concurrent_appends() {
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
fn repost_keeps_recorded_frames_and_counters_after_restart() {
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
