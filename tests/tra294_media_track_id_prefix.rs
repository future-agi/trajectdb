//! TRA-294: media track ids that are a prefix of another id plus `:` (e.g. `call-7` and
//! `call-7:agent`) must keep separate chunk lists, `chunk_count`, and deletes; ids containing
//! `:`, `/`, `+`, or spaces must round-trip through percent-encoded HTTP paths.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::json;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::multimodal::MediaTrack;
use trajectdb::security::RoleDef;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{DbConfig, SpanId, TrajectDb};

const ADMIN_KEY: &str = "admin-master-key";

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra294_{label}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn open(dir: &PathBuf) -> TrajectDb {
    let mut cfg = DbConfig::new(dir);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    TrajectDb::open(cfg).expect("open db")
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

fn create_track(addr: &str, track_id: &str, trace_hex: &str, user: &str) {
    let body = format!(
        r#"{{"track_id":"{track_id}","trace_id":"{trace_hex}","user_id":"{user}","modality":"AUDIO","codec":"opus"}}"#
    );
    let (st, b) = http(addr, "POST", "/api/v1/media/tracks", ADMIN_KEY, &body);
    assert_eq!(st, 201, "create track {track_id}: {b}");
}

fn append(addr: &str, enc_path_id: &str, data_b64: &str) -> (u16, String) {
    let body = format!(r#"{{"start_ms":0,"end_ms":1000,"data_b64":"{data_b64}"}}"#);
    http(
        addr,
        "POST",
        &format!("/api/v1/media/tracks/{enc_path_id}/chunks"),
        ADMIN_KEY,
        &body,
    )
}

/// (chunk_index, data_b64) pairs returned by the JSON slice.
fn slice(addr: &str, enc_path_id: &str) -> Vec<(i64, String)> {
    let (st, b) = http(
        addr,
        "GET",
        &format!("/api/v1/media/tracks/{enc_path_id}/slice?start_ms=0&end_ms=1000&format=json"),
        ADMIN_KEY,
        "",
    );
    assert_eq!(st, 200, "slice {enc_path_id}: {b}");
    let v = json::parse(&b).unwrap();
    let chunks = v.get("chunks").and_then(|c| c.as_array()).expect("chunks array");
    chunks
        .iter()
        .map(|c| {
            (
                c.get("meta")
                    .and_then(|m| m.get("chunk_index"))
                    .and_then(|x| x.as_i64())
                    .unwrap_or(-1),
                c.get("data_b64")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string(),
            )
        })
        .collect()
}

fn chunk_counts(db: &TrajectDb) -> Vec<(String, i64)> {
    let r = db
        .query("SELECT track_id, chunk_count FROM media_tracks ORDER BY track_id")
        .unwrap();
    r.rows
        .iter()
        .map(|row| {
            (
                row[0].as_str().unwrap().to_string(),
                row[1].as_i64().unwrap(),
            )
        })
        .collect()
}

const XXXX: &str = "WFhYWA==";
const YYYY: &str = "WVlZWQ==";

struct Server {
    srv: trajectdb::server::http::ServerHandle,
    addr: String,
}

impl Server {
    fn stop(self) {
        self.srv.stop();
    }
}

fn serve(db: &TrajectDb) -> Server {
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();
    Server { srv, addr }
}

fn assert_isolated(addr: &str, db: &TrajectDb, ctx: &str) {
    assert_eq!(
        slice(addr, "call-7"),
        vec![(0, XXXX.to_string())],
        "call-7 slice {ctx}"
    );
    assert_eq!(
        slice(addr, "call-7:agent"),
        vec![(0, YYYY.to_string())],
        "call-7:agent slice {ctx}"
    );
    assert_eq!(
        chunk_counts(db),
        vec![("call-7".to_string(), 1), ("call-7:agent".to_string(), 1)],
        "chunk_count {ctx}"
    );
}

fn seed_colliding(dir: &PathBuf) -> (String, String) {
    let db = open(dir);
    let srv = serve(&db);
    let t_alice = "0000000000000000000000000000a001";
    let t_bob = "0000000000000000000000000000b001";
    create_track(&srv.addr, "call-7", t_alice, "alice");
    create_track(&srv.addr, "call-7:agent", t_bob, "bob");
    assert_eq!(append(&srv.addr, "call-7", XXXX).0, 201);
    assert_eq!(append(&srv.addr, "call-7:agent", YYYY).0, 201);
    assert_isolated(&srv.addr, &db, "before reopen");
    srv.stop();
    drop(db);
    (t_alice.into(), t_bob.into())
}

#[test]
fn tra294_prefix_ids_keep_separate_chunks_across_reopen() {
    let dir = temp_dir("isolate");
    seed_colliding(&dir);

    // Reopen from WAL replay only.
    let db = open(&dir);
    let srv = serve(&db);
    assert_isolated(&srv.addr, &db, "after WAL-replay reopen");
    // Next index after a cold open must not be shifted by the longer id's chunk.
    let (st, b) = append(&srv.addr, "call-7", XXXX);
    assert_eq!(st, 201, "{b}");
    let v = json::parse(&b).unwrap();
    assert_eq!(v.get("chunk_index").and_then(|x| x.as_i64()), Some(1));
    db.flush().unwrap();
    srv.stop();
    drop(db);

    // Reopen from flushed SSTs.
    let db = open(&dir);
    let srv = serve(&db);
    assert_eq!(slice(&srv.addr, "call-7:agent"), vec![(0, YYYY.to_string())]);
    assert_eq!(slice(&srv.addr, "call-7").len(), 2);
    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

fn delete_leaves_other_track(purge_trace: bool) {
    let dir = temp_dir(if purge_trace { "purge" } else { "deluser" });
    let (t_alice, _) = seed_colliding(&dir);
    let db = open(&dir);
    if purge_trace {
        db.query(&format!("PURGE TRACE '{t_alice}'")).unwrap();
    } else {
        db.query("DELETE USER 'alice'").unwrap();
    }
    let check = |db: &TrajectDb, ctx: &str| {
        let srv = serve(db);
        assert_eq!(
            slice(&srv.addr, "call-7:agent"),
            vec![(0, YYYY.to_string())],
            "bob's chunk must survive {ctx}"
        );
        let counts = chunk_counts(db);
        assert!(
            counts.contains(&("call-7:agent".to_string(), 1)),
            "{ctx}: {counts:?}"
        );
        assert!(
            !counts.iter().any(|(t, _)| t == "call-7"),
            "call-7 must be deleted {ctx}: {counts:?}"
        );
        srv.stop();
    };
    check(&db, "right after delete");
    drop(db);
    let db = open(&dir);
    check(&db, "after reopen (WAL replay)");
    db.flush().unwrap();
    drop(db);
    let db = open(&dir);
    check(&db, "after reopen (SST)");
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tra294_delete_user_keeps_prefix_extended_track() {
    delete_leaves_other_track(false);
}

#[test]
fn tra294_purge_trace_keeps_prefix_extended_track() {
    delete_leaves_other_track(true);
}

#[test]
fn tra294_percent_encoded_track_ids_round_trip() {
    let dir = temp_dir("pct");
    let db = open(&dir);
    let srv = serve(&db);
    let a = &srv.addr;
    let trace = "0000000000000000000000000000c001";
    for (id, enc) in [
        ("room:1", "room%3A1"),
        ("cam/1", "cam%2F1"),
        ("a+b", "a%2Bb"),
        ("my room", "my%20room"),
    ] {
        create_track(a, id, trace, "carol");
        let (st, b) = append(a, enc, XXXX);
        assert_eq!(st, 201, "append {id}: {b}");
        assert_eq!(slice(a, enc), vec![(0, XXXX.to_string())], "slice {id}");
    }
    // Literal ':' and the percent-encoded form address the same track.
    let (st, _) = append(a, "room:1", YYYY);
    assert_eq!(st, 201);
    assert_eq!(slice(a, "room%3A1").len(), 2);
    // A literal '+' in a path is not a space.
    assert_eq!(slice(a, "a+b").len(), 1);

    let r = db
        .query("SELECT track_id FROM media_tracks ORDER BY track_id")
        .unwrap();
    let ids: Vec<String> = r
        .rows
        .iter()
        .map(|row| row[0].as_str().unwrap().to_string())
        .collect();
    assert_eq!(ids, vec!["a+b", "cam/1", "my room", "room:1"]);
    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tra294_plain_ids_and_access_controls_unchanged() {
    let dir = temp_dir("ctl");
    let db = open(&dir);
    db.create_role(RoleDef {
        role_name: "reader".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: ["*".to_string()].into_iter().collect(),
        api_key: Some("reader-key".into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    let srv = serve(&db);
    let a = &srv.addr;
    let trace = "0000000000000000000000000000d001";
    create_track(a, "t1", trace, "u1");
    create_track(a, "t2", trace, "u2");
    assert_eq!(append(a, "t1", XXXX).0, 201);
    assert_eq!(append(a, "t2", YYYY).0, 201);
    assert_eq!(slice(a, "t1"), vec![(0, XXXX.to_string())]);
    assert_eq!(slice(a, "t2"), vec![(0, YYYY.to_string())]);
    // Reader role: no write, no slice.
    let body = format!(r#"{{"start_ms":0,"end_ms":1000,"data_b64":"{XXXX}"}}"#);
    assert_eq!(
        http(a, "POST", "/api/v1/media/tracks/t1/chunks", "reader-key", &body).0,
        403
    );
    assert_eq!(
        http(
            a,
            "GET",
            "/api/v1/media/tracks/t1/slice?start_ms=0&end_ms=1000&format=json",
            "reader-key",
            ""
        )
        .0,
        403
    );
    db.query("DELETE USER 'u1'").unwrap();
    assert_eq!(slice(a, "t2"), vec![(0, YYYY.to_string())]);
    let counts = chunk_counts(&db);
    assert_eq!(counts, vec![("t2".to_string(), 1)]);
    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}

fn track_at(track_id: &str, user: &str, start_ns: u64) -> MediaTrack {
    let v = json::parse(&format!(
        r#"{{"track_id":"{track_id}","trace_id":"0000000000000000000000000000e001","user_id":"{user}","modality":"AUDIO","codec":"opus","start_ns":{start_ns}}}"#
    ))
    .unwrap();
    MediaTrack::from_json(&v).unwrap()
}

/// A track row whose LSM version is above its event-time `start_ns` (as written by a build that
/// versioned media rows by wall clock, or by a snapshot import) must keep advancing on append.
#[test]
fn tra294_append_advances_track_row_with_higher_version() {
    let src_dir = temp_dir("upg_src");
    let dst_dir = temp_dir("upg_dst");
    let snapshot = {
        let db = open(&src_dir);
        db.create_media_track(track_at("up-1", "u1", 1_000)).unwrap();
        db.append_media_chunk("up-1", 0, 1000, b"XXXX", None, None)
            .unwrap();
        db.export_keyed_tables_json().unwrap().expect("keyed tables snapshot")
    };
    // Import stamps the import wall clock and flushes, leaving an SST row far above start_ns.
    let db = open(&dst_dir);
    db.import_keyed_tables_json(&snapshot).unwrap();
    let c = db
        .append_media_chunk("up-1", 1000, 2000, b"YYYY", None, None)
        .unwrap();
    assert_eq!(c.chunk_index, 1);
    let check = |db: &TrajectDb, raw: u64, dur: u64, chunks: usize, ctx: &str| {
        let t = db.get_media_track("up-1").unwrap();
        assert_eq!(t.raw_bytes_total, raw, "raw_bytes_total {ctx}");
        assert_eq!(t.total_duration_ms, dur, "total_duration_ms {ctx}");
        assert_eq!(t.chunks.len(), chunks, "chunks {ctx}");
    };
    check(&db, 8, 2000, 2, "after append");
    drop(db);
    let db = open(&dst_dir);
    check(&db, 8, 2000, 2, "after reopen");
    db.append_media_chunk("up-1", 2000, 3000, b"ZZZZ", None, None)
        .unwrap();
    check(&db, 12, 3000, 3, "after a further append");
    drop(db);
    let _ = std::fs::remove_dir_all(&src_dir);
    let _ = std::fs::remove_dir_all(&dst_dir);
}

/// A purged track id re-created with an OLDER explicit `start_ns` must come back. Media rows are
/// versioned by `max(wall clock, start_ns)`, so the new row beats the purge tombstone; with
/// event-time versions (`start_ns` alone) the re-create and its chunk would be silently dropped.
#[test]
fn tra294_purged_track_recreated_with_older_start_ns_is_visible() {
    let dir = temp_dir("recreate");
    let db = open(&dir);
    db.create_media_track(track_at("re-1", "u1", 2_000_000_000))
        .unwrap();
    db.append_media_chunk("re-1", 0, 1000, b"XXXX", None, None)
        .unwrap();
    db.query("DELETE USER 'u1'").unwrap();
    assert!(
        db.get_media_track_meta("re-1").is_err(),
        "DELETE USER must remove the original track"
    );
    std::thread::sleep(Duration::from_millis(2));

    db.create_media_track(track_at("re-1", "u1", 1_000)).unwrap();
    let c = db
        .append_media_chunk("re-1", 0, 1000, b"ZZZZ", None, None)
        .unwrap();
    assert_eq!(c.chunk_index, 0, "the purged chunk must not shift the index");

    let check = |db: &TrajectDb, ctx: &str| {
        let t = db
            .get_media_track("re-1")
            .unwrap_or_else(|e| panic!("re-created track missing {ctx}: {e}"));
        assert_eq!(t.start_ns, 1_000, "start_ns {ctx}");
        assert_eq!(t.user_id, "u1", "user_id {ctx}");
        assert_eq!(t.chunks.len(), 1, "chunks {ctx}");
        assert_eq!(t.raw_bytes_total, 4, "raw_bytes_total {ctx}");
        let (_, sliced) = db.slice_media_track_raw("re-1", 0, 1000).unwrap();
        let data: Vec<Vec<u8>> = sliced.into_iter().map(|(_, bytes)| bytes).collect();
        assert_eq!(data, vec![b"ZZZZ".to_vec()], "slice {ctx}");
        assert_eq!(
            chunk_counts(db),
            vec![("re-1".to_string(), 1)],
            "chunk_count {ctx}"
        );
    };
    check(&db, "live");
    drop(db);
    let db = open(&dir);
    check(&db, "after reopen (WAL replay)");
    db.flush().unwrap();
    drop(db);
    let db = open(&dir);
    check(&db, "after reopen (SST)");
    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
