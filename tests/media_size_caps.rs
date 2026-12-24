//! `/api/v1/media` POST must enforce the 32 MiB decoded upload cap on both
//! `data_text` and `data_base64`, `/api/v1/media/{hash}` GET must enforce the 64 MiB
//! read cap before allocating, and the HTTP transport 413 message must report 96 MiB.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::Duration;

use trajectdb::codec::base64::base64_encode;
use trajectdb::codec::json;
use trajectdb::multimodal::MediaAsset;
use trajectdb::server::http::{spawn_server_with_config, HttpServerConfig};
use trajectdb::{DbConfig, SpanId, TrajectDb};

const ADMIN_KEY: &str = "admin-master-key";
const MIB_32: usize = 32 * 1024 * 1024;
const MIB_65: usize = 65 * 1024 * 1024;

fn temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra160_{label}_{}_{}",
        std::process::id(),
        SpanId::new_random().to_hex()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

fn http_raw(addr: &str, method: &str, path: &str, body: &[u8]) -> (u16, String) {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(60))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(60))).unwrap();
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\n\
         X-Api-Key: {ADMIN_KEY}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    s.write_all(head.as_bytes()).unwrap();
    s.write_all(body).unwrap();
    s.flush().unwrap();
    let mut raw = Vec::new();
    s.read_to_end(&mut raw).unwrap();
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let h = String::from_utf8_lossy(&raw[..split]).to_string();
    let status = h
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, String::from_utf8_lossy(&raw[split + 4..]).to_string())
}

#[test]
fn media_upload_read_and_transport_caps() {
    let dir = temp_dir("caps");
    let mut cfg = DbConfig::new(&dir);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    let db = TrajectDb::open(cfg).unwrap();
    let srv = spawn_server_with_config(db.clone(), HttpServerConfig::new("127.0.0.1:0")).unwrap();
    let addr = srv.addr.clone();

    // 1. POST /api/v1/media with 32 MiB + 1 via data_text -> 413.
    {
        let mut body = Vec::with_capacity(MIB_32 + 32);
        body.extend_from_slice(br#"{"data_text":""#);
        body.resize(body.len() + MIB_32 + 1, b'a');
        body.extend_from_slice(br#""}"#);
        let (st, resp) = http_raw(&addr, "POST", "/api/v1/media", &body);
        assert_eq!(st, 413, "32 MiB + 1 data_text must return 413: {resp}");
    }

    // 2. POST /api/v1/media with 32 MiB + 1 via data_base64 -> 413.
    {
        let over = vec![b'b'; MIB_32 + 1];
        let b64 = base64_encode(&over);
        drop(over);
        let body = format!(r#"{{"data_base64":"{b64}"}}"#);
        drop(b64);
        let (st, resp) = http_raw(&addr, "POST", "/api/v1/media", body.as_bytes());
        assert_eq!(st, 413, "32 MiB + 1 data_base64 must return 413: {resp}");
    }

    // 3. Positive control: POST /api/v1/media with exact 32 MiB via data_text -> 201.
    {
        let mut body = Vec::with_capacity(MIB_32 + 32);
        body.extend_from_slice(br#"{"data_text":""#);
        body.resize(body.len() + MIB_32, b'c');
        body.extend_from_slice(br#""}"#);
        let (st, resp) = http_raw(&addr, "POST", "/api/v1/media", &body);
        assert_eq!(st, 201, "exact 32 MiB data_text must return 201: {resp}");
    }

    // 4. Seed a 65 MiB media blob via TrajectDb::put_media_blob; GET /api/v1/media/{hash} -> 413.
    {
        let big = vec![b'd'; MIB_65];
        let asset = MediaAsset::from_json(
            &json::parse(r#"{"user_id":"u1","modality":"other","mime_type":"application/octet-stream"}"#).unwrap(),
        )
        .unwrap();
        let saved = db.put_media_blob(&big, asset).unwrap();
        drop(big);
        let path = format!("/api/v1/media/{}", saved.blob_hash.to_hex());
        let (st, resp) = http_raw(&addr, "GET", &path, &[]);
        assert_eq!(st, 413, "65 MiB GET /api/v1/media/{{hash}} must return 413: {resp}");
    }

    // 5. Request with Content-Length > 96 MiB returns 413 mentioning "96 MiB".
    {
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let cl = 100 * 1024 * 1024;
        let req = format!(
            "POST /api/v1/media HTTP/1.1\r\nHost: localhost\r\nX-Api-Key: {ADMIN_KEY}\r\n\
             Content-Length: {cl}\r\nConnection: close\r\n\r\n"
        );
        s.write_all(req.as_bytes()).unwrap();
        s.flush().unwrap();
        let mut raw = Vec::new();
        let _ = s.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        assert!(
            text.starts_with("HTTP/1.1 413"),
            "100 MiB Content-Length must return 413: {text}"
        );
        assert!(
            text.contains("96 MiB"),
            "413 message must mention 96 MiB: {text}"
        );
    }

    srv.stop();
    let _ = std::fs::remove_dir_all(&dir);
}
