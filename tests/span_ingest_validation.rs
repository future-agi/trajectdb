//! Exercise the shipping CLI with curl. This test also runs against pre-fix binaries.
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};
use trajectdb::{Span, SpanId};

struct Server {
    child: Child,
    dir: PathBuf,
    url: String,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

static START_LOCK: Mutex<()> = Mutex::new(());

fn http_ready(addr: SocketAddr) -> bool {
    let Ok(mut stream) = TcpStream::connect(addr) else {
        return false;
    };
    // Reject Linux ephemeral-port TCP simultaneous self-connect (local == peer).
    if stream.local_addr().ok() == stream.peer_addr().ok() {
        return false;
    }
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let _ = stream.set_write_timeout(Some(Duration::from_millis(500)));
    if stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut buf = [0u8; 32];
    matches!(stream.read(&mut buf), Ok(n) if buf[..n].starts_with(b"HTTP/1.1 200"))
}

impl Server {
    fn start() -> Self {
        let _guard = START_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        for attempt in 0..5 {
            let addr = TcpListener::bind("127.0.0.1:0")
                .unwrap()
                .local_addr()
                .unwrap();
            let dir =
                std::env::temp_dir().join(format!("tdb-ingest-{}", SpanId::new_random().to_hex()));
            let child = Command::new(env!("CARGO_BIN_EXE_trajectdb"))
                .args([
                    "serve",
                    "--workers",
                    "2",
                    "--bind",
                    &addr.to_string(),
                    "--data",
                ])
                .arg(&dir)
                .stdout(Stdio::null())
                .spawn()
                .unwrap();
            let mut server = Self {
                child,
                dir,
                url: format!("http://{addr}"),
            };
            let deadline = Instant::now() + Duration::from_secs(45);
            loop {
                if server.child.try_wait().unwrap().is_some() {
                    break;
                }
                if http_ready(addr) {
                    if server.child.try_wait().unwrap().is_none() {
                        return server;
                    }
                    break;
                }
                assert!(Instant::now() < deadline, "server failed to start");
                std::thread::sleep(Duration::from_millis(30));
            }
            assert!(attempt < 4, "server exited during startup");
        }
        unreachable!()
    }

    fn post(&self, path: &str, payload: &str) -> (u16, String) {
        let response = Command::new("curl")
            .args([
                "-q",
                "--noproxy",
                "*",
                "-sS",
                "--max-time",
                "15",
                "-w",
                "\n%{http_code}",
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                payload,
            ])
            .arg(format!("{}{path}", self.url))
            .output()
            .expect("curl is required for the HTTP ingest tests");
        assert!(response.status.success(), "{response:?}");
        let text = String::from_utf8(response.stdout).unwrap();
        let (body, status) = text.rsplit_once('\n').unwrap();
        (status.parse().unwrap(), body.to_string())
    }

    fn query(&self, sql: &str) -> Vec<JsonValue> {
        let (status, body) = self.post("/api/v1/query", &format!(r#"{{"query":"{sql}"}}"#));
        assert_eq!(status, 200, "{body}");
        json::parse(&body)
            .unwrap()
            .get("rows")
            .unwrap()
            .as_array()
            .unwrap()
            .to_vec()
    }
}

const SPANS: &str = "/api/v1/spans";
const CH: &str = "/?query=INSERT%20INTO%20spans%20FORMAT%20JSONEachRow";

#[test]
fn tra138_invalid_times_are_named_and_rejected() {
    let server = Server::start();
    for path in [SPANS, CH] {
        for (field, fields) in [
            (
                "start_time",
                r#""start_time":"1969-12-31T23:59:59Z","end_time":"2024-01-15T10:30:01Z""#,
            ),
            ("start_time", r#""start_time":"2024/01/15 10:30:00""#),
            ("start_time", r#""start_time":"not-a-date""#),
            ("start_time", r#""start_time":"1970-01-01T00:00:00Z""#),
            ("start_time", r#""start_time":"19700101T000000Z""#),
            ("start_time", r#""start_ns":1,"start_time":"bad""#),
            ("start_time_unix_nano", r#""start_time_unix_nano":false"#),
            ("timestamp", r#""timestamp":-1"#),
            (
                "end_time",
                r#""start_ns":1,"end_time":"bad","latency_ms":100"#,
            ),
            ("end_time_unix_nano", r#""end_time_unix_nano":{}"#),
            ("start_ns", r#""start_ns":"bad""#),
            ("end_ns", r#""end_ns":1e40"#),
        ] {
            let row = format!(r#"{{"span_id":"00f067aa0ba902b1",{fields}}}"#);
            let payload = if path == SPANS {
                format!("[{row}]")
            } else {
                row
            };
            let (status, body) = server.post(path, &payload);
            assert_eq!(status, 400, "{path} {payload} -> {body}");
            assert!(body.contains(field), "{path} {payload} -> {body}");
        }
    }
    assert!(server.query("SELECT span_id FROM spans").is_empty());
}

#[test]
fn tra138_exact_time_and_omitted_time_controls() {
    let server = Server::start();
    let before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    for (path, status) in [(SPANS, 201), (CH, 200)] {
        for fields in [
            r#""name":"basic","start_time":"20240115T103000Z","end_time":"2024-01-15T10:30:01Z""#,
            r#""name":"extended","start_time":null,"timestamp":"2024-01-15T16:00:00+05:30","end_time":null,"duration_ms":1000"#,
            r#""name":"omitted""#,
        ] {
            let (code, body) = server.post(path, &format!("{{{fields}}}"));
            assert_eq!(code, status, "{path} {fields} -> {body}");
        }
    }
    let after = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64;
    let rows = server.query("SELECT name, start_ns, end_ns FROM spans ORDER BY name");
    assert_eq!(rows.len(), 6, "{rows:?}");
    for row in &rows {
        let start = row.get("start_ns").unwrap().as_u64().unwrap();
        if row.get("name").unwrap().as_str() == Some("omitted") {
            assert!((before..=after).contains(&start), "{row:?}");
            assert_eq!(
                row.get("end_ns"),
                Some(&JsonValue::Null),
                "span ingested without end time or duration must expose NULL end_ns: {row:?}"
            );
        } else {
            let end = row.get("end_ns").unwrap().as_u64().unwrap();
            assert_eq!(start, 1_705_314_600_000_000_000, "{row:?}");
            assert_eq!(end, start + 1_000_000_000, "{row:?}");
        }
    }
}

#[test]
fn tra138_lower_priority_aliases_and_nulls() {
    let row = json::parse(r#"{"start_ns":7,"end_ns":9,"timestamp":"bad"}"#).unwrap();
    assert!(
        Span::from_json(&row)
            .unwrap_err()
            .to_string()
            .contains("timestamp")
    );
    let row = json::parse(r#"{"start_ns":7,"end_ns":9,"timestamp":null}"#).unwrap();
    let span = Span::from_json(&row).unwrap();
    assert_eq!((span.start_ns, span.end_ns), (7, 9));
    let row =
        json::parse(r#"{"start_ns":0,"start_time_unix_nano":"1","end_time_unix_nano":9}"#).unwrap();
    let span = Span::from_json(&row).unwrap();
    assert_eq!((span.start_ns, span.end_ns), (1, 9));
}

const BAD_EMBEDDINGS: &[(&str, &str)] = &[
    ("[0.5,null,0.25,0.125]", "embedding[1]"),
    ("[null,null,null,null]", "embedding[0]"),
    ("[0.5,true,0.25,0.125]", "embedding[1]"),
    ("[0.5,[0.75],0.25,0.125]", "embedding[1]"),
    ("[0.5,{},0.25,0.125]", "embedding[1]"),
    (r#"[0.5,"NaN",0.25,0.125]"#, "embedding[1]"),
    (r#"[0.5,"inf",0.25,0.125]"#, "embedding[1]"),
    (r#"[0.5,"0.75",0.25,0.125]"#, "embedding[1]"),
    ("[0.5,1e40,0.25,0.125]", "embedding[1]"),
    ("[]", "embedding"),
    ("false", "embedding"),
];
const GOOD: &str = r#"{"trace_id":"0123456789abcdef0123456789abcdef","span_id":"00000000000000a2","name":"good","embedding":[0.5,0.75,0.25,0.125]}"#;

#[test]
fn tra240_embedding_parser_preserves_positions_or_fails() {
    for &(array, field) in BAD_EMBEDDINGS {
        let row = json::parse(&format!(r#"{{"embedding":{array}}}"#)).unwrap();
        let err = Span::from_json(&row).unwrap_err().to_string();
        assert!(err.contains(field), "{row:?} -> {err}");
    }
    let span = Span::from_json(&json::parse(GOOD).unwrap()).unwrap();
    assert_eq!(span.embedding, Some(vec![0.5, 0.75, 0.25, 0.125]));
    assert_eq!(
        Span::from_json(&json::parse("{}").unwrap())
            .unwrap()
            .embedding,
        None
    );
}

#[test]
fn tra240_invalid_embedding_rejects_whole_batch() {
    let server = Server::start();
    for &(array, field) in BAD_EMBEDDINGS {
        let row = format!(
            r#"{{"trace_id":"0123456789abcdef0123456789abcdef","span_id":"00000000000000a1","name":"bad","embedding":{array}}}"#
        );
        for (path, payload) in [
            (SPANS, format!("[{row},{GOOD}]")),
            (
                "/api/v1/spans/batch",
                format!(r#"{{"spans":[{GOOD},{row}]}}"#),
            ),
            (CH, row),
        ] {
            let (status, body) = server.post(path, &payload);
            assert_eq!(status, 400, "{path} {payload} -> {body}");
            assert!(body.contains(field), "{path} {payload} -> {body}");
        }
    }
    assert_eq!(
        server.query("SELECT count() AS n FROM spans")[0]
            .get("n")
            .unwrap()
            .as_u64(),
        Some(0)
    );
}

#[test]
fn tra240_valid_embedding_round_trip_and_vector_search() {
    let server = Server::start();
    assert_eq!(server.post(SPANS, GOOD).0, 201);
    let rows = server.query("SELECT span_id, embedding FROM spans ORDER BY span_id");
    assert_eq!(rows.len(), 1);
    assert_eq!(
        rows[0].get("embedding"),
        json::parse(GOOD).unwrap().get("embedding")
    );
    let rows = server.query("SELECT span_id, COSINE_DISTANCE(embedding,[0.5,0.75,0.25,0.125]) AS d FROM spans ORDER BY d ASC LIMIT 10");
    assert_eq!(
        rows[0].get("span_id").unwrap().as_str(),
        Some("00000000000000a2")
    );
    assert_eq!(rows[0].get("d").unwrap().as_f64(), Some(0.0));
    assert_eq!(server.post(SPANS, r#"{"name":"omitted"}"#).0, 201);
}

#[test]
fn tra240_media_embedding_validation() {
    let server = Server::start();
    let (status, body) = server.post("/api/v1/media/tracks", r#"{"track_id":"track","modality":"audio","codec":"pcm_s16le","sample_rate_hz":16000,"channels":1}"#);
    assert_eq!(status, 201, "{body}");
    let turns = "/api/v1/voice/turns";
    let (status, body) = server.post(turns, r#"{"turn_id":"t1","embedding":[0,null]}"#);
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("embedding[1]"), "{body}");
    let (status, body) = server.post(turns, r#"{"turn_id":"t1","embedding":[0,1]}"#);
    assert_eq!(status, 201, "{body}");
    let path = "/api/v1/media/tracks/track/chunks";
    let chunk = |array: &str| {
        format!(r#"{{"start_ms":0,"end_ms":1,"data_b64":"AQIDBA==","embedding":{array}}}"#)
    };
    for &(array, field) in BAD_EMBEDDINGS {
        let (status, body) = server.post(path, &chunk(array));
        assert_eq!(status, 400, "{array} -> {body}");
        assert!(body.contains(field), "{array} -> {body}");
    }
    let (status, body) = server.post(path, &chunk("[0,1]"));
    assert_eq!(status, 201, "{body}");
}
