use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use trajectdb::crypto::tls::{MaybeTlsStream, TlsClientConfig, TlsServerConfig};
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::server::grpc::{spawn_grpc_server, GrpcServerConfig};

const H2_PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_CONTINUATION: u8 = 0x9;
const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;

struct TempDir(PathBuf);
impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "trajectdb_tra50_{tag}_{}_{}",
            std::process::id(),
            nanos
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn h2_write_frame<W: Write>(
    s: &mut W,
    ftype: u8,
    flags: u8,
    sid: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((sid >> 24) & 0x7f) as u8,
        ((sid >> 16) & 0xff) as u8,
        ((sid >> 8) & 0xff) as u8,
        (sid & 0xff) as u8,
    ];
    s.write_all(&hdr)?;
    if !payload.is_empty() {
        s.write_all(payload)?;
    }
    Ok(())
}

type H2Frame = (u8, u8, u32, Vec<u8>);

fn h2_read_frame<R: Read>(s: &mut R) -> std::io::Result<Option<H2Frame>> {
    let mut hdr = [0u8; 9];
    match s.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    }
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let ftype = hdr[3];
    let flags = hdr[4];
    let sid = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    let mut payload = vec![0u8; len];
    if len > 0 {
        s.read_exact(&mut payload)?;
    }
    Ok(Some((ftype, flags, sid, payload)))
}

fn hpack_encode_int(out: &mut Vec<u8>, prefix_bits: u8, mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(mask | (val as u8));
    } else {
        out.push(mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn hpack_encode_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00); // Literal Header Field without Indexing - New Name
    hpack_encode_int(out, 7, 0x00, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_encode_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn build_grpc_headers(path: &str, auth_bearer: Option<&str>) -> Vec<u8> {
    let mut blk = Vec::new();
    hpack_encode_literal(&mut blk, ":method", "POST");
    hpack_encode_literal(&mut blk, ":scheme", "http");
    hpack_encode_literal(&mut blk, ":path", path);
    hpack_encode_literal(&mut blk, ":authority", "127.0.0.1");
    hpack_encode_literal(&mut blk, "content-type", "application/grpc");
    hpack_encode_literal(&mut blk, "te", "trailers");
    if let Some(tok) = auth_bearer {
        hpack_encode_literal(&mut blk, "authorization", &format!("Bearer {tok}"));
    }
    blk
}

fn decode_simple_headers(blk: &[u8], out: &mut HashMap<String, String>) {
    let mut i = 0usize;
    while i < blk.len() {
        let b = blk[i];
        if (b & 0x80) != 0 {
            // Indexed header field
            let idx = (b & 0x7f) as usize;
            i += 1;
            if idx == 8 {
                out.insert(":status".into(), "200".into());
            }
            continue;
        }
        let prefix = if (b & 0xc0) == 0x40 { 6 } else { 4 };
        let max_p = (1usize << prefix) - 1;
        let mut idx = (b as usize) & max_p;
        i += 1;
        if idx == max_p {
            let mut m = 0usize;
            while i < blk.len() {
                let nb = blk[i];
                i += 1;
                idx += ((nb & 0x7f) as usize) << m;
                if (nb & 0x80) == 0 {
                    break;
                }
                m += 7;
            }
        }
        let read_str = |buf: &[u8], pos: &mut usize| -> Option<String> {
            if *pos >= buf.len() {
                return None;
            }
            let huff = (buf[*pos] & 0x80) != 0;
            let mut l = (buf[*pos] & 0x7f) as usize;
            *pos += 1;
            if l == 127 {
                let mut m = 0usize;
                while *pos < buf.len() {
                    let nb = buf[*pos];
                    *pos += 1;
                    l += ((nb & 0x7f) as usize) << m;
                    if (nb & 0x80) == 0 {
                        break;
                    }
                    m += 7;
                }
            }
            if *pos + l > buf.len() || huff {
                *pos = (*pos + l).min(buf.len());
                return None;
            }
            let s = String::from_utf8_lossy(&buf[*pos..*pos + l]).into_owned();
            *pos += l;
            Some(s)
        };
        let name = if idx == 0 {
            match read_str(blk, &mut i) {
                Some(s) => s,
                None => break,
            }
        } else {
            format!("idx_{idx}")
        };
        let val = match read_str(blk, &mut i) {
            Some(s) => s,
            None => break,
        };
        out.insert(name, val);
    }
}

fn h2_handshake_with_settings<S: Read + Write>(
    s: &mut S,
    client_settings_payload: &[u8],
    timeout: Duration,
) -> std::io::Result<()> {
    s.write_all(H2_PREFACE)?;
    h2_write_frame(s, FRAME_SETTINGS, 0, 0, client_settings_payload)?;
    s.flush()?;
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        match h2_read_frame(s)? {
            Some((FRAME_SETTINGS, flags, 0, _)) if (flags & FLAG_ACK) == 0 => {
                h2_write_frame(s, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
                s.flush()?;
                return Ok(());
            }
            Some(_) => continue,
            None => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "EOF before server SETTINGS",
                ));
            }
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "timed out waiting for server SETTINGS",
    ))
}

fn open_h2_client(addr: &str, timeout: Duration) -> std::io::Result<TcpStream> {
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    h2_handshake_with_settings(&mut s, &[], timeout)?;
    Ok(s)
}

fn open_h2_tls_client(
    addr: &str,
    tls_cli: &TlsClientConfig,
    timeout: Duration,
) -> std::io::Result<MaybeTlsStream> {
    let mut s = tls_cli
        .connect_addr(addr, "localhost", timeout)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    s.set_read_timeout(Some(timeout))?;
    s.set_write_timeout(Some(timeout))?;
    h2_handshake_with_settings(&mut s, &[], timeout)?;
    Ok(s)
}

fn send_grpc_unary_over_stream<S: Read + Write>(
    s: &mut S,
    path: &str,
    proto_body: &[u8],
    auth_bearer: Option<&str>,
    timeout: Duration,
) -> std::io::Result<u32> {
    let hdrs = build_grpc_headers(path, auth_bearer);
    let mut grpc_frame = Vec::with_capacity(5 + proto_body.len());
    grpc_frame.push(0u8);
    grpc_frame.extend_from_slice(&(proto_body.len() as u32).to_be_bytes());
    grpc_frame.extend_from_slice(proto_body);

    h2_write_frame(s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs)?;
    h2_write_frame(s, FRAME_DATA, FLAG_END_STREAM, 1, &grpc_frame)?;
    s.flush()?;

    let deadline = Instant::now() + timeout;
    let mut resp_hdrs = HashMap::new();
    while Instant::now() < deadline {
        match h2_read_frame(s)? {
            Some((FRAME_HEADERS, flags, 1, payload)) => {
                decode_simple_headers(&payload, &mut resp_hdrs);
                if (flags & FLAG_END_STREAM) != 0 {
                    if let Some(st) = resp_hdrs.get("grpc-status").and_then(|v| v.parse().ok()) {
                        return Ok(st);
                    }
                    return Ok(0);
                }
            }
            Some((FRAME_GOAWAY, _, _, _)) => break,
            Some(_) => continue,
            None => break,
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "no gRPC response before deadline",
    ))
}

fn encode_varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push(((v as u8) & 0x7f) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn encode_ld(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    encode_varint(out, ((field as u64) << 3) | 2);
    encode_varint(out, bytes.len() as u64);
    out.extend_from_slice(bytes);
}

fn encode_fixed64(out: &mut Vec<u8>, field: u32, v: u64) {
    encode_varint(out, ((field as u64) << 3) | 1);
    out.extend_from_slice(&v.to_le_bytes());
}

fn build_one_span_otlp_proto(seq: u64) -> Vec<u8> {
    let mut trace_id = [0u8; 16];
    trace_id[..8].copy_from_slice(&(seq + 1).to_be_bytes());
    trace_id[8..].copy_from_slice(&0x5050_cafe_1234_5678u64.to_be_bytes());
    let span_id = (seq + 1000).to_be_bytes();

    let mut span = Vec::new();
    encode_ld(&mut span, 1, &trace_id);
    encode_ld(&mut span, 2, &span_id);
    encode_ld(&mut span, 5, format!("tra50_span_{seq}").as_bytes());
    encode_fixed64(&mut span, 7, 1_700_000_000_000_000_000 + seq * 1_000_000);
    encode_fixed64(&mut span, 8, 1_700_000_000_050_000_000 + seq * 1_000_000);

    let mut scope_spans = Vec::new();
    encode_ld(&mut scope_spans, 2, &span);

    let mut res_spans = Vec::new();
    encode_ld(&mut res_spans, 2, &scope_spans);

    let mut req = Vec::new();
    encode_ld(&mut req, 1, &res_spans);
    req
}

fn send_grpc_unary(
    addr: &str,
    path: &str,
    proto_body: &[u8],
    auth_bearer: Option<&str>,
    timeout: Duration,
) -> std::io::Result<u32> {
    let mut s = open_h2_client(addr, timeout)?;
    let hdrs = build_grpc_headers(path, auth_bearer);
    let mut grpc_frame = Vec::with_capacity(5 + proto_body.len());
    grpc_frame.push(0u8);
    grpc_frame.extend_from_slice(&(proto_body.len() as u32).to_be_bytes());
    grpc_frame.extend_from_slice(proto_body);

    h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs)?;
    h2_write_frame(&mut s, FRAME_DATA, FLAG_END_STREAM, 1, &grpc_frame)?;
    s.flush()?;

    let deadline = Instant::now() + timeout;
    let mut resp_hdrs = HashMap::new();
    while Instant::now() < deadline {
        match h2_read_frame(&mut s)? {
            Some((FRAME_HEADERS, flags, 1, payload)) => {
                decode_simple_headers(&payload, &mut resp_hdrs);
                if (flags & FLAG_END_STREAM) != 0 {
                    if let Some(st) = resp_hdrs.get("grpc-status").and_then(|v| v.parse().ok()) {
                        return Ok(st);
                    }
                    return Ok(0);
                }
            }
            Some((FRAME_GOAWAY, _, _, _)) => break,
            Some(_) => continue,
            None => break,
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "no gRPC response before deadline",
    ))
}

/// Serialize high-FD flood tests within this binary so default parallel `cargo test`
/// stays well below Linux's standard `ulimit -n = 1024` open-file limit.
static FLOOD_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn test_unauth_connections_and_health_checks_never_pin_default_grpc_workers() {
    let _guard = FLOOD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("preauth");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["sk-tra50-admin".into()];
    let db = TrajectDb::open(db_cfg).unwrap();

    // Exact shipped-binary default config: `GrpcServerConfig::new(...)`, NO `with_idle_timeout`,
    // default `workers = 16`!
    let scfg = GrpcServerConfig::new("127.0.0.1:0");
    assert_eq!(scfg.workers, 16);
    let srv = spawn_grpc_server(db.clone(), scfg).unwrap();

    // Configurable window (defaults fast for CI: 8s total, 1s export cadence, 1s health cadence;
    // set TRA50_DURATION_SECS=600 TRA50_HEALTH_INTERVAL_SECS=60 TRA50_EXPORT_INTERVAL_SECS=10
    // to run the full 10-minute cadence).
    let duration_secs: u64 = std::env::var("TRA50_DURATION_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(8);
    let health_interval_secs: u64 = std::env::var("TRA50_HEALTH_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);
    let export_interval_secs: u64 = std::env::var("TRA50_EXPORT_INTERVAL_SECS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(1);

    // 1. Open 4 dedicated one-shot idle sockets (preface + SETTINGS only) to verify clean
    //    pre-auth eviction (GOAWAY/EOF), PLUS 16 continuous idle-reopen attacker threads so 16
    //    idle unauthenticated sockets are held continuously throughout the entire window.
    let mut one_shot_idle: Vec<TcpStream> = Vec::with_capacity(4);
    for i in 0..4 {
        let s = open_h2_client(&srv.addr, Duration::from_secs(3))
            .unwrap_or_else(|e| panic!("one-shot idle unauth conn {i} failed to open: {e}"));
        one_shot_idle.push(s);
    }

    let stop_flag = Arc::new(AtomicBool::new(false));
    let mut idle_threads = Vec::with_capacity(16);
    for _ in 0..16 {
        let addr = srv.addr.clone();
        let stop = stop_flag.clone();
        idle_threads.push(std::thread::spawn(move || {
            while !stop.load(Ordering::Acquire) {
                if let Ok(mut s) = open_h2_client(&addr, Duration::from_secs(3)) {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    while !stop.load(Ordering::Acquire) {
                        match h2_read_frame(&mut s) {
                            Ok(Some((FRAME_GOAWAY, _, _, _))) | Ok(None) => break,
                            Ok(Some(_)) => continue,
                            Err(ref e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) =>
                            {
                                continue;
                            }
                            Err(_) => break,
                        }
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }));
    }

    // 2. Open 16 continuous unauthenticated health-check connections that send
    //    `/grpc.health.v1.Health/Check` every `health_interval_secs` and immediately hold a fresh
    //    open H2 socket between probes whenever the server evicts/GOAWAYs the previous socket.
    let mut health_threads = Vec::with_capacity(16);
    for idx in 0..16 {
        let addr = srv.addr.clone();
        let stop = stop_flag.clone();
        health_threads.push(std::thread::spawn(move || {
            let mut stream_opt: Option<(TcpStream, u32)> = None;
            let mut health_ok_count = 0usize;
            while !stop.load(Ordering::Acquire) {
                if stream_opt.is_none()
                    && let Ok(s) = open_h2_client(&addr, Duration::from_secs(3))
                {
                    stream_opt = Some((s, 1));
                }
                if let Some((ref mut s, ref mut next_sid)) = stream_opt {
                    let sid = *next_sid;
                    *next_sid += 2;
                    let hdrs = build_grpc_headers("/grpc.health.v1.Health/Check", None);
                    let send_ok = h2_write_frame(
                        s,
                        FRAME_HEADERS,
                        FLAG_END_HEADERS | FLAG_END_STREAM,
                        sid,
                        &hdrs,
                    )
                    .is_ok()
                        && s.flush().is_ok();
                    if !send_ok {
                        stream_opt = None;
                    } else {
                        let mut got_status = None;
                        let mut saw_goaway = false;
                        let mut rh = HashMap::new();
                        let read_dl = Instant::now() + Duration::from_secs(2);
                        while Instant::now() < read_dl {
                            match h2_read_frame(s) {
                                Ok(Some((FRAME_HEADERS, flags, fsid, payload))) if fsid == sid => {
                                    decode_simple_headers(&payload, &mut rh);
                                    if (flags & FLAG_END_STREAM) != 0 {
                                        got_status =
                                            rh.get("grpc-status").and_then(|v| v.parse::<u32>().ok());
                                        if got_status.is_none() {
                                            got_status = Some(0);
                                        }
                                        break;
                                    }
                                }
                                Ok(Some((FRAME_GOAWAY, _, _, _))) | Ok(None) | Err(_) => {
                                    saw_goaway = true;
                                    break;
                                }
                                Ok(Some(_)) => continue,
                            }
                        }
                        if got_status.is_some() && !saw_goaway {
                            let _ = s.set_read_timeout(Some(Duration::from_millis(120)));
                            if matches!(
                                h2_read_frame(s),
                                Ok(Some((FRAME_GOAWAY, _, _, _))) | Ok(None)
                            ) {
                                saw_goaway = true;
                            }
                            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                        }
                        if got_status == Some(0) {
                            health_ok_count += 1;
                        }
                        if saw_goaway {
                            stream_opt = None;
                        }
                    }
                }
                // Re-establish the health connection immediately if closed so 16 health sockets
                // remain continuously open across the sleep interval.
                let nap_end = Instant::now() + Duration::from_secs(health_interval_secs);
                while Instant::now() < nap_end && !stop.load(Ordering::Acquire) {
                    if stream_opt.is_none()
                        && let Ok(s) = open_h2_client(&addr, Duration::from_secs(3))
                    {
                        stream_opt = Some((s, 1));
                    }
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
            assert!(
                health_ok_count >= 1,
                "unauth health probe thread {idx} should receive at least one SERVING response"
            );
        }));
    }

    // Give all 32 unauthenticated connections a moment to settle and attempt to pin all 16 workers.
    std::thread::sleep(Duration::from_millis(150));

    // 3. Repeatedly send authenticated `TraceService/Export` on a brand-new connection every
    //    `export_interval_secs`; EVERY call MUST return gRPC status 0 within 5 seconds!
    let start = Instant::now();
    let mut exported = 0u64;
    while start.elapsed() < Duration::from_secs(duration_secs) {
        let t0 = Instant::now();
        let body = build_one_span_otlp_proto(exported);
        let st = send_grpc_unary(
            &srv.addr,
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            &body,
            Some("sk-tra50-admin"),
            Duration::from_secs(5),
        )
        .unwrap_or_else(|e| {
            panic!(
                "authenticated TraceService/Export #{exported} failed/timed out after {:?}: {e}",
                t0.elapsed()
            )
        });
        assert_eq!(
            st,
            0,
            "authenticated TraceService/Export #{exported} returned non-zero gRPC status {st}"
        );
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "authenticated TraceService/Export #{exported} took {:?} (>= 5s SLA)",
            t0.elapsed()
        );
        exported += 1;
        std::thread::sleep(Duration::from_secs(export_interval_secs));
    }

    // 4. Verify the 4 one-shot idle preface+SETTINGS sockets were cleanly evicted by pre_auth_timeout.
    let mut evicted = 0usize;
    for s in &mut one_shot_idle {
        let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
        loop {
            match h2_read_frame(s) {
                Ok(Some((FRAME_GOAWAY, _, _, _))) | Ok(None) => {
                    evicted += 1;
                    break;
                }
                Ok(Some(_)) => continue,
                Err(_) => break,
            }
        }
    }
    assert_eq!(
        evicted, 4,
        "all 4 one-shot idle unauthenticated connections must be evicted by pre_auth_timeout (evicted={evicted})"
    );

    stop_flag.store(true, Ordering::Release);
    for h in health_threads {
        h.join().unwrap();
    }
    for h in idle_threads {
        h.join().unwrap();
    }
    drop(one_shot_idle);

    // 5. Verify all exported spans actually landed in TrajectDB!
    assert!(exported >= 4, "expected at least 4 export probes, got {exported}");
    let qr = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(
        qr.rows[0][0].as_i64(),
        Some(exported as i64),
        "all {exported} authenticated OTLP/gRPC exports must be persisted"
    );

    // 6. Burst check: open 64 simultaneous unauthenticated connections (4x workers!) and verify
    //    an immediate authenticated TraceService/Export still succeeds in < 5s!
    let mut burst: Vec<TcpStream> = Vec::with_capacity(64);
    for _ in 0..64 {
        if let Ok(s) = open_h2_client(&srv.addr, Duration::from_secs(2)) {
            burst.push(s);
        }
    }
    assert!(burst.len() >= 32, "expected burst sockets to connect cleanly");
    let t_burst = Instant::now();
    let st_burst = send_grpc_unary(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &build_one_span_otlp_proto(999),
        Some("sk-tra50-admin"),
        Duration::from_secs(5),
    )
    .expect("authenticated export under 64-conn unauth burst must succeed");
    assert_eq!(st_burst, 0);
    assert!(t_burst.elapsed() < Duration::from_secs(5));
    drop(burst);

    srv.stop();
}

#[test]
fn test_variant_a_withheld_4mib_data_header() {
    let _guard = FLOOD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("variant_a_4mib");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["sk-tra50-va".into()];
    let db = TrajectDb::open(db_cfg).unwrap();
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 16 attackers continuously sending a 9-byte DATA header claiming 4 MiB with zero payload!
    let stop = Arc::new(AtomicBool::new(false));
    let mut attackers = Vec::with_capacity(16);
    for _ in 0..16 {
        let addr = srv.addr.clone();
        let st = stop.clone();
        attackers.push(std::thread::spawn(move || {
            let fake_4mib_data_hdr: [u8; 9] = [
                0x40, 0x00, 0x00, // len = 4,194,304 (4 MiB)
                FRAME_DATA,
                0x00,
                0x00, 0x00, 0x00, 0x01, // stream_id = 1
            ];
            while !st.load(Ordering::Acquire) {
                if let Ok(mut s) = open_h2_client(&addr, Duration::from_secs(2)) {
                    let _ = s.write_all(&fake_4mib_data_hdr);
                    let _ = s.flush();
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    while !st.load(Ordering::Acquire) {
                        match h2_read_frame(&mut s) {
                            Ok(Some((FRAME_GOAWAY, _, _, _))) | Ok(None) => break,
                            Ok(Some(_)) => continue,
                            Err(ref e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) =>
                            {
                                continue;
                            }
                            Err(_) => break,
                        }
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }));
    }

    std::thread::sleep(Duration::from_millis(250));
    for i in 0..3u64 {
        let t0 = Instant::now();
        let st = send_grpc_unary(
            &srv.addr,
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            &build_one_span_otlp_proto(i),
            Some("sk-tra50-va"),
            Duration::from_secs(5),
        )
        .unwrap_or_else(|e| {
            panic!("Variant (a) authenticated Export #{i} failed after {:?}: {e}", t0.elapsed())
        });
        assert_eq!(st, 0);
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(300));
    }

    stop.store(true, Ordering::Release);
    for h in attackers {
        h.join().unwrap();
    }
    let qr = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(qr.rows[0][0].as_i64(), Some(3));
    srv.stop();
}

#[test]
fn test_variant_b_zero_initial_window_size_health_check() {
    let _guard = FLOOD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("variant_b_zero_win");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["sk-tra50-vb".into()];
    let db = TrajectDb::open(db_cfg).unwrap();
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // 16 attackers sending SETTINGS(INITIAL_WINDOW_SIZE=0) + unauthenticated Health/Check
    // without ever sending WINDOW_UPDATE, reopening immediately whenever evicted!
    let stop = Arc::new(AtomicBool::new(false));
    let mut attackers = Vec::with_capacity(16);
    for _ in 0..16 {
        let addr = srv.addr.clone();
        let st = stop.clone();
        attackers.push(std::thread::spawn(move || {
            let mut zero_win_settings = Vec::with_capacity(6);
            zero_win_settings.extend_from_slice(&4u16.to_be_bytes()); // SETTINGS_INITIAL_WINDOW_SIZE
            zero_win_settings.extend_from_slice(&0u32.to_be_bytes());
            let health_hdrs = build_grpc_headers("/grpc.health.v1.Health/Check", None);
            while !st.load(Ordering::Acquire) {
                if let Ok(mut s) = TcpStream::connect(&addr) {
                    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
                    if h2_handshake_with_settings(&mut s, &zero_win_settings, Duration::from_secs(2))
                        .is_ok()
                    {
                        let _ = h2_write_frame(
                            &mut s,
                            FRAME_HEADERS,
                            FLAG_END_HEADERS | FLAG_END_STREAM,
                            1,
                            &health_hdrs,
                        );
                        let _ = s.flush();
                        let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                        while !st.load(Ordering::Acquire) {
                            match h2_read_frame(&mut s) {
                                Ok(Some((FRAME_GOAWAY, _, _, _))) | Ok(None) => break,
                                Ok(Some(_)) => continue,
                                Err(ref e)
                                    if matches!(
                                        e.kind(),
                                        std::io::ErrorKind::WouldBlock
                                            | std::io::ErrorKind::TimedOut
                                    ) =>
                                {
                                    continue;
                                }
                                Err(_) => break,
                            }
                        }
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }));
    }

    std::thread::sleep(Duration::from_millis(300));
    for i in 0..3u64 {
        let t0 = Instant::now();
        let st = send_grpc_unary(
            &srv.addr,
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            &build_one_span_otlp_proto(i),
            Some("sk-tra50-vb"),
            Duration::from_secs(5),
        )
        .unwrap_or_else(|e| {
            panic!("Variant (b) authenticated Export #{i} failed after {:?}: {e}", t0.elapsed())
        });
        assert_eq!(st, 0);
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(300));
    }

    stop.store(true, Ordering::Release);
    for h in attackers {
        h.join().unwrap();
    }
    let qr = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(qr.rows[0][0].as_i64(), Some(3));
    srv.stop();
}

#[test]
fn test_variant_c_tls_silent_connects_never_block_authenticated_tls_export() {
    let _guard = FLOOD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("variant_c_tls");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["sk-tra50-tls".into()];
    let db = TrajectDb::open(db_cfg).unwrap();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
        .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let tls_srv = TlsServerConfig::from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes(), None)
        .expect("build TlsServerConfig");
    let tls_cli = TlsClientConfig::from_pem_bytes(cert_pem.as_bytes(), None)
        .expect("build TlsClientConfig");

    let mut scfg = GrpcServerConfig::new("127.0.0.1:0");
    scfg.tls = Some(tls_srv);
    let srv = spawn_grpc_server(db.clone(), scfg).unwrap();

    // 16 silent TCP connects (no ClientHello!) + 8 TLS-handshaken idle connects, all continuously
    // reopened when evicted!
    let stop = Arc::new(AtomicBool::new(false));
    let mut attackers = Vec::with_capacity(24);
    for _ in 0..16 {
        let addr = srv.addr.clone();
        let st = stop.clone();
        attackers.push(std::thread::spawn(move || {
            while !st.load(Ordering::Acquire) {
                if let Ok(mut s) = TcpStream::connect(&addr) {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    let mut buf = [0u8; 64];
                    while !st.load(Ordering::Acquire) {
                        match s.read(&mut buf) {
                            Ok(0) => break,
                            Ok(_) => continue,
                            Err(ref e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) =>
                            {
                                continue;
                            }
                            Err(_) => break,
                        }
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }));
    }
    for _ in 0..8 {
        let addr = srv.addr.clone();
        let st = stop.clone();
        let cli = tls_cli.clone();
        attackers.push(std::thread::spawn(move || {
            while !st.load(Ordering::Acquire) {
                if let Ok(mut s) = open_h2_tls_client(&addr, &cli, Duration::from_secs(3)) {
                    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
                    while !st.load(Ordering::Acquire) {
                        match h2_read_frame(&mut s) {
                            Ok(Some((FRAME_GOAWAY, _, _, _))) | Ok(None) => break,
                            Ok(Some(_)) => continue,
                            Err(ref e)
                                if matches!(
                                    e.kind(),
                                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                                ) =>
                            {
                                continue;
                            }
                            Err(_) => break,
                        }
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(20));
                }
            }
        }));
    }

    std::thread::sleep(Duration::from_millis(300));
    for i in 0..3u64 {
        let t0 = Instant::now();
        let mut s = open_h2_tls_client(&srv.addr, &tls_cli, Duration::from_secs(5))
            .unwrap_or_else(|e| {
                panic!("Variant (c) TLS connect #{i} failed after {:?}: {e}", t0.elapsed())
            });
        let st = send_grpc_unary_over_stream(
            &mut s,
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            &build_one_span_otlp_proto(i),
            Some("sk-tra50-tls"),
            Duration::from_secs(5),
        )
        .unwrap_or_else(|e| {
            panic!("Variant (c) authenticated TLS Export #{i} failed after {:?}: {e}", t0.elapsed())
        });
        assert_eq!(st, 0);
        assert!(t0.elapsed() < Duration::from_secs(5));
        std::thread::sleep(Duration::from_millis(300));
    }

    stop.store(true, Ordering::Release);
    for h in attackers {
        h.join().unwrap();
    }
    let qr = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(qr.rows[0][0].as_i64(), Some(3));
    srv.stop();
}

#[test]
fn test_variant_d_valid_key_slow_first_upload_succeeds() {
    let dir = TempDir::new("variant_d_slow_upload");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["sk-tra50-slow".into()];
    let db = TrajectDb::open(db_cfg).unwrap();
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    let mut s = open_h2_client(&srv.addr, Duration::from_secs(5)).unwrap();
    let hdrs = build_grpc_headers(
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        Some("sk-tra50-slow"),
    );
    // Send valid-key HEADERS (END_HEADERS, NOT END_STREAM), then wait 2.5s (> 2s pre_auth_timeout)
    // before sending the DATA payload — must succeed because auth validated at END_HEADERS!
    h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
    s.flush().unwrap();

    std::thread::sleep(Duration::from_millis(2500));

    let proto_body = build_one_span_otlp_proto(42);
    let mut grpc_frame = Vec::with_capacity(5 + proto_body.len());
    grpc_frame.push(0u8);
    grpc_frame.extend_from_slice(&(proto_body.len() as u32).to_be_bytes());
    grpc_frame.extend_from_slice(&proto_body);
    h2_write_frame(&mut s, FRAME_DATA, FLAG_END_STREAM, 1, &grpc_frame).unwrap();
    s.flush().unwrap();

    let deadline = Instant::now() + Duration::from_secs(5);
    let mut resp_hdrs = HashMap::new();
    let mut got_status = None;
    while Instant::now() < deadline {
        match h2_read_frame(&mut s).expect("read response frame after slow first upload") {
            Some((FRAME_HEADERS, flags, 1, payload)) => {
                decode_simple_headers(&payload, &mut resp_hdrs);
                if (flags & FLAG_END_STREAM) != 0 {
                    got_status = Some(
                        resp_hdrs
                            .get("grpc-status")
                            .and_then(|v| v.parse::<u32>().ok())
                            .unwrap_or(0),
                    );
                    break;
                }
            }
            Some((FRAME_GOAWAY, _, _, payload)) => {
                panic!(
                    "slow first upload with valid key was prematurely killed by GOAWAY: {:?}",
                    String::from_utf8_lossy(&payload)
                );
            }
            Some(_) => continue,
            None => panic!("EOF waiting for slow first upload response"),
        }
    }
    assert_eq!(got_status, Some(0), "slow valid-key first upload must return gRPC status 0");
    let qr = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(qr.rows[0][0].as_i64(), Some(1));
    srv.stop();
}

#[test]
fn test_wrong_bearer_flood_no_accept_fsync_stall() {
    let _guard = FLOOD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("wrong_bearer_flood");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["sk-tra50-valid".into()];
    let db = TrajectDb::open(db_cfg).unwrap();
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // Occupy all 8 unauth worker slots with Handshake HEADERS (no DATA).
    let mut handshake_holders = Vec::with_capacity(8);
    for _ in 0..8 {
        let mut s = open_h2_client(&srv.addr, Duration::from_secs(3)).unwrap();
        let hdrs = build_grpc_headers("/arrow.flight.protocol.FlightService/Handshake", None);
        h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
        s.flush().unwrap();
        handshake_holders.push(s);
    }

    // Queue 128 wrong-bearer HEADERS connections in the pre-auth gate; without cached
    // no-audit peek, each pass would fsync 128 times on the accept thread.
    let mut wrong_waiters = Vec::with_capacity(128);
    for _ in 0..128 {
        let mut s = open_h2_client(&srv.addr, Duration::from_secs(3)).unwrap();
        let hdrs = build_grpc_headers(
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            Some("sk-wrong-key"),
        );
        h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
        s.flush().unwrap();
        wrong_waiters.push(s);
    }

    // Valid authenticated client must bypass the saturated pre-auth lane and succeed < 2s.
    let t0 = Instant::now();
    let body = build_one_span_otlp_proto(999);
    let st = send_grpc_unary(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &body,
        Some("sk-tra50-valid"),
        Duration::from_secs(2),
    )
    .expect("valid authenticated export under wrong-bearer flood");
    assert_eq!(st, 0);
    assert!(
        t0.elapsed() < Duration::from_secs(2),
        "valid export stalled under wrong-bearer flood: {:?}",
        t0.elapsed()
    );

    drop(wrong_waiters);
    drop(handshake_holders);
    srv.stop();
}


#[test]
fn test_silent_sockets_single_ip_never_starve_valid_export() {
    let _guard = FLOOD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("silent_256");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["sk-tra50-silent".into()];
    let db = TrajectDb::open(db_cfg).unwrap();
    let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

    // Saturate the 256-slot pre-auth gate with 256 completely silent TCP sockets from 127.0.0.1.
    let mut silent_sockets = Vec::with_capacity(256);
    for _ in 0..256 {
        let s = TcpStream::connect(&srv.addr).expect("connect silent socket");
        silent_sockets.push(s);
    }
    std::thread::sleep(Duration::from_millis(80));

    // A valid authenticated Export from the same IP must evict an oldest silent socket and succeed.
    let t0 = Instant::now();
    let body = build_one_span_otlp_proto(777);
    let st = send_grpc_unary(
        &srv.addr,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &body,
        Some("sk-tra50-silent"),
        Duration::from_secs(3),
    )
    .expect("valid export under 256 silent sockets");
    assert_eq!(st, 0);
    assert!(t0.elapsed() < Duration::from_secs(3));

    drop(silent_sockets);
    srv.stop();
}

#[test]
fn test_headers_continuation_slow_data_and_cached_jwks_oidc_bypass() {
    use std::net::TcpListener;
    use std::time::{SystemTime, UNIX_EPOCH};
    use trajectdb::codec::base64::base64_encode;
    use trajectdb::crypto::blake3::hmac_sha256;
    use trajectdb::security::OidcConfig;
    let base64url_encode = |b: &[u8]| -> String {
        base64_encode(b)
            .replace('+', "-")
            .replace('/', "_")
            .trim_end_matches('=')
            .to_string()
    };

    // 1. Valid API key split across HEADERS (without END_HEADERS) + CONTINUATION (END_HEADERS),
    //    with DATA arriving 2.5s later (> 2s pre_auth_timeout): must pre-authenticate and succeed!
    {
        let dir = TempDir::new("headers_continuation");
        let mut db_cfg = DbConfig::new(&dir.0);
        db_cfg.api_keys = vec!["sk-tra50-cont".into()];
        let db = TrajectDb::open(db_cfg).unwrap();
        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

        let mut s = open_h2_client(&srv.addr, Duration::from_secs(5)).unwrap();
        let hdrs_part1 = build_grpc_headers(
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            None,
        );
        // Second header block fragment carries `authorization: Bearer sk-tra50-cont` in CONTINUATION.
        let mut hdrs_part2 = Vec::new();
        let k = b"authorization";
        let v = b"Bearer sk-tra50-cont";
        hdrs_part2.push(0x00);
        hdrs_part2.push(k.len() as u8);
        hdrs_part2.extend_from_slice(k);
        hdrs_part2.push(v.len() as u8);
        hdrs_part2.extend_from_slice(v);

        h2_write_frame(&mut s, FRAME_HEADERS, 0, 1, &hdrs_part1).unwrap();
        h2_write_frame(
            &mut s,
            FRAME_CONTINUATION,
            FLAG_END_HEADERS,
            1,
            &hdrs_part2,
        )
        .unwrap();
        s.flush().unwrap();

        // Wait > 2s pre_auth_timeout before sending DATA.
        std::thread::sleep(Duration::from_millis(2500));

        let proto_body = build_one_span_otlp_proto(555);
        let mut grpc_frame = Vec::with_capacity(5 + proto_body.len());
        grpc_frame.push(0u8);
        grpc_frame.extend_from_slice(&(proto_body.len() as u32).to_be_bytes());
        grpc_frame.extend_from_slice(&proto_body);
        h2_write_frame(&mut s, FRAME_DATA, FLAG_END_STREAM, 1, &grpc_frame).unwrap();
        s.flush().unwrap();

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut resp_hdrs = HashMap::new();
        let mut got_status = None;
        while Instant::now() < deadline {
            match h2_read_frame(&mut s).expect("read continuation response") {
                Some((FRAME_HEADERS, flags, 1, payload)) => {
                    decode_simple_headers(&payload, &mut resp_hdrs);
                    if (flags & FLAG_END_STREAM) != 0 {
                        got_status = Some(
                            resp_hdrs
                                .get("grpc-status")
                                .and_then(|v| v.parse::<u32>().ok())
                                .unwrap_or(0),
                        );
                        break;
                    }
                }
                Some((FRAME_GOAWAY, _, _, payload)) => {
                    panic!(
                        "HEADERS+CONTINUATION with valid key killed by GOAWAY: {:?}",
                        String::from_utf8_lossy(&payload)
                    );
                }
                Some(_) => continue,
                None => panic!("EOF waiting for HEADERS+CONTINUATION response"),
            }
        }
        assert_eq!(got_status, Some(0));
        assert_eq!(
            db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(1)
        );
        srv.stop();
    }

    // 2. Remote-JWKS OIDC client (jwks_uri configured, cache primed) under 8 Handshake holders
    //    + 32 wrong-bearer waiters: must pre-authenticate via verify_jwt_cached_only and succeed!
    {
        let jwks_secret = b"tra50-jwks-hs256-test-secret-key-32bytes!";
        let jwks_body = format!(
            r#"{{"keys":[{{"kty":"oct","kid":"tra50-k1","alg":"HS256","k":"{}"}}]}}"#,
            base64url_encode(jwks_secret)
        );
        let jwks_listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let jwks_addr = jwks_listener.local_addr().unwrap();
        jwks_listener.set_nonblocking(true).unwrap();
        let stop_jwks = Arc::new(AtomicBool::new(false));
        let stop_jwks_c = stop_jwks.clone();
        let jwks_thread = std::thread::spawn(move || {
            while !stop_jwks_c.load(Ordering::Acquire) {
                match jwks_listener.accept() {
                    Ok((mut st, _)) => {
                        let _ = st.set_read_timeout(Some(Duration::from_secs(1)));
                        let mut buf = [0u8; 512];
                        let _ = st.read(&mut buf);
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                            jwks_body.len(),
                            jwks_body
                        );
                        let _ = st.write_all(resp.as_bytes());
                        let _ = st.flush();
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        let dir = TempDir::new("oidc_jwks_bypass");
        let mut oidc_cfg = OidcConfig::new("https://idp.tra50.example", "trajectdb");
        oidc_cfg.jwks_uri = Some(format!("http://{jwks_addr}/.well-known/jwks.json"));
        oidc_cfg.allowed_algs = vec!["HS256".into()];
        oidc_cfg.admin_roles = vec!["admin".into()];
        let mut db_cfg = DbConfig::new(&dir.0);
        db_cfg.oidc_config = Some(oidc_cfg);
        let db = TrajectDb::open(db_cfg).unwrap();
        db.oidc_verifier().set_allow_loopback_jwks(true);

        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let hdr_b64 = base64url_encode(br#"{"alg":"HS256","typ":"JWT","kid":"tra50-k1"}"#);
        let payload_json = format!(
            r#"{{"iss":"https://idp.tra50.example","aud":"trajectdb","sub":"oidc-admin","role":"admin","exp":{}}}"#,
            now + 3600
        );
        let pay_b64 = base64url_encode(payload_json.as_bytes());
        let signing_input = format!("{hdr_b64}.{pay_b64}");
        let sig_b64 = base64url_encode(&hmac_sha256(jwks_secret, signing_input.as_bytes()));
        let jwt = format!("{signing_input}.{sig_b64}");

        // Prime the JWKS cache once before launching the flood.
        db.oidc_verifier()
            .verify_jwt(&jwt)
            .expect("initial JWKS fetch must succeed");

        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

        let mut handshake_holders = Vec::with_capacity(8);
        for _ in 0..8 {
            let mut s = open_h2_client(&srv.addr, Duration::from_secs(3)).unwrap();
            let hdrs = build_grpc_headers("/arrow.flight.protocol.FlightService/Handshake", None);
            h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
            s.flush().unwrap();
            handshake_holders.push(s);
        }
        let mut wrong_waiters = Vec::with_capacity(32);
        for _ in 0..32 {
            let mut s = open_h2_client(&srv.addr, Duration::from_secs(3)).unwrap();
            let hdrs = build_grpc_headers(
                "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
                Some("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJiYWQifQ.invalid"),
            );
            h2_write_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
            s.flush().unwrap();
            wrong_waiters.push(s);
        }

        let t0 = Instant::now();
        let st = send_grpc_unary(
            &srv.addr,
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            &build_one_span_otlp_proto(888),
            Some(&jwt),
            Duration::from_secs(2),
        )
        .expect("cached JWKS-OIDC client must bypass saturated unauth lane");
        assert_eq!(st, 0);
        assert!(t0.elapsed() < Duration::from_secs(2));

        drop(wrong_waiters);
        drop(handshake_holders);
        srv.stop();
        stop_jwks.store(true, Ordering::Release);
        let _ = jwks_thread.join();
    }
}

#[test]
fn test_tls_clienthello_flood_never_starves_valid_tls_export() {
    let _guard = FLOOD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("tls_clienthello_flood");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["sk-tra50-tls-ch".into()];
    let db = TrajectDb::open(db_cfg).unwrap();

    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()])
        .expect("generate self-signed cert");
    let cert_pem = cert.cert.pem();
    let key_pem = cert.key_pair.serialize_pem();
    let tls_srv = TlsServerConfig::from_pem_bytes(cert_pem.as_bytes(), key_pem.as_bytes(), None)
        .expect("build TlsServerConfig");
    let tls_cli = TlsClientConfig::from_pem_bytes(cert_pem.as_bytes(), None)
        .expect("build TlsClientConfig");
    let mut scfg = GrpcServerConfig::new("127.0.0.1:0");
    scfg.tls = Some(tls_srv);
    let srv = spawn_grpc_server(db.clone(), scfg).unwrap();

    // Open 48 concurrent raw sockets sending incomplete TLS ClientHello records (holding sockets open).
    let partial_client_hello: &[u8] = &[0x16, 0x03, 0x01, 0x00, 0x80, 0x01, 0x00, 0x00, 0x7c];
    let mut flood = Vec::with_capacity(48);
    for _ in 0..48 {
        let mut s = TcpStream::connect(&srv.addr).expect("connect tls flood socket");
        let _ = s.write_all(partial_client_hello);
        let _ = s.flush();
        flood.push(s);
    }
    std::thread::sleep(Duration::from_millis(80));

    let t0 = Instant::now();
    let mut s = open_h2_tls_client(&srv.addr, &tls_cli, Duration::from_secs(3))
        .expect("valid TLS handshake under ClientHello flood");
    let st = send_grpc_unary_over_stream(
        &mut s,
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
        &build_one_span_otlp_proto(444),
        Some("sk-tra50-tls-ch"),
        Duration::from_secs(3),
    )
    .expect("valid TLS Export under ClientHello flood");
    assert_eq!(st, 0);
    assert!(t0.elapsed() < Duration::from_secs(3));

    drop(flood);
    srv.stop();
}

/// A full gate of flood sockets that already sent their preface, plus connect churn arriving
/// right behind a valid client, must never evict that client before its HEADERS are read.
/// The old eviction ranked "preface not yet read" first, so the valid client (accepted but not
/// yet polled) was always the first victim of the next accepted socket.
#[test]
fn test_full_gate_churn_never_evicts_unpolled_valid_client() {
    let _guard = FLOOD_TEST_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = TempDir::new("gate_churn");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["sk-tra50-churn".into()];
    let db = TrajectDb::open(db_cfg).unwrap();

    // Default workers (16) give the 256-slot pre-auth gate. The longer pre-auth deadline only
    // keeps the flood sockets in the gate for the whole test instead of expiring after 2 s.
    let scfg = GrpcServerConfig::new("127.0.0.1:0").with_pre_auth_timeout(Duration::from_secs(20));
    assert_eq!(scfg.workers, 16);
    let srv = spawn_grpc_server(db.clone(), scfg).unwrap();

    // 1. Fill the gate. Each flood socket completes preface + SETTINGS, so the server has read its
    //    preface; the 4 extra sockets make sure the gate is full.
    let mut held: Vec<TcpStream> = Vec::with_capacity(280);
    for i in 0..260 {
        let s = open_h2_client(&srv.addr, Duration::from_secs(5))
            .unwrap_or_else(|e| panic!("flood socket {i} failed to open: {e}"));
        held.push(s);
    }

    for round in 0..3u64 {
        // 2. A valid client connects, then 4 more unauthenticated sockets connect before the valid
        //    client sends a byte, so the server accepts them while the valid client's preface is
        //    still unread.
        let mut valid = TcpStream::connect(&srv.addr).expect("connect valid client");
        valid.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        valid.set_write_timeout(Some(Duration::from_secs(5))).unwrap();
        for _ in 0..4 {
            held.push(TcpStream::connect(&srv.addr).expect("connect churn socket"));
        }
        std::thread::sleep(Duration::from_millis(50));

        // 3. The valid client's authenticated Export must still return gRPC status 0 within 5 s.
        let t0 = Instant::now();
        let outcome = h2_handshake_with_settings(&mut valid, &[], Duration::from_secs(5)).and_then(
            |()| {
                send_grpc_unary_over_stream(
                    &mut valid,
                    "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
                    &build_one_span_otlp_proto(9_000 + round),
                    Some("sk-tra50-churn"),
                    Duration::from_secs(5),
                )
            },
        );
        let st = outcome.unwrap_or_else(|e| {
            panic!("round {round}: valid client lost from the full pre-auth gate under churn: {e}")
        });
        assert_eq!(st, 0, "round {round}: authenticated Export must return gRPC status 0");
        assert!(
            t0.elapsed() < Duration::from_secs(5),
            "round {round}: authenticated Export took {:?}",
            t0.elapsed()
        );
    }

    drop(held);
    srv.stop();
}
