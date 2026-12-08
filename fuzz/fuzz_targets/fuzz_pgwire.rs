#![no_main]
use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use trajectdb::query::parser::parse_query;
use trajectdb::security::{bind_prepared_params, ScramVerifier};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgWireConfig, PgWireHandle};
use trajectdb::{DbConfig, TrajectDb};

struct PgFuzzHarness {
    _handle: PgWireHandle,
    addr: String,
    conn: Mutex<Option<TcpStream>>,
}

fn harness() -> &'static PgFuzzHarness {
    static HARNESS: OnceLock<PgFuzzHarness> = OnceLock::new();
    HARNESS.get_or_init(|| {
        let dir = std::env::temp_dir().join(format!("trajectdb_fuzz_pgwire_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let db = TrajectDb::open(DbConfig::new(&dir)).expect("open temp db for pgwire fuzz");
        let mut cfg = PgWireConfig::new("127.0.0.1:0");
        cfg.idle_timeout = Duration::from_secs(30);
        let handle = spawn_pgwire_server_with_config(db, cfg).expect("spawn pgwire server");
        let addr = handle.addr.clone();
        PgFuzzHarness {
            _handle: handle,
            addr,
            conn: Mutex::new(None),
        }
    })
}

fn connect_authenticated(addr: &str) -> Option<TcpStream> {
    let mut s = TcpStream::connect(addr).ok()?;
    let _ = s.set_nodelay(true);
    let _ = s.set_read_timeout(Some(Duration::from_millis(200)));
    let _ = s.set_write_timeout(Some(Duration::from_millis(200)));
    // PostgreSQL v3.0 StartupMessage: len + 196608 + "user\0trajectdb\0database\0trajectdb\0\0"
    let payload = b"\x00\x03\x00\x00user\0trajectdb\0database\0trajectdb\0\0";
    let len = (payload.len() + 4) as u32;
    s.write_all(&len.to_be_bytes()).ok()?;
    s.write_all(payload).ok()?;
    s.flush().ok()?;
    drain_until_ready(&mut s)?;
    Some(s)
}

fn drain_until_ready(stream: &mut TcpStream) -> Option<()> {
    let mut hdr = [0u8; 5];
    for _ in 0..64 {
        stream.read_exact(&mut hdr).ok()?;
        let tag = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if !(4..=4 * 1024 * 1024).contains(&len) {
            return None;
        }
        let body_len = len - 4;
        if body_len > 0 {
            let mut discard = vec![0u8; body_len];
            stream.read_exact(&mut discard).ok()?;
        }
        if tag == b'Z' {
            return Some(());
        }
    }
    None
}

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }

    // 1. In-process PGwire SCRAM-SHA-256 verifier & parameter binder parsing
    if let Ok(s) = std::str::from_utf8(data) {
        if let Some(v) = ScramVerifier::parse_pg_format(s) {
            let _ = v.verify_client_proof("n=user,r=nonce", &data[..data.len().min(32)]);
        }
        let params = ["1".to_string(), "'abc'".to_string()];
        if let Ok(bound) = bind_prepared_params(s, &params) {
            let _ = parse_query(&bound);
        }
    }

    // 2. Live PostgreSQL v3.0 message framing directly into TrajectDB PGwire session loop
    let h = harness();
    let Ok(mut guard) = h.conn.lock() else {
        return;
    };
    if guard.is_none() {
        *guard = connect_authenticated(&h.addr);
    }
    let Some(stream) = guard.as_mut() else {
        return;
    };

    // Map first byte to a PGwire frontend message tag (Q, P, B, D, E, C, H, S, or arbitrary)
    let tags = [b'Q', b'P', b'B', b'D', b'E', b'C', b'H', b'S', data[0]];
    let tag = tags[(data[0] as usize) % tags.len()];
    let body = &data[1..data.len().min(4096)];
    let msg_len = (body.len() + 4) as u32;

    let mut frame = Vec::with_capacity(5 + body.len() + 5);
    frame.push(tag);
    frame.extend_from_slice(&msg_len.to_be_bytes());
    frame.extend_from_slice(body);
    // Append Sync ('S', len=4) so extended-query messages always yield ReadyForQuery ('Z')
    if tag != b'Q' && tag != b'S' && tag != b'X' {
        frame.push(b'S');
        frame.extend_from_slice(&4u32.to_be_bytes());
    }

    if stream.write_all(&frame).is_err()
        || stream.flush().is_err()
        || drain_until_ready(stream).is_none()
    {
        // Reconnect cleanly when adversarial framing caused the server to drop the session
        *guard = None;
    }
});
