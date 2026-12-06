//! Native Zero-Dependency HTTP/2 (RFC 7540) + HPACK (RFC 7541) + gRPC Server (`:4317`).
//!
//! Speaks standard wire-level **gRPC over HTTP/2 (`h2c` prior knowledge & TLS 1.3 ALPN `h2`)**
//! with ZERO `tokio`/`tonic`/`hyper` transitive bloat and ZERO CVEs:
//! 1. **OTLP/gRPC (`:4317`)** — `/opentelemetry.proto.collector.trace.v1.TraceService/Export`
//!    Direct binary Protobuf `ExportTraceServiceRequest` ingestion into TrajectDB's Group Commit WAL!
//! 2. **Apache Arrow Flight & Flight SQL gRPC** — `/arrow.flight.protocol.FlightService/{GetFlightInfo,DoGet,GetSchema,ListFlights,Handshake}`
//!    Speaks standard `google.protobuf.Any`-wrapped **Arrow Flight SQL** (`CommandStatementQuery`,
//!    `CommandGetCatalogs`, `CommandGetDbSchemas`, `CommandGetTables`, `CommandGetSqlInfo`,
//!    `CommandGetTableTypes`) AND legacy raw-SQL Flight tickets, streaming zero-copy Arrow IPC
//!    `FlightData` RecordBatches straight to DuckDB, Spark, Ray, PyArrow, JDBC / DataGrip / Tableau!
//! 3. **Kubernetes gRPC Health Check** — `/grpc.health.v1.Health/Check`
//!
//! Enforces identical API-key authentication, RBAC role scoping, TLS 1.3/mTLS, and graceful drain!

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use arrow_array::builder::{
    BinaryBuilder, BooleanBuilder, Float64Builder, Int32Builder, Int64Builder, ListBuilder,
    StringBuilder, UInt32Builder,
};
use arrow_array::{ArrayRef, RecordBatch, UnionArray};
use arrow_ipc::writer::{write_message, DictionaryTracker, IpcDataGenerator, IpcWriteOptions};
use arrow_schema::{DataType, Field, Fields, Schema, UnionFields, UnionMode};

use crate::codec::json::JsonValue;
use crate::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use crate::crypto::blake3::hmac_sha256;
use crate::crypto::tls::{MaybeTlsStream, TlsServerConfig};
use crate::engine::TrajectDb;
use crate::error::{DbError, Result};
use crate::ingest::otlp::parse_otlp_protobuf;
use crate::storage::kernel_io::{tune_tcp_listener, tune_tcp_stream};

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x0;
const FRAME_HEADERS: u8 = 0x1;
const FRAME_RST_STREAM: u8 = 0x3;
const FRAME_SETTINGS: u8 = 0x4;
const FRAME_PING: u8 = 0x6;
const FRAME_GOAWAY: u8 = 0x7;
const FRAME_WINDOW_UPDATE: u8 = 0x8;
const FRAME_CONTINUATION: u8 = 0x9;

const FLAG_END_STREAM: u8 = 0x1;
const FLAG_ACK: u8 = 0x1;
const FLAG_END_HEADERS: u8 = 0x4;
const FLAG_PADDED: u8 = 0x8;
const FLAG_PRIORITY: u8 = 0x20;

const MAX_H2_FRAME_SIZE: usize = 4 * 1024 * 1024;
const MAX_GRPC_MSG_BYTES: usize = 32 * 1024 * 1024;
const MAX_FLIGHT_RESULT_ROWS: usize = 500_000;
const MAX_FLIGHT_RESPONSE_BYTES: usize = 64 * 1024 * 1024;

// Standard gRPC status codes
const GRPC_OK: u32 = 0;
const GRPC_INVALID_ARGUMENT: u32 = 3;
const GRPC_DEADLINE_EXCEEDED: u32 = 4;
const GRPC_PERMISSION_DENIED: u32 = 7;
const GRPC_RESOURCE_EXHAUSTED: u32 = 8;
const GRPC_UNIMPLEMENTED: u32 = 12;
const GRPC_INTERNAL: u32 = 13;
const GRPC_UNAVAILABLE: u32 = 14;
const GRPC_UNAUTHENTICATED: u32 = 16;

/// Configuration for the native HTTP/2 + gRPC server (OTLP `:4317` + Arrow Flight + Health).
#[derive(Clone)]
pub struct GrpcServerConfig {
    pub bind_addr: String,
    pub workers: usize,
    pub tls: Option<TlsServerConfig>,
}

impl GrpcServerConfig {
    pub fn new(bind_addr: impl Into<String>) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            workers: 16,
            tls: None,
        }
    }
}

pub struct GrpcServerHandle {
    pub addr: String,
    pub requests_total: Arc<AtomicU64>,
    draining: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    accept_join: Option<thread::JoinHandle<()>>,
    worker_joins: Vec<thread::JoinHandle<()>>,
}

impl GrpcServerHandle {
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::SeqCst);
    }

    pub fn stop(mut self) {
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(j) = self.accept_join.take() {
            let _ = j.join();
        }
        for w in self.worker_joins.drain(..) {
            let _ = w.join();
        }
    }
}

impl Drop for GrpcServerHandle {
    fn drop(&mut self) {
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        if let Some(j) = self.accept_join.take() {
            let _ = j.join();
        }
        for w in self.worker_joins.drain(..) {
            let _ = w.join();
        }
    }
}

/// Spawn a live native HTTP/2 + gRPC server serving OTLP/gRPC (`:4317`), Arrow Flight gRPC,
/// and standard gRPC Health Checks over cleartext `h2c` or TLS 1.3/mTLS `h2`.
pub fn spawn_grpc_server(db: TrajectDb, cfg: GrpcServerConfig) -> Result<GrpcServerHandle> {
    let listener = TcpListener::bind(&cfg.bind_addr)?;
    tune_tcp_listener(&listener);
    let addr = listener.local_addr()?.to_string();
    listener.set_nonblocking(true)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let draining = Arc::new(AtomicBool::new(false));
    let requests_total = Arc::new(AtomicU64::new(0));
    let num_workers = cfg.workers.clamp(2, 128);
    let mut secret_bytes = [0u8; 32];
    if getrandom::getrandom(&mut secret_bytes).is_err() {
        let seed = crate::model::ids::now_unix_nanos().to_le_bytes();
        secret_bytes = hmac_sha256(b"trajectdb-flight-ticket-fallback", &seed);
    }
    let ticket_secret = Arc::new(secret_bytes);

    let (tx, rx) = mpsc::sync_channel::<TcpStream>(num_workers * 8);
    let rx = Arc::new(Mutex::new(rx));
    let mut worker_joins = Vec::with_capacity(num_workers);

    let grpc_tls = cfg.tls.as_ref().map(|t| t.with_h2_alpn());
    for wi in 0..num_workers {
        let rx_w = rx.clone();
        let db_w = db.clone();
        let tls_w = grpc_tls.clone();
        let sd_w = shutdown.clone();
        let dr_w = draining.clone();
        let reqs_w = requests_total.clone();
        let secret_w = ticket_secret.clone();
        let j = thread::Builder::new()
            .name(format!("trajectdb-grpc-w{wi}"))
            .spawn(move || loop {
                let s = {
                    let Ok(lock) = rx_w.lock() else {
                        break;
                    };
                    match lock.recv() {
                        Ok(s) => s,
                        Err(_) => break,
                    }
                };
                let db_c = db_w.clone();
                let tls_c = tls_w.clone();
                let sd_c = sd_w.clone();
                let dr_c = dr_w.clone();
                let reqs_c = reqs_w.clone();
                let secret_c = secret_w.clone();
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                    tune_tcp_stream(&s);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
                    let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
                    let transport = match tls_c {
                        Some(tcfg) => match tcfg.accept_with_deadline(
                            s,
                            Instant::now() + Duration::from_secs(10),
                        ) {
                            Ok(ts) => ts,
                            Err(_) => return,
                        },
                        None => MaybeTlsStream::Plain(s),
                    };
                    handle_h2_connection(transport, &db_c, &sd_c, &dr_c, &reqs_c, &secret_c);
                }));
            })?;
        worker_joins.push(j);
    }

    let sd_a = shutdown.clone();
    let dr_a = draining.clone();
    let accept_join = thread::Builder::new()
        .name("trajectdb-grpc-accept".into())
        .spawn(move || {
            while !sd_a.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if dr_a.load(Ordering::SeqCst) {
                            drop(stream);
                            continue;
                        }
                        let _ = stream.set_nonblocking(false);
                        let _ = tx.try_send(stream);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => {
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
            drop(tx);
        })?;

    Ok(GrpcServerHandle {
        addr,
        requests_total,
        draining,
        shutdown,
        accept_join: Some(accept_join),
        worker_joins,
    })
}

// ── RFC 7540 HTTP/2 Connection Loop ──────────────────────────────────────────────────────────────

struct StreamState {
    headers: HashMap<String, String>,
    header_block: Vec<u8>,
    headers_complete: bool,
    end_stream: bool,
    principal: Option<crate::engine::AuthenticatedPrincipal>,
    is_health_check: bool,
    data: Vec<u8>,
}

/// Immediately authenticate an HTTP/2 gRPC stream as soon as `FLAG_END_HEADERS` completes
/// (BEFORE buffering any `DATA` frames) to eliminate pre-auth memory DoS (P1-5).
fn authorize_h2_stream_on_end_headers<W: Write>(
    w: &mut W,
    stream_id: u32,
    entry: &mut StreamState,
    db: &TrajectDb,
    draining: &AtomicBool,
) -> std::io::Result<bool> {
    entry.headers_complete = true;
    let path = entry.headers.get(":path").map(|s| s.as_str()).unwrap_or("");
    if path == "/grpc.health.v1.Health/Check" {
        entry.is_health_check = true;
        return Ok(true);
    }
    if draining.load(Ordering::SeqCst) {
        send_grpc_error(w, stream_id, GRPC_UNAVAILABLE, "server is draining")?;
        return Ok(false);
    }
    let api_key = extract_grpc_api_key(&entry.headers);
    match db.authenticate_http_bearer(api_key.as_deref()) {
        Ok(p) => {
            entry.principal = Some(p);
            Ok(true)
        }
        Err(crate::engine::HttpAuthFailure::Unauthorized(msg)) => {
            send_grpc_error(w, stream_id, GRPC_UNAUTHENTICATED, &msg)?;
            Ok(false)
        }
        Err(crate::engine::HttpAuthFailure::Forbidden(msg)) => {
            send_grpc_error(w, stream_id, GRPC_PERMISSION_DENIED, &msg)?;
            Ok(false)
        }
        Err(crate::engine::HttpAuthFailure::Unavailable(msg)) => {
            send_grpc_error(w, stream_id, GRPC_UNAVAILABLE, &msg)?;
            Ok(false)
        }
    }
}

type H2Frame = (u8, u8, u32, Vec<u8>);

fn read_h2_frame<R: Read>(r: &mut R) -> std::io::Result<Option<H2Frame>> {
    let mut hdr = [0u8; 9];
    match r.read_exact(&mut hdr) {
        Ok(()) => {}
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::WouldBlock
                    | std::io::ErrorKind::TimedOut
                    | std::io::ErrorKind::ConnectionReset
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(e),
    }
    let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
    let ftype = hdr[3];
    let flags = hdr[4];
    let stream_id = u32::from_be_bytes([hdr[5] & 0x7f, hdr[6], hdr[7], hdr[8]]);
    if len > MAX_H2_FRAME_SIZE {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "HTTP/2 frame exceeds maximum frame size",
        ));
    }
    let mut payload = vec![0u8; len];
    if len > 0 {
        r.read_exact(&mut payload)?;
    }
    Ok(Some((ftype, flags, stream_id, payload)))
}

fn write_h2_frame<W: Write>(
    w: &mut W,
    ftype: u8,
    flags: u8,
    stream_id: u32,
    payload: &[u8],
) -> std::io::Result<()> {
    let len = payload.len();
    let hdr = [
        ((len >> 16) & 0xff) as u8,
        ((len >> 8) & 0xff) as u8,
        (len & 0xff) as u8,
        ftype,
        flags,
        ((stream_id >> 24) & 0x7f) as u8,
        ((stream_id >> 16) & 0xff) as u8,
        ((stream_id >> 8) & 0xff) as u8,
        (stream_id & 0xff) as u8,
    ];
    w.write_all(&hdr)?;
    if !payload.is_empty() {
        w.write_all(payload)?;
    }
    Ok(())
}

fn handle_h2_connection(
    mut stream: MaybeTlsStream,
    db: &TrajectDb,
    shutdown: &AtomicBool,
    draining: &AtomicBool,
    requests_total: &AtomicU64,
    ticket_secret: &[u8; 32],
) {
    const MAX_HEADER_BLOCK_BYTES: usize = 64 * 1024;
    const MAX_DECODED_HEADERS_PER_STREAM: usize = 64;
    const MAX_DECODED_HEADER_BYTES_PER_STREAM: usize = 64 * 1024;
    const MAX_OPEN_STREAMS: usize = 64;
    const MAX_CONN_BUFFERED_BYTES: usize = 32 * 1024 * 1024;
    const MAX_HEALTH_CHECK_DATA_BYTES: usize = 64 * 1024;
    // Enforce overall connection deadline BEFORE reading the 24-byte preface and before EVERY frame read!
    let conn_deadline = std::time::Instant::now() + Duration::from_secs(120);
    if crate::server::http::update_socket_deadline(&stream, conn_deadline).is_err() {
        return;
    }
    let mut preface = [0u8; 24];
    if stream.read_exact(&mut preface).is_err() || &preface != H2_PREFACE {
        return;
    }
    // Send server SETTINGS: MAX_FRAME_SIZE = 1 MiB, INITIAL_WINDOW_SIZE = 16 MiB
    let mut settings = Vec::with_capacity(12);
    settings.extend_from_slice(&4u16.to_be_bytes()); // SETTINGS_INITIAL_WINDOW_SIZE
    settings.extend_from_slice(&(16u32 * 1024 * 1024).to_be_bytes());
    settings.extend_from_slice(&5u16.to_be_bytes()); // SETTINGS_MAX_FRAME_SIZE
    settings.extend_from_slice(&(1024u32 * 1024).to_be_bytes());
    if write_h2_frame(&mut stream, FRAME_SETTINGS, 0, 0, &settings).is_err() {
        return;
    }
    // Connection-level flow-control window boost (+16 MiB)
    let _ = write_h2_frame(
        &mut stream,
        FRAME_WINDOW_UPDATE,
        0,
        0,
        &(16u32 * 1024 * 1024).to_be_bytes(),
    );
    let _ = stream.flush();

    let mut dyn_table: Vec<(String, String)> = Vec::new();
    let mut streams: HashMap<u32, StreamState> = HashMap::new();
    let mut total_conn_buffered_bytes: usize = 0;

    while !shutdown.load(Ordering::SeqCst) {
        if std::time::Instant::now() >= conn_deadline
            || crate::server::http::update_socket_deadline(&stream, conn_deadline).is_err()
        {
            break;
        }
        let frame = match read_h2_frame(&mut stream) {
            Ok(Some(f)) => f,
            _ => break,
        };
        let (ftype, flags, sid, payload) = frame;
        match ftype {
            FRAME_SETTINGS => {
                if (flags & FLAG_ACK) == 0 {
                    let _ = write_h2_frame(&mut stream, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                    let _ = stream.flush();
                }
            }
            FRAME_PING => {
                if (flags & FLAG_ACK) == 0 && payload.len() == 8 {
                    let _ = write_h2_frame(&mut stream, FRAME_PING, FLAG_ACK, 0, &payload);
                    let _ = stream.flush();
                }
            }
            FRAME_WINDOW_UPDATE => {}
            FRAME_RST_STREAM => {
                if let Some(removed) = streams.remove(&sid) {
                    total_conn_buffered_bytes =
                        total_conn_buffered_bytes.saturating_sub(removed.data.len());
                }
            }
            FRAME_GOAWAY => break,
            FRAME_HEADERS => {
                if sid == 0 {
                    break;
                }
                if !streams.contains_key(&sid) && streams.len() >= MAX_OPEN_STREAMS {
                    break;
                }
                let mut slice = payload.as_slice();
                let mut pad_len = 0usize;
                if (flags & FLAG_PADDED) != 0 {
                    if slice.is_empty() {
                        break;
                    }
                    pad_len = slice[0] as usize;
                    slice = &slice[1..];
                }
                if (flags & FLAG_PRIORITY) != 0 {
                    if slice.len() < 5 {
                        break;
                    }
                    slice = &slice[5..];
                }
                if pad_len > slice.len() {
                    break;
                }
                let frag = &slice[..slice.len() - pad_len];
                let entry = streams.entry(sid).or_insert_with(|| StreamState {
                    headers: HashMap::new(),
                    header_block: Vec::new(),
                    headers_complete: false,
                    end_stream: false,
                    principal: None,
                    is_health_check: false,
                    data: Vec::new(),
                });
                if entry.header_block.len().saturating_add(frag.len()) > MAX_HEADER_BLOCK_BYTES {
                    break;
                }
                entry.header_block.extend_from_slice(frag);
                if (flags & FLAG_END_STREAM) != 0 {
                    entry.end_stream = true;
                }
                let mut dispatch_now = false;
                if (flags & FLAG_END_HEADERS) != 0 {
                    let hb = std::mem::take(&mut entry.header_block);
                    decode_hpack_block(&hb, &mut dyn_table, &mut entry.headers);
                    let hdr_bytes: usize = entry
                        .headers
                        .iter()
                        .map(|(k, v)| k.len().saturating_add(v.len()))
                        .sum();
                    if entry.headers.len() > MAX_DECODED_HEADERS_PER_STREAM
                        || hdr_bytes > MAX_DECODED_HEADER_BYTES_PER_STREAM
                    {
                        break;
                    }
                    match authorize_h2_stream_on_end_headers(
                        &mut stream,
                        sid,
                        entry,
                        db,
                        draining,
                    ) {
                        Ok(true) => {
                            dispatch_now = entry.end_stream;
                        }
                        Ok(false) => {
                            if let Some(removed) = streams.remove(&sid) {
                                total_conn_buffered_bytes = total_conn_buffered_bytes
                                    .saturating_sub(removed.data.len());
                            }
                            continue;
                        }
                        Err(_) => break,
                    }
                }
                if dispatch_now
                    && let Some(st) = streams.remove(&sid)
                {
                    total_conn_buffered_bytes =
                        total_conn_buffered_bytes.saturating_sub(st.data.len());
                    requests_total.fetch_add(1, Ordering::Relaxed);
                    if dispatch_grpc_stream(&mut stream, sid, st, db, draining, ticket_secret)
                        .is_err()
                    {
                        break;
                    }
                }
            }
            FRAME_CONTINUATION => {
                let mut dispatch_now = false;
                let mut drop_stream = false;
                if let Some(entry) = streams.get_mut(&sid) {
                    if entry.header_block.len().saturating_add(payload.len())
                        > MAX_HEADER_BLOCK_BYTES
                    {
                        break;
                    }
                    entry.header_block.extend_from_slice(&payload);
                    if (flags & FLAG_END_HEADERS) != 0 {
                        let hb = std::mem::take(&mut entry.header_block);
                        decode_hpack_block(&hb, &mut dyn_table, &mut entry.headers);
                        let hdr_bytes: usize = entry
                            .headers
                            .iter()
                            .map(|(k, v)| k.len().saturating_add(v.len()))
                            .sum();
                        if entry.headers.len() > MAX_DECODED_HEADERS_PER_STREAM
                            || hdr_bytes > MAX_DECODED_HEADER_BYTES_PER_STREAM
                        {
                            break;
                        }
                        match authorize_h2_stream_on_end_headers(
                            &mut stream,
                            sid,
                            entry,
                            db,
                            draining,
                        ) {
                            Ok(true) => {
                                dispatch_now = entry.end_stream;
                            }
                            Ok(false) => {
                                drop_stream = true;
                            }
                            Err(_) => break,
                        }
                    }
                }
                if drop_stream {
                    if let Some(removed) = streams.remove(&sid) {
                        total_conn_buffered_bytes =
                            total_conn_buffered_bytes.saturating_sub(removed.data.len());
                    }
                    continue;
                }
                if dispatch_now
                    && let Some(st) = streams.remove(&sid)
                {
                    total_conn_buffered_bytes =
                        total_conn_buffered_bytes.saturating_sub(st.data.len());
                    requests_total.fetch_add(1, Ordering::Relaxed);
                    if dispatch_grpc_stream(&mut stream, sid, st, db, draining, ticket_secret)
                        .is_err()
                    {
                        break;
                    }
                }
            }
            FRAME_DATA => {
                if sid == 0 {
                    break;
                }
                let mut slice = payload.as_slice();
                if (flags & FLAG_PADDED) != 0 {
                    if slice.is_empty() {
                        break;
                    }
                    let pad = slice[0] as usize;
                    slice = &slice[1..];
                    if pad > slice.len() {
                        break;
                    }
                    slice = &slice[..slice.len() - pad];
                }
                enum DataCheck {
                    IgnoreClosed,
                    ProtocolViolation,
                    StreamTooBig,
                    ConnTooBig,
                    Accepted,
                }
                let check = if let Some(entry) = streams.get_mut(&sid) {
                    let max_stream_bytes = if entry.is_health_check {
                        MAX_HEALTH_CHECK_DATA_BYTES
                    } else {
                        MAX_GRPC_MSG_BYTES
                    };
                    if !entry.headers_complete {
                        DataCheck::ProtocolViolation
                    } else if entry.data.len().saturating_add(slice.len()) > max_stream_bytes {
                        DataCheck::StreamTooBig
                    } else if total_conn_buffered_bytes.saturating_add(slice.len())
                        > MAX_CONN_BUFFERED_BYTES
                    {
                        DataCheck::ConnTooBig
                    } else {
                        entry.data.extend_from_slice(slice);
                        total_conn_buffered_bytes =
                            total_conn_buffered_bytes.saturating_add(slice.len());
                        DataCheck::Accepted
                    }
                } else {
                    DataCheck::IgnoreClosed
                };
                match check {
                    DataCheck::IgnoreClosed => continue,
                    DataCheck::ProtocolViolation => break,
                    DataCheck::StreamTooBig => {
                        if let Some(removed) = streams.remove(&sid) {
                            total_conn_buffered_bytes =
                                total_conn_buffered_bytes.saturating_sub(removed.data.len());
                        }
                        let _ = send_grpc_error(
                            &mut stream,
                            sid,
                            GRPC_INVALID_ARGUMENT,
                            "gRPC request exceeds 32 MiB limit",
                        );
                        continue;
                    }
                    DataCheck::ConnTooBig => {
                        if let Some(removed) = streams.remove(&sid) {
                            total_conn_buffered_bytes =
                                total_conn_buffered_bytes.saturating_sub(removed.data.len());
                        }
                        let _ = send_grpc_error(
                            &mut stream,
                            sid,
                            GRPC_RESOURCE_EXHAUSTED,
                            "gRPC connection buffer exceeds 32 MiB limit",
                        );
                        continue;
                    }
                    DataCheck::Accepted => {
                        if !slice.is_empty() {
                            let inc = (slice.len() as u32).to_be_bytes();
                            let _ = write_h2_frame(&mut stream, FRAME_WINDOW_UPDATE, 0, 0, &inc);
                            let _ = write_h2_frame(&mut stream, FRAME_WINDOW_UPDATE, 0, sid, &inc);
                        }
                    }
                }
                if (flags & FLAG_END_STREAM) != 0
                    && let Some(st) = streams.remove(&sid)
                {
                    total_conn_buffered_bytes =
                        total_conn_buffered_bytes.saturating_sub(st.data.len());
                    requests_total.fetch_add(1, Ordering::Relaxed);
                    if dispatch_grpc_stream(&mut stream, sid, st, db, draining, ticket_secret)
                        .is_err()
                    {
                        break;
                    }
                }
            }
            _ => {}
        }
    }
}

// ── gRPC Framing & Service Dispatch ──────────────────────────────────────────────────────────────

fn unpack_grpc_message(data: &[u8]) -> Result<&[u8]> {
    if data.len() < 5 {
        return Err(DbError::InvalidArgument(
            "truncated gRPC 5-byte length-prefixed frame".into(),
        ));
    }
    let compressed = data[0];
    if compressed != 0 {
        return Err(DbError::InvalidArgument(
            "compressed gRPC frames (grpc-encoding != identity) are unsupported".into(),
        ));
    }
    let msg_len = u32::from_be_bytes([data[1], data[2], data[3], data[4]]) as usize;
    let end = 5usize
        .checked_add(msg_len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "gRPC message length {msg_len} exceeds payload {}",
                data.len() - 5
            ))
        })?;
    Ok(&data[5..end])
}

fn pack_grpc_message(proto: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + proto.len());
    out.push(0); // uncompressed
    out.extend_from_slice(&(proto.len() as u32).to_be_bytes());
    out.extend_from_slice(proto);
    out
}

fn extract_grpc_api_key(headers: &HashMap<String, String>) -> Option<String> {
    if let Some(auth) = headers.get("authorization") {
        let trimmed = auth.trim();
        if trimmed.len() > 7 && trimmed[..7].eq_ignore_ascii_case("bearer ") {
            return Some(trimmed[7..].trim().to_string());
        }
        return Some(trimmed.to_string());
    }
    headers.get("x-api-key").map(|s| s.trim().to_string())
}

fn send_grpc_response_messages<W: Write>(
    w: &mut W,
    stream_id: u32,
    messages: &[Vec<u8>],
    status_code: u32,
    status_msg: Option<&str>,
) -> std::io::Result<()> {
    // 1. Initial response HEADERS (`:status: 200`, `content-type: application/grpc`)
    let mut hdrs = Vec::with_capacity(48);
    hpack_encode_indexed_status_200(&mut hdrs);
    hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
    write_h2_frame(w, FRAME_HEADERS, FLAG_END_HEADERS, stream_id, &hdrs)?;

    // 2. DATA frames (chunked into <= 256 KiB HTTP/2 frames)
    for msg in messages {
        let framed = pack_grpc_message(msg);
        for chunk in framed.chunks(256 * 1024) {
            write_h2_frame(w, FRAME_DATA, 0, stream_id, chunk)?;
        }
    }

    // 3. Trailing HEADERS (`grpc-status`, optional `grpc-message`) with END_STREAM | END_HEADERS
    let mut trailers = Vec::with_capacity(64);
    hpack_encode_literal(&mut trailers, "grpc-status", &status_code.to_string());
    if let Some(m) = status_msg {
        hpack_encode_literal(&mut trailers, "grpc-message", &percent_encode_grpc_msg(m));
    }
    write_h2_frame(
        w,
        FRAME_HEADERS,
        FLAG_END_STREAM | FLAG_END_HEADERS,
        stream_id,
        &trailers,
    )?;
    w.flush()
}

fn send_grpc_error<W: Write>(
    w: &mut W,
    stream_id: u32,
    code: u32,
    msg: &str,
) -> std::io::Result<()> {
    let mut trailers = Vec::with_capacity(96);
    hpack_encode_indexed_status_200(&mut trailers);
    hpack_encode_literal(&mut trailers, "content-type", "application/grpc");
    hpack_encode_literal(&mut trailers, "grpc-status", &code.to_string());
    hpack_encode_literal(&mut trailers, "grpc-message", &percent_encode_grpc_msg(msg));
    write_h2_frame(
        w,
        FRAME_HEADERS,
        FLAG_END_STREAM | FLAG_END_HEADERS,
        stream_id,
        &trailers,
    )?;
    w.flush()
}

fn pb_find_bytes_field(msg: &[u8], target_field: u32) -> Result<Vec<u8>> {
    let mut r = ProtoReader::new(msg);
    while let Some((field, wire)) = r.read_tag()? {
        if field == target_field && wire == WireType::LengthDelimited {
            return Ok(r.read_bytes()?.to_vec());
        }
        r.skip(wire)?;
    }
    Ok(Vec::new())
}

// ── Apache Arrow Flight SQL Protocol Support (`arrow.flight.protocol.sql.*`) ─────────────────────

const TYPE_URL_PREFIX: &str = "type.googleapis.com/";
pub const FLIGHT_SQL_CMD_STATEMENT_QUERY: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandStatementQuery";
pub const FLIGHT_SQL_TICKET_STATEMENT_QUERY: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.TicketStatementQuery";
pub const FLIGHT_SQL_CMD_GET_CATALOGS: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetCatalogs";
pub const FLIGHT_SQL_CMD_GET_DB_SCHEMAS: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetDbSchemas";
pub const FLIGHT_SQL_CMD_GET_TABLES: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetTables";
pub const FLIGHT_SQL_CMD_GET_TABLE_TYPES: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetTableTypes";
pub const FLIGHT_SQL_CMD_GET_SQL_INFO: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandGetSqlInfo";
pub const FLIGHT_CMD_RL_ROLLOUT_FOREST_PREFIX: &str = "rl_rollout_forest:";

const TICKET_MAGIC: &[u8; 4] = b"TFS1";
const TICKET_KIND_QUERY: u8 = 1;
const TICKET_KIND_CATALOGS: u8 = 2;
const TICKET_KIND_DB_SCHEMAS: u8 = 3;
const TICKET_KIND_TABLES: u8 = 4;
const TICKET_KIND_SQL_INFO: u8 = 5;
const TICKET_KIND_TABLE_TYPES: u8 = 6;
const TICKET_KIND_RL_ROLLOUT_FOREST: u8 = 7;

const FLIGHT_BATCH_ROWS: usize = 4096;

#[derive(Debug, Clone)]
struct ParsedFlightDescriptor {
    cmd: Vec<u8>,
    path: Vec<String>,
}

#[derive(Debug, Clone)]
enum FlightCommand {
    StatementQuery {
        sql: String,
        is_flight_sql: bool,
    },
    GetCatalogs,
    GetDbSchemas {
        catalog: Option<String>,
        schema_filter: Option<String>,
        raw_proto: Vec<u8>,
    },
    GetTables {
        catalog: Option<String>,
        schema_filter: Option<String>,
        table_filter: Option<String>,
        table_types: Vec<String>,
        include_schema: bool,
        raw_proto: Vec<u8>,
    },
    GetSqlInfo {
        requested_ids: Vec<u32>,
        raw_proto: Vec<u8>,
    },
    GetTableTypes,
    RlRolloutForest {
        spec: String,
        query: crate::rl::forest_io::RolloutForestQuery,
    },
}

fn ct_eq_32(a: &[u8], b: &[u8]) -> bool {
    if a.len() != 32 || b.len() != 32 {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn sign_flight_ticket(secret: &[u8; 32], kind: u8, role: Option<&str>, payload: &[u8]) -> Vec<u8> {
    let role_bytes = role.unwrap_or("").as_bytes();
    let role_len = role_bytes.len().min(u16::MAX as usize);
    let mut buf = Vec::with_capacity(4 + 1 + 2 + role_len + 4 + payload.len() + 32);
    buf.extend_from_slice(TICKET_MAGIC);
    buf.push(kind);
    buf.extend_from_slice(&(role_len as u16).to_be_bytes());
    buf.extend_from_slice(&role_bytes[..role_len]);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    let mac = hmac_sha256(secret, &buf);
    buf.extend_from_slice(&mac);
    buf
}

fn verify_flight_ticket(
    secret: &[u8; 32],
    raw: &[u8],
    expected_role: Option<&str>,
) -> Result<(u8, Vec<u8>)> {
    if raw.len() < 43 || &raw[..4] != TICKET_MAGIC {
        return Err(DbError::InvalidArgument(
            "invalid Arrow Flight SQL ticket envelope".into(),
        ));
    }
    let body_end = raw.len() - 32;
    let expected_mac = hmac_sha256(secret, &raw[..body_end]);
    if !ct_eq_32(&expected_mac, &raw[body_end..]) {
        return Err(DbError::InvalidArgument(
            "permission denied: Arrow Flight SQL ticket signature verification failed".into(),
        ));
    }
    let kind = raw[4];
    let role_len = u16::from_be_bytes([raw[5], raw[6]]) as usize;
    let role_start = 7usize;
    let role_end = role_start
        .checked_add(role_len)
        .filter(|&re| re.checked_add(4).is_some_and(|e| e <= body_end))
        .ok_or_else(|| {
            DbError::InvalidArgument("malformed Arrow Flight SQL ticket role field".into())
        })?;
    let ticket_role = std::str::from_utf8(&raw[role_start..role_end]).map_err(|_| {
        DbError::InvalidArgument("invalid UTF-8 in Arrow Flight SQL ticket role field".into())
    })?;
    if ticket_role != expected_role.unwrap_or("") {
        return Err(DbError::PermissionDenied(
            "permission denied: Arrow Flight SQL ticket role mismatch".into(),
        ));
    }
    let payload_len = u32::from_be_bytes(raw[role_end..role_end + 4].try_into().unwrap()) as usize;
    let payload_start = role_end + 4;
    if payload_start.checked_add(payload_len) != Some(body_end) {
        return Err(DbError::InvalidArgument(
            "malformed Arrow Flight SQL ticket payload length".into(),
        ));
    }
    Ok((kind, raw[payload_start..body_end].to_vec()))
}

fn encode_pb_any(type_url: &str, value: &[u8]) -> Vec<u8> {
    let mut pw = ProtoWriter::new();
    pw.write_string(1, type_url);
    if !value.is_empty() {
        pw.write_bytes(2, value);
    }
    pw.into_bytes()
}

fn parse_pb_any(data: &[u8]) -> Option<(String, Vec<u8>)> {
    let mut r = ProtoReader::new(data);
    let mut type_url: Option<String> = None;
    let mut value: Vec<u8> = Vec::new();
    while let Ok(Some((field, wire))) = r.read_tag() {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                type_url = r.read_string().ok();
            }
            (2, WireType::LengthDelimited) => {
                value = r.read_bytes().ok()?.to_vec();
            }
            _ => {
                if r.skip(wire).is_err() {
                    return None;
                }
            }
        }
    }
    let tu = type_url?;
    if tu.starts_with("type.googleapis.com/arrow.flight.protocol.")
        || tu.starts_with("arrow.flight.protocol.")
    {
        Some((tu, value))
    } else {
        None
    }
}

fn parse_flight_descriptor(msg: &[u8]) -> Result<ParsedFlightDescriptor> {
    let mut r = ProtoReader::new(msg);
    let mut cmd = Vec::new();
    let mut path = Vec::new();
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (2, WireType::LengthDelimited) => {
                cmd = r.read_bytes()?.to_vec();
            }
            (3, WireType::LengthDelimited) => {
                path.push(r.read_string()?);
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(ParsedFlightDescriptor { cmd, path })
}

fn parse_cmd_get_db_schemas(data: &[u8]) -> Result<(Option<String>, Option<String>)> {
    let mut r = ProtoReader::new(data);
    let mut catalog = None;
    let mut schema_filter = None;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => catalog = Some(r.read_string()?),
            (2, WireType::LengthDelimited) => schema_filter = Some(r.read_string()?),
            _ => r.skip(wire)?,
        }
    }
    Ok((catalog, schema_filter))
}

struct ParsedGetTables {
    catalog: Option<String>,
    schema_filter: Option<String>,
    table_filter: Option<String>,
    table_types: Vec<String>,
    include_schema: bool,
}

fn parse_cmd_get_tables(data: &[u8]) -> Result<ParsedGetTables> {
    let mut r = ProtoReader::new(data);
    let mut catalog = None;
    let mut schema_filter = None;
    let mut table_filter = None;
    let mut table_types = Vec::new();
    let mut include_schema = false;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => catalog = Some(r.read_string()?),
            (2, WireType::LengthDelimited) => schema_filter = Some(r.read_string()?),
            (3, WireType::LengthDelimited) => table_filter = Some(r.read_string()?),
            (4, WireType::LengthDelimited) => table_types.push(r.read_string()?),
            (5, WireType::Varint) => include_schema = r.read_varint()? != 0,
            _ => r.skip(wire)?,
        }
    }
    Ok(ParsedGetTables {
        catalog,
        schema_filter,
        table_filter,
        table_types,
        include_schema,
    })
}

fn parse_cmd_get_sql_info(data: &[u8]) -> Result<Vec<u32>> {
    let mut r = ProtoReader::new(data);
    let mut ids = Vec::new();
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::Varint) => ids.push(r.read_varint()? as u32),
            (1, WireType::LengthDelimited) => {
                // Packed repeated uint32 varints
                let packed = r.read_bytes()?;
                let mut pr = ProtoReader::new(packed);
                while !pr.is_eof() {
                    ids.push(pr.read_varint()? as u32);
                }
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(ids)
}

fn parse_flight_sql_any(type_url: &str, value: &[u8]) -> Result<FlightCommand> {
    let short = type_url.strip_prefix(TYPE_URL_PREFIX).unwrap_or(type_url);
    match short {
        "arrow.flight.protocol.sql.CommandStatementQuery" => {
            let mut r = ProtoReader::new(value);
            let mut sql = String::new();
            while let Some((field, wire)) = r.read_tag()? {
                if field == 1 && wire == WireType::LengthDelimited {
                    sql = r.read_string()?;
                } else {
                    r.skip(wire)?;
                }
            }
            let sql = sql.trim().to_string();
            if sql.is_empty() {
                return Err(DbError::InvalidArgument(
                    "CommandStatementQuery.query must not be empty".into(),
                ));
            }
            Ok(FlightCommand::StatementQuery {
                sql,
                is_flight_sql: true,
            })
        }
        "arrow.flight.protocol.sql.CommandGetCatalogs" => Ok(FlightCommand::GetCatalogs),
        "arrow.flight.protocol.sql.CommandGetDbSchemas" => {
            let (catalog, schema_filter) = parse_cmd_get_db_schemas(value)?;
            Ok(FlightCommand::GetDbSchemas {
                catalog,
                schema_filter,
                raw_proto: value.to_vec(),
            })
        }
        "arrow.flight.protocol.sql.CommandGetTables" => {
            let parsed = parse_cmd_get_tables(value)?;
            Ok(FlightCommand::GetTables {
                catalog: parsed.catalog,
                schema_filter: parsed.schema_filter,
                table_filter: parsed.table_filter,
                table_types: parsed.table_types,
                include_schema: parsed.include_schema,
                raw_proto: value.to_vec(),
            })
        }
        "arrow.flight.protocol.sql.CommandGetSqlInfo" => {
            let requested_ids = parse_cmd_get_sql_info(value)?;
            Ok(FlightCommand::GetSqlInfo {
                requested_ids,
                raw_proto: value.to_vec(),
            })
        }
        "arrow.flight.protocol.sql.CommandGetTableTypes" => Ok(FlightCommand::GetTableTypes),
        other => Err(DbError::InvalidArgument(format!(
            "unsupported Arrow Flight SQL command '{other}'"
        ))),
    }
}

fn decode_flight_descriptor_cmd(desc: &ParsedFlightDescriptor) -> Result<FlightCommand> {
    if !desc.cmd.is_empty() {
        if let Some((type_url, val)) = parse_pb_any(&desc.cmd) {
            return parse_flight_sql_any(&type_url, &val);
        }
        let sql = std::str::from_utf8(&desc.cmd)
            .map_err(|_| DbError::InvalidArgument("FlightDescriptor.cmd must be valid UTF-8 SQL or Flight SQL Any".into()))?
            .trim()
            .to_string();
        if sql.is_empty() {
            return Err(DbError::InvalidArgument(
                "FlightDescriptor.cmd must contain SQL query or Flight SQL command".into(),
            ));
        }
        if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_RL_ROLLOUT_FOREST_PREFIX) {
            let query = crate::rl::forest_io::parse_rollout_forest_ticket_params(spec)?;
            return Ok(FlightCommand::RlRolloutForest {
                spec: spec.to_string(),
                query,
            });
        }
        return Ok(FlightCommand::StatementQuery {
            sql,
            is_flight_sql: false,
        });
    }
    if let Some(tbl) = desc.path.last() {
        let clean = tbl.trim();
        if !clean.is_empty()
            && clean
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Ok(FlightCommand::StatementQuery {
                sql: format!("SELECT * FROM {clean}"),
                is_flight_sql: false,
            });
        }
    }
    Err(DbError::InvalidArgument(
        "FlightDescriptor must specify cmd (SQL / Flight SQL Any) or valid table path".into(),
    ))
}

fn validate_flight_readonly_sql(sql: &str) -> Result<()> {
    match crate::query::parser::parse_query(sql) {
        Ok(
            crate::query::ast::Statement::Select(_)
            | crate::query::ast::Statement::SetOp { .. }
            | crate::query::ast::Statement::Explain(_)
            | crate::query::ast::Statement::Stats
            | crate::query::ast::Statement::ShowTables,
        ) => Ok(()),
        Ok(_) => Err(DbError::InvalidArgument(
            "Arrow Flight strictly allows read-only SELECT queries".into(),
        )),
        Err(e) => Err(e),
    }
}

const MAX_FLIGHT_LIKE_PATTERN_CHARS: usize = 1024;
const MAX_FLIGHT_LIKE_VALUE_CHARS: usize = 4096;

/// Bounded 1D rolling DP SQL `LIKE` matcher (O(|pattern|) memory, <= 2 KiB; zero OOM DoS).
fn sql_like_match(value: &str, pattern: &str) -> bool {
    if pattern.chars().count() > MAX_FLIGHT_LIKE_PATTERN_CHARS
        || value.chars().count() > MAX_FLIGHT_LIKE_VALUE_CHARS
    {
        return false;
    }
    let v: Vec<char> = value.chars().collect();
    let p: Vec<char> = pattern.chars().collect();
    let m = p.len();
    let mut prev = vec![false; m + 1];
    let mut curr = vec![false; m + 1];
    prev[0] = true;
    for j in 1..=m {
        if p[j - 1] == '%' {
            prev[j] = prev[j - 1];
        }
    }
    for &vc in &v {
        curr[0] = false;
        for j in 1..=m {
            if p[j - 1] == '%' {
                curr[j] = curr[j - 1] || prev[j];
            } else if p[j - 1] == '_' || p[j - 1] == vc {
                curr[j] = prev[j - 1];
            } else {
                curr[j] = false;
            }
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[m]
}

fn encode_arrow_ipc_schema(schema: &Schema) -> Result<Vec<u8>> {
    let ipc_gen = IpcDataGenerator::default();
    let mut tracker = DictionaryTracker::new(false);
    let opts = IpcWriteOptions::default();
    let enc = ipc_gen.schema_to_bytes_with_dictionary_tracker(schema, &mut tracker, &opts);
    let mut out = Vec::new();
    write_message(&mut out, enc, &opts)
        .map_err(|e| DbError::Storage(format!("Arrow IPC schema encode error: {e}")))?;
    Ok(out)
}

fn encode_flight_data_messages(
    schema: &Arc<Schema>,
    batches: &[RecordBatch],
) -> Result<Vec<Vec<u8>>> {
    let ipc_gen = IpcDataGenerator::default();
    let mut tracker = DictionaryTracker::new(false);
    let opts = IpcWriteOptions::default();
    let mut msgs = Vec::with_capacity(1 + batches.len());

    // 1. Initial Schema FlightData (`data_header` = FlatBuffer Message, empty `data_body`)
    let schema_enc = ipc_gen.schema_to_bytes_with_dictionary_tracker(schema, &mut tracker, &opts);
    let mut schema_fd = ProtoWriter::new();
    schema_fd.write_bytes(2, &schema_enc.ipc_message);
    msgs.push(schema_fd.into_bytes());

    // 2. RecordBatch FlightData messages (`data_header` = FlatBuffer Message, `data_body` = IPC buffers)
    let mut total_bytes = msgs[0].len();
    let mut write_ctx = Default::default();
    for batch in batches {
        let (dicts, batch_enc) = ipc_gen
            .encode(batch, &mut tracker, &opts, &mut write_ctx)
            .map_err(|e| DbError::Storage(format!("Arrow Flight batch encode error: {e}")))?;
        for dict in dicts {
            let mut dfd = ProtoWriter::new();
            dfd.write_bytes(2, &dict.ipc_message);
            dfd.write_bytes(4, &dict.arrow_data);
            let bytes = dfd.into_bytes();
            total_bytes = total_bytes.saturating_add(bytes.len());
            if total_bytes > MAX_FLIGHT_RESPONSE_BYTES {
                return Err(DbError::ResourceExhausted(format!(
                    "Arrow Flight response exceeds {MAX_FLIGHT_RESPONSE_BYTES} byte safety limit"
                )));
            }
            msgs.push(bytes);
        }
        let mut bfd = ProtoWriter::new();
        bfd.write_bytes(2, &batch_enc.ipc_message);
        bfd.write_bytes(4, &batch_enc.arrow_data);
        let bytes = bfd.into_bytes();
        total_bytes = total_bytes.saturating_add(bytes.len());
        if total_bytes > MAX_FLIGHT_RESPONSE_BYTES {
            return Err(DbError::ResourceExhausted(format!(
                "Arrow Flight response exceeds {MAX_FLIGHT_RESPONSE_BYTES} byte safety limit"
            )));
        }
        msgs.push(bytes);
    }
    Ok(msgs)
}

#[derive(Clone, Copy, Debug)]
enum FlightColKind {
    Int64,
    Float64,
    Bool,
    Utf8,
    ListInt64,
    ListFloat64,
    ListUtf8,
}

fn infer_flight_col_kind(col_name: &str, rows: &[Vec<JsonValue>], col_idx: usize) -> FlightColKind {
    let mut saw_int = false;
    let mut saw_float = false;
    let mut saw_bool = false;
    let mut saw_str = false;
    let mut saw_arr = false;
    let mut arr_int = false;
    let mut arr_float = false;
    let mut arr_other = false;

    for r in rows {
        match r.get(col_idx) {
            None | Some(JsonValue::Null) => {}
            Some(JsonValue::Int(_)) => saw_int = true,
            Some(JsonValue::Float(_)) => saw_float = true,
            Some(JsonValue::Bool(_)) => saw_bool = true,
            Some(JsonValue::String(_)) | Some(JsonValue::Object(_)) => saw_str = true,
            Some(JsonValue::Array(elems)) => {
                saw_arr = true;
                for e in elems {
                    match e {
                        JsonValue::Null => {}
                        JsonValue::Int(_) => arr_int = true,
                        JsonValue::Float(_) => arr_float = true,
                        _ => arr_other = true,
                    }
                }
            }
        }
    }

    if saw_arr && !saw_int && !saw_float && !saw_bool && !saw_str {
        if arr_other {
            FlightColKind::ListUtf8
        } else if arr_float {
            FlightColKind::ListFloat64
        } else if arr_int {
            FlightColKind::ListInt64
        } else {
            FlightColKind::ListFloat64
        }
    } else if saw_arr || saw_str || (saw_bool && (saw_int || saw_float)) {
        FlightColKind::Utf8
    } else if saw_float {
        FlightColKind::Float64
    } else if saw_int {
        FlightColKind::Int64
    } else if saw_bool {
        FlightColKind::Bool
    } else {
        // Fallback heuristics for 0-row schemas
        let low = col_name.to_ascii_lowercase();
        if low.ends_with("_ns")
            || low.ends_with("_tokens")
            || low.ends_with("_count")
            || low == "count"
            || low == "cnt"
            || low == "version"
        {
            FlightColKind::Int64
        } else if low.ends_with("_usd")
            || low.ends_with("_ms")
            || low.ends_with("_rate")
            || low.ends_with("_pct")
            || low == "value_num"
            || low == "confidence"
        {
            FlightColKind::Float64
        } else if low.starts_with("is_") || low == "pass" || low == "value_bool" {
            FlightColKind::Bool
        } else {
            FlightColKind::Utf8
        }
    }
}

fn build_query_arrow_batches(
    columns: &[String],
    rows: &[Vec<JsonValue>],
    batch_rows: usize,
) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    if columns.is_empty() {
        return Err(DbError::InvalidArgument(
            "cannot build Arrow schema with 0 columns".into(),
        ));
    }
    let kinds: Vec<FlightColKind> = columns
        .iter()
        .enumerate()
        .map(|(ci, cname)| infer_flight_col_kind(cname, rows, ci))
        .collect();
    let mut fields = Vec::with_capacity(columns.len());
    for (name, &kind) in columns.iter().zip(kinds.iter()) {
        let dt = match kind {
            FlightColKind::Int64 => DataType::Int64,
            FlightColKind::Float64 => DataType::Float64,
            FlightColKind::Bool => DataType::Boolean,
            FlightColKind::Utf8 => DataType::Utf8,
            FlightColKind::ListInt64 => {
                DataType::List(Arc::new(Field::new("item", DataType::Int64, true)))
            }
            FlightColKind::ListFloat64 => {
                DataType::List(Arc::new(Field::new("item", DataType::Float64, true)))
            }
            FlightColKind::ListUtf8 => {
                DataType::List(Arc::new(Field::new("item", DataType::Utf8, true)))
            }
        };
        fields.push(Field::new(name, dt, true));
    }
    let schema = Arc::new(Schema::new(fields));
    if rows.is_empty() {
        return Ok((schema, Vec::new()));
    }

    let step = batch_rows.max(256);
    let mut batches = Vec::new();
    for chunk in rows.chunks(step) {
        let mut arrays: Vec<ArrayRef> = Vec::with_capacity(kinds.len());
        for (ci, &kind) in kinds.iter().enumerate() {
            let arr: ArrayRef = match kind {
                FlightColKind::Int64 => {
                    let mut b = Int64Builder::with_capacity(chunk.len());
                    for r in chunk {
                        match r.get(ci) {
                            Some(JsonValue::Int(i)) => b.append_value(*i),
                            _ => b.append_null(),
                        }
                    }
                    Arc::new(b.finish())
                }
                FlightColKind::Float64 => {
                    let mut b = Float64Builder::with_capacity(chunk.len());
                    for r in chunk {
                        match r.get(ci) {
                            Some(JsonValue::Float(f)) => b.append_value(*f),
                            Some(JsonValue::Int(i)) => b.append_value(*i as f64),
                            _ => b.append_null(),
                        }
                    }
                    Arc::new(b.finish())
                }
                FlightColKind::Bool => {
                    let mut b = BooleanBuilder::with_capacity(chunk.len());
                    for r in chunk {
                        match r.get(ci) {
                            Some(JsonValue::Bool(v)) => b.append_value(*v),
                            _ => b.append_null(),
                        }
                    }
                    Arc::new(b.finish())
                }
                FlightColKind::Utf8 => {
                    let mut b = StringBuilder::with_capacity(chunk.len(), chunk.len() * 16);
                    for r in chunk {
                        match r.get(ci) {
                            None | Some(JsonValue::Null) => b.append_null(),
                            Some(JsonValue::String(s)) => b.append_value(s),
                            Some(other) => {
                                b.append_value(sanitize_public_json(other).to_canonical_string())
                            }
                        }
                    }
                    Arc::new(b.finish())
                }
                FlightColKind::ListInt64 => {
                    let mut b = ListBuilder::new(Int64Builder::new());
                    for r in chunk {
                        match r.get(ci) {
                            Some(JsonValue::Array(elems)) => {
                                for e in elems {
                                    match e {
                                        JsonValue::Int(i) => b.values().append_value(*i),
                                        _ => b.values().append_null(),
                                    }
                                }
                                b.append(true);
                            }
                            _ => b.append(false),
                        }
                    }
                    Arc::new(b.finish())
                }
                FlightColKind::ListFloat64 => {
                    let mut b = ListBuilder::new(Float64Builder::new());
                    for r in chunk {
                        match r.get(ci) {
                            Some(JsonValue::Array(elems)) => {
                                for e in elems {
                                    match e {
                                        JsonValue::Float(f) => b.values().append_value(*f),
                                        JsonValue::Int(i) => b.values().append_value(*i as f64),
                                        _ => b.values().append_null(),
                                    }
                                }
                                b.append(true);
                            }
                            _ => b.append(false),
                        }
                    }
                    Arc::new(b.finish())
                }
                FlightColKind::ListUtf8 => {
                    let mut b = ListBuilder::new(StringBuilder::new());
                    for r in chunk {
                        match r.get(ci) {
                            Some(JsonValue::Array(elems)) => {
                                for e in elems {
                                    match e {
                                        JsonValue::Null => b.values().append_null(),
                                        JsonValue::String(s) => b.values().append_value(s),
                                        other => b.values().append_value(
                                            sanitize_public_json(other).to_canonical_string(),
                                        ),
                                    }
                                }
                                b.append(true);
                            }
                            _ => b.append(false),
                        }
                    }
                    Arc::new(b.finish())
                }
            };
            arrays.push(arr);
        }
        let batch = RecordBatch::try_new(schema.clone(), arrays)
            .map_err(|e| DbError::Storage(format!("Arrow Flight RecordBatch build error: {e}")))?;
        batches.push(batch);
    }
    Ok((schema, batches))
}

fn sanitize_public_json(v: &JsonValue) -> std::borrow::Cow<'_, JsonValue> {
    match v {
        JsonValue::Object(map) => {
            let needs_clean = map.iter().any(|(k, val)| {
                crate::model::ids::is_internal_raw_id_attr(k)
                    || matches!(sanitize_public_json(val), std::borrow::Cow::Owned(_))
            });
            if needs_clean {
                let cleaned: std::collections::BTreeMap<String, JsonValue> = map
                    .iter()
                    .filter(|(k, _)| !crate::model::ids::is_internal_raw_id_attr(k))
                    .map(|(k, val)| (k.clone(), sanitize_public_json(val).into_owned()))
                    .collect();
                return std::borrow::Cow::Owned(JsonValue::Object(cleaned));
            }
            std::borrow::Cow::Borrowed(v)
        }
        JsonValue::Array(arr) => {
            let needs_clean = arr
                .iter()
                .any(|el| matches!(sanitize_public_json(el), std::borrow::Cow::Owned(_)));
            if needs_clean {
                let cleaned: Vec<JsonValue> = arr
                    .iter()
                    .map(|el| sanitize_public_json(el).into_owned())
                    .collect();
                return std::borrow::Cow::Owned(JsonValue::Array(cleaned));
            }
            std::borrow::Cow::Borrowed(v)
        }
        _ => std::borrow::Cow::Borrowed(v),
    }
}

fn custom_col_type_to_arrow_dt(ty: &crate::storage::custom_tables::CustomColType) -> DataType {
    use crate::storage::custom_tables::CustomColType;
    match ty {
        CustomColType::Nullable(inner) | CustomColType::LowCardinality(inner) => {
            custom_col_type_to_arrow_dt(inner)
        }
        CustomColType::Int8
        | CustomColType::Int16
        | CustomColType::Int32
        | CustomColType::Int64
        | CustomColType::UInt8
        | CustomColType::UInt16
        | CustomColType::UInt32
        | CustomColType::UInt64
        | CustomColType::Date
        | CustomColType::Date32
        | CustomColType::DateTime(_)
        | CustomColType::DateTime64(_)
        | CustomColType::DateTime64Tz(_, _) => DataType::Int64,
        CustomColType::Float32
        | CustomColType::Float64
        | CustomColType::Decimal { .. } => DataType::Float64,
        CustomColType::Bool => DataType::Boolean,
        CustomColType::Vector(_) => {
            DataType::List(Arc::new(Field::new("item", DataType::Float64, true)))
        }
        CustomColType::Array(inner) => DataType::List(Arc::new(Field::new(
            "item",
            custom_col_type_to_arrow_dt(inner),
            true,
        ))),
        _ => DataType::Utf8,
    }
}

fn flight_builtin_table_schemas() -> Vec<(String, Arc<Schema>)> {
    let tables: Vec<(&str, Vec<(&str, DataType)>)> = vec![
        (
            "spans",
            vec![
                ("trace_id", DataType::Utf8),
                ("span_id", DataType::Utf8),
                ("kind", DataType::Utf8),
                ("name", DataType::Utf8),
                ("user_id", DataType::Utf8),
                ("conversation_id", DataType::Utf8),
                ("project_id", DataType::Utf8),
                ("model", DataType::Utf8),
                ("provider", DataType::Utf8),
                ("agent_name", DataType::Utf8),
                ("tool_name", DataType::Utf8),
                ("experiment_id", DataType::Utf8),
                ("status", DataType::Utf8),
                ("start_ns", DataType::Int64),
                ("duration_ns", DataType::Int64),
                ("duration_ms", DataType::Float64),
                ("input_tokens", DataType::Int64),
                ("output_tokens", DataType::Int64),
                ("total_tokens", DataType::Int64),
                ("cost_usd", DataType::Float64),
                ("output_text", DataType::Utf8),
                ("attributes", DataType::Utf8),
            ],
        ),
        (
            "traces",
            vec![
                ("trace_id", DataType::Utf8),
                ("user_id", DataType::Utf8),
                ("conversation_id", DataType::Utf8),
                ("agent_name", DataType::Utf8),
                ("experiment_id", DataType::Utf8),
                ("span_count", DataType::Int64),
                ("duration_ms", DataType::Float64),
                ("total_tokens", DataType::Int64),
                ("cost_usd", DataType::Float64),
                ("error_count", DataType::Int64),
                ("status", DataType::Utf8),
            ],
        ),
        (
            "users",
            vec![
                ("user_id", DataType::Utf8),
                ("conversation_count", DataType::Int64),
                ("trace_count", DataType::Int64),
                ("span_count", DataType::Int64),
                ("total_tokens", DataType::Int64),
                ("total_cost_usd", DataType::Float64),
                ("pass_rate", DataType::Float64),
            ],
        ),
        (
            "conversations",
            vec![
                ("conversation_id", DataType::Utf8),
                ("user_id", DataType::Utf8),
                ("trace_count", DataType::Int64),
                ("span_count", DataType::Int64),
                ("total_tokens", DataType::Int64),
                ("cost_usd", DataType::Float64),
                ("avg_score", DataType::Float64),
            ],
        ),
        (
            "scores",
            vec![
                ("score_id", DataType::Utf8),
                ("trace_id", DataType::Utf8),
                ("name", DataType::Utf8),
                ("value_num", DataType::Float64),
                ("value_bool", DataType::Boolean),
                ("pass", DataType::Boolean),
                ("source", DataType::Utf8),
                ("experiment_id", DataType::Utf8),
            ],
        ),
        (
            "sensor_frames",
            vec![
                ("frame_id", DataType::Utf8),
                ("trace_id", DataType::Utf8),
                ("embodiment_id", DataType::Utf8),
                ("timestamp_ns", DataType::Int64),
            ],
        ),
        (
            "memories",
            vec![
                ("memory_id", DataType::Utf8),
                ("tier", DataType::Utf8),
                ("user_id", DataType::Utf8),
                ("agent_name", DataType::Utf8),
                ("confidence", DataType::Float64),
                ("content", DataType::Utf8),
            ],
        ),
        (
            "experiments",
            vec![
                ("experiment_id", DataType::Utf8),
                ("name", DataType::Utf8),
                ("model", DataType::Utf8),
            ],
        ),
        (
            "voice_sessions",
            vec![
                ("session_id", DataType::Utf8),
                ("trace_id", DataType::Utf8),
                ("user_id", DataType::Utf8),
                ("turn_count", DataType::Int64),
                ("avg_e2e_ms", DataType::Float64),
                ("barge_in_count", DataType::Int64),
            ],
        ),
        (
            "voice_turns",
            vec![
                ("turn_id", DataType::Utf8),
                ("session_id", DataType::Utf8),
                ("trace_id", DataType::Utf8),
                ("speaker", DataType::Utf8),
                ("transcript", DataType::Utf8),
                ("e2e_latency_ms", DataType::Float64),
            ],
        ),
        (
            "media_tracks",
            vec![
                ("track_id", DataType::Utf8),
                ("trace_id", DataType::Utf8),
                ("modality", DataType::Utf8),
                ("codec", DataType::Utf8),
                ("sample_rate_hz", DataType::Int64),
            ],
        ),
        (
            "datasets",
            vec![
                ("name", DataType::Utf8),
                ("version", DataType::Int64),
                ("item_count", DataType::Int64),
            ],
        ),
    ];
    tables
        .into_iter()
        .map(|(tname, cols)| {
            let fields: Vec<Field> = cols
                .into_iter()
                .map(|(cname, dt)| Field::new(cname, dt, true))
                .collect();
            (tname.to_string(), Arc::new(Schema::new(fields)))
        })
        .collect()
}

enum FlightRoleTableFilter {
    All,
    None,
    Restricted(std::collections::HashSet<String>),
}

impl FlightRoleTableFilter {
    fn resolve(db: &TrajectDb, role: Option<&str>) -> Self {
        let Some(rname) = role else {
            return Self::All;
        };
        match db.role_table_scope(rname) {
            Ok(Some((true, _))) => Self::All,
            Ok(Some((false, allowed))) => {
                if allowed.is_empty() || allowed.contains("*") {
                    Self::All
                } else {
                    Self::Restricted(
                        allowed
                            .into_iter()
                            .map(|t| t.to_ascii_lowercase())
                            .collect(),
                    )
                }
            }
            // Fail-closed on missing role or storage error
            Ok(None) | Err(_) => Self::None,
        }
    }

    fn allows(&self, table_name: &str) -> bool {
        match self {
            Self::All => true,
            Self::None => false,
            Self::Restricted(set) => set.contains(&table_name.to_ascii_lowercase()),
        }
    }
}

fn flight_all_tables(
    db: &TrajectDb,
    resolved_role: Option<&str>,
    is_admin: bool,
    caller_tenant: Option<&str>,
) -> Vec<(String, Arc<Schema>)> {
    let role_filter = FlightRoleTableFilter::resolve(db, resolved_role);
    let mut out: Vec<(String, Arc<Schema>)> = flight_builtin_table_schemas()
        .into_iter()
        .filter(|(tname, _)| role_filter.allows(tname))
        .map(|(tname, base_schema)| {
            if tname == "spans" || tname == "scores" {
                let exts = db.builtin_table_extensions(&tname);
                if !exts.is_empty() {
                    let mut fields: Vec<Field> = base_schema
                        .fields()
                        .iter()
                        .map(|f| (**f).clone())
                        .collect();
                    for ext in exts {
                        if !fields
                            .iter()
                            .any(|f| f.name().eq_ignore_ascii_case(&ext.name))
                        {
                            fields.push(Field::new(
                                ext.name,
                                custom_col_type_to_arrow_dt(&ext.col_type),
                                true,
                            ));
                        }
                    }
                    return (tname, Arc::new(Schema::new(fields)));
                }
            }
            (tname, base_schema)
        })
        .collect();
    for (tname, cols) in db.list_user_table_schemas() {
        if !role_filter.allows(&tname) {
            continue;
        }
        let fields: Vec<Field> = cols
            .into_iter()
            .map(|(cname, dtype)| {
                let low = dtype.to_ascii_lowercase();
                let dt = if low.contains("int") {
                    DataType::Int64
                } else if low.contains("float") || low.contains("double") || low.contains("real") {
                    DataType::Float64
                } else if low.contains("bool") {
                    DataType::Boolean
                } else {
                    DataType::Utf8
                };
                Field::new(cname, dt, true)
            })
            .collect();
        out.push((tname, Arc::new(Schema::new(fields))));
    }
    if let Ok(custom_schemas) = db.custom_tables().list_tables() {
        let mut seen: std::collections::HashSet<String> =
            out.iter().map(|(n, _)| n.to_ascii_lowercase()).collect();
        for schema in custom_schemas {
            let low_name = schema.name.to_ascii_lowercase();
            if !role_filter.allows(&schema.name) || !seen.insert(low_name) {
                continue;
            }
            if schema
                .check_owner_access(resolved_role, is_admin, caller_tenant)
                .is_err()
            {
                continue;
            }
            let fields: Vec<Field> = schema
                .columns
                .into_iter()
                .map(|col| Field::new(col.name, custom_col_type_to_arrow_dt(&col.col_type), true))
                .collect();
            out.push((schema.name, Arc::new(Schema::new(fields))));
        }
    }
    out
}

fn build_catalogs_batch() -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let schema = Arc::new(Schema::new(vec![Field::new(
        "catalog_name",
        DataType::Utf8,
        false,
    )]));
    let mut b = StringBuilder::new();
    b.append_value("trajectdb");
    let batch = RecordBatch::try_new(schema.clone(), vec![Arc::new(b.finish())])
        .map_err(|e| DbError::Storage(format!("Flight SQL catalogs batch error: {e}")))?;
    Ok((schema, vec![batch]))
}

fn build_db_schemas_batch(
    catalog: Option<&str>,
    schema_filter: Option<&str>,
) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let schema = Arc::new(Schema::new(vec![
        Field::new("catalog_name", DataType::Utf8, true),
        Field::new("db_schema_name", DataType::Utf8, false),
    ]));
    let mut cat_b = StringBuilder::new();
    let mut sch_b = StringBuilder::new();
    let rows = [("trajectdb", "public")];
    let mut count = 0usize;
    for (cat, sch) in rows {
        if let Some(c) = catalog
            && !c.is_empty()
            && c != cat
        {
            continue;
        }
        if let Some(pat) = schema_filter
            && !pat.is_empty()
            && !sql_like_match(sch, pat)
        {
            continue;
        }
        cat_b.append_value(cat);
        sch_b.append_value(sch);
        count += 1;
    }
    if count == 0 {
        return Ok((schema, Vec::new()));
    }
    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(cat_b.finish()), Arc::new(sch_b.finish())],
    )
    .map_err(|e| DbError::Storage(format!("Flight SQL db_schemas batch error: {e}")))?;
    Ok((schema, vec![batch]))
}

struct GetTablesQuery<'a> {
    catalog: Option<&'a str>,
    schema_filter: Option<&'a str>,
    table_filter: Option<&'a str>,
    table_types: &'a [String],
    include_schema: bool,
    resolved_role: Option<&'a str>,
    is_admin: bool,
    caller_tenant: Option<&'a str>,
}

fn build_tables_batch(
    db: &TrajectDb,
    q: &GetTablesQuery<'_>,
) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let mut fields = vec![
        Field::new("catalog_name", DataType::Utf8, true),
        Field::new("db_schema_name", DataType::Utf8, true),
        Field::new("table_name", DataType::Utf8, false),
        Field::new("table_type", DataType::Utf8, false),
    ];
    if q.include_schema {
        fields.push(Field::new("table_schema", DataType::Binary, false));
    }
    let schema = Arc::new(Schema::new(fields));

    let mut cat_b = StringBuilder::new();
    let mut sch_b = StringBuilder::new();
    let mut tbl_b = StringBuilder::new();
    let mut typ_b = StringBuilder::new();
    let mut tsch_b = BinaryBuilder::new();
    let mut count = 0usize;

    for (tname, tschema) in flight_all_tables(db, q.resolved_role, q.is_admin, q.caller_tenant) {
        if let Some(c) = q.catalog
            && !c.is_empty()
            && c != "trajectdb"
        {
            continue;
        }
        if let Some(sf) = q.schema_filter
            && !sf.is_empty()
            && !sql_like_match("public", sf)
        {
            continue;
        }
        if let Some(tf) = q.table_filter
            && !tf.is_empty()
            && !sql_like_match(&tname, tf)
        {
            continue;
        }
        if !q.table_types.is_empty()
            && !q.table_types
                .iter()
                .any(|tt| tt.eq_ignore_ascii_case("TABLE") || tt.eq_ignore_ascii_case("BASE TABLE"))
        {
            continue;
        }
        cat_b.append_value("trajectdb");
        sch_b.append_value("public");
        tbl_b.append_value(&tname);
        typ_b.append_value("TABLE");
        if q.include_schema {
            let ipc = encode_arrow_ipc_schema(&tschema)?;
            tsch_b.append_value(&ipc);
        }
        count += 1;
    }

    if count == 0 {
        return Ok((schema, Vec::new()));
    }
    let mut cols: Vec<ArrayRef> = vec![
        Arc::new(cat_b.finish()),
        Arc::new(sch_b.finish()),
        Arc::new(tbl_b.finish()),
        Arc::new(typ_b.finish()),
    ];
    if q.include_schema {
        cols.push(Arc::new(tsch_b.finish()));
    }
    let batch = RecordBatch::try_new(schema.clone(), cols)
        .map_err(|e| DbError::Storage(format!("Flight SQL tables batch error: {e}")))?;
    Ok((schema, vec![batch]))
}

fn build_table_types_batch() -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let schema = Arc::new(Schema::new(vec![Field::new(
        "table_type",
        DataType::Utf8,
        false,
    )]));
    let mut b = StringBuilder::new();
    b.append_value("TABLE");
    let batch = RecordBatch::try_new(schema.clone(), vec![Arc::new(b.finish())])
        .map_err(|e| DbError::Storage(format!("Flight SQL table_types batch error: {e}")))?;
    Ok((schema, vec![batch]))
}

enum SqlInfoVal {
    Str(&'static str),
    Bool(bool),
    BigInt(i64),
    Bitmask(i32),
    StrList(&'static [&'static str]),
}

fn build_sql_info_batch(requested_ids: &[u32]) -> Result<(Arc<Schema>, Vec<RecordBatch>)> {
    let str_list_dt = DataType::List(Arc::new(Field::new("item", DataType::Utf8, true)));
    let map_val_dt = DataType::List(Arc::new(Field::new("item", DataType::Int32, true)));
    let map_entries = Field::new(
        "entries",
        DataType::Struct(Fields::from(vec![
            Field::new("key", DataType::Int32, false),
            Field::new("value", map_val_dt, true),
        ])),
        false,
    );
    let map_dt = DataType::Map(Arc::new(map_entries), false);

    let union_fields = UnionFields::try_new(
        vec![0i8, 1, 2, 3, 4, 5],
        vec![
            Field::new("string_value", DataType::Utf8, false),
            Field::new("bool_value", DataType::Boolean, false),
            Field::new("bigint_value", DataType::Int64, false),
            Field::new("int32_bitmask", DataType::Int32, false),
            Field::new("string_list", str_list_dt.clone(), false),
            Field::new("int32_to_int32_list_map", map_dt.clone(), false),
        ],
    )
    .map_err(|e| DbError::Storage(format!("Flight SQL SqlInfo UnionFields error: {e}")))?;

    let schema = Arc::new(Schema::new(vec![
        Field::new("info_name", DataType::UInt32, false),
        Field::new(
            "value",
            DataType::Union(union_fields.clone(), UnionMode::Dense),
            false,
        ),
    ]));

    let catalog_entries: Vec<(u32, SqlInfoVal)> = vec![
        (0, SqlInfoVal::Str("TrajectDB")),                     // FLIGHT_SQL_SERVER_NAME
        (1, SqlInfoVal::Str(env!("CARGO_PKG_VERSION"))),       // FLIGHT_SQL_SERVER_VERSION
        (2, SqlInfoVal::Str("60.2.0")),                        // FLIGHT_SQL_SERVER_ARROW_VERSION
        (3, SqlInfoVal::Bool(true)),                           // FLIGHT_SQL_SERVER_READ_ONLY
        (4, SqlInfoVal::Bool(true)),                           // FLIGHT_SQL_SERVER_SQL
        (5, SqlInfoVal::Bool(false)),                          // FLIGHT_SQL_SERVER_SUBSTRAIT
        (500, SqlInfoVal::Bool(false)),                        // SQL_DDL_CATALOG
        (501, SqlInfoVal::Bool(false)),                        // SQL_DDL_SCHEMA
        (502, SqlInfoVal::Bool(false)),                        // SQL_DDL_TABLE
        (503, SqlInfoVal::BigInt(1)),                          // SQL_IDENTIFIER_CASE (case insensitive)
        (504, SqlInfoVal::Str("\"")),                          // SQL_IDENTIFIER_QUOTE_CHAR
        (505, SqlInfoVal::BigInt(3)),                          // SQL_QUOTED_IDENTIFIER_CASE (case sensitive)
        (506, SqlInfoVal::Bool(true)),                         // SQL_ALL_TABLES_ARE_SELECTABLE
        (507, SqlInfoVal::BigInt(2)),                          // SQL_NULL_ORDERING (nulls at end)
        (
            508,
            SqlInfoVal::StrList(&[
                "SELECT", "FROM", "WHERE", "GROUP", "BY", "HAVING", "ORDER", "LIMIT", "OFFSET",
                "JOIN", "WITH", "UNION", "EXPLAIN", "DESCRIBE", "SHOW", "DISTINCT", "AS", "AND",
                "OR", "NOT", "IN", "ILIKE", "LIKE", "BETWEEN", "CASE", "WHEN", "THEN", "ELSE",
                "END",
            ]),
        ),
        (
            509,
            SqlInfoVal::StrList(&[
                "ABS", "ROUND", "FLOOR", "CEIL", "SQRT", "P50", "P95", "P99", "QUANTILE", "AVG",
                "SUM", "MIN", "MAX", "STDDEV",
            ]),
        ),
        (
            510,
            SqlInfoVal::StrList(&[
                "LOWER", "UPPER", "LENGTH", "SUBSTRING", "CONCAT", "TRIM", "REPLACE", "COALESCE",
            ]),
        ),
        (512, SqlInfoVal::Bool(false)),                        // SQL_TRANSACTIONS_SUPPORTED
        (522, SqlInfoVal::Bitmask(3)),                         // SQL_SUPPORTED_GROUP_BY
        (523, SqlInfoVal::Bool(true)),                         // SQL_SUPPORTS_COLUMN_ALIASING
        (525, SqlInfoVal::Bool(true)),                         // SQL_SUPPORTS_EXPRESSIONS_IN_ORDER_BY
        (526, SqlInfoVal::Bool(true)),                         // SQL_SUPPORTS_ORDER_BY_UNRELATED
        (537, SqlInfoVal::Bool(true)),                         // SQL_SUPPORTS_LIKE_ESCAPE_CLAUSE
        (538, SqlInfoVal::Bool(true)),                         // SQL_SUPPORTS_NON_NULLABLE_COLUMNS
    ];

    let mut info_names = UInt32Builder::new();
    let mut type_ids: Vec<i8> = Vec::new();
    let mut offsets: Vec<i32> = Vec::new();

    let mut str_b = StringBuilder::new();
    let mut bool_b = BooleanBuilder::new();
    let mut i64_b = Int64Builder::new();
    let mut i32_b = Int32Builder::new();
    let mut list_b = ListBuilder::new(StringBuilder::new());
    let mut str_n = 0i32;
    let mut bool_n = 0i32;
    let mut i64_n = 0i32;
    let mut i32_n = 0i32;
    let mut list_n = 0i32;

    for (id, val) in catalog_entries {
        if !requested_ids.is_empty() && !requested_ids.contains(&id) {
            continue;
        }
        info_names.append_value(id);
        match val {
            SqlInfoVal::Str(s) => {
                type_ids.push(0);
                offsets.push(str_n);
                str_b.append_value(s);
                str_n += 1;
            }
            SqlInfoVal::Bool(v) => {
                type_ids.push(1);
                offsets.push(bool_n);
                bool_b.append_value(v);
                bool_n += 1;
            }
            SqlInfoVal::BigInt(v) => {
                type_ids.push(2);
                offsets.push(i64_n);
                i64_b.append_value(v);
                i64_n += 1;
            }
            SqlInfoVal::Bitmask(v) => {
                type_ids.push(3);
                offsets.push(i32_n);
                i32_b.append_value(v);
                i32_n += 1;
            }
            SqlInfoVal::StrList(items) => {
                type_ids.push(4);
                offsets.push(list_n);
                for it in items {
                    list_b.values().append_value(*it);
                }
                list_b.append(true);
                list_n += 1;
            }
        }
    }

    if type_ids.is_empty() {
        return Ok((schema, Vec::new()));
    }

    let children: Vec<ArrayRef> = vec![
        Arc::new(str_b.finish()),
        Arc::new(bool_b.finish()),
        Arc::new(i64_b.finish()),
        Arc::new(i32_b.finish()),
        Arc::new(list_b.finish()),
        arrow_array::new_empty_array(&map_dt),
    ];
    let union_arr = UnionArray::try_new(
        union_fields,
        type_ids.into(),
        Some(offsets.into()),
        children,
    )
    .map_err(|e| DbError::Storage(format!("Flight SQL SqlInfo UnionArray build error: {e}")))?;

    let batch = RecordBatch::try_new(
        schema.clone(),
        vec![Arc::new(info_names.finish()), Arc::new(union_arr)],
    )
    .map_err(|e| DbError::Storage(format!("Flight SQL SqlInfo RecordBatch error: {e}")))?;
    Ok((schema, vec![batch]))
}

fn execute_rl_rollout_forest_flight(
    db: &TrajectDb,
    query: &crate::rl::forest_io::RolloutForestQuery,
    resolved_role: Option<&str>,
    is_admin: bool,
) -> Result<(Arc<Schema>, Vec<RecordBatch>, i64)> {
    // 1. Resolve RBAC (`spans` SELECT grant) + RLS span policies + snapshot LSM/Merkle handle
    //    under a brief read lock, then release BEFORE scanning spans or building the forest!
    let (span_rls_policies, scores, rl_signals, merkle_handle) = {
        let inner = db
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut span_pols: Vec<crate::security::RlsPolicy> = Vec::new();
        if let Some(rn) = resolved_role {
            let Some(rdef) = inner.eval_lsm.get_role(rn)? else {
                return Err(DbError::PermissionDenied(format!("unknown role '{rn}'")));
            };
            if !is_admin && !rdef.is_superuser && !rdef.can_admin {
                if !rdef.allowed_tables.is_empty()
                    && !rdef.allowed_tables.contains("*")
                    && !rdef.allowed_tables.contains("spans")
                {
                    return Err(DbError::PermissionDenied(format!(
                        "role '{}' lacks SELECT privilege on table 'spans'",
                        rdef.role_name
                    )));
                }
                for p in inner.eval_lsm.all_policies()? {
                    if p.role_name.eq_ignore_ascii_case(rn)
                        && (p.table_name == "spans" || p.table_name == "*")
                    {
                        span_pols.push(p);
                    }
                }
            }
        }
        let scores = inner.eval_lsm.all_scores()?;
        let rl_signals = inner.eval_lsm.all_rl_signals()?;
        let merkle_handle = inner.merkle.read_handle();
        (span_pols, scores, rl_signals, merkle_handle)
    };

    // 2. Strictly enforce tenant RLS before building the MerkleRolloutForest so a tenant-scoped
    //    role can NEVER observe another tenant's traces, hashes, rewards, or KV-cache telemetry!
    let scan_filter = crate::engine::SpanScanFilter {
        rls_policies: if span_rls_policies.is_empty() {
            None
        } else {
            Some(span_rls_policies.as_slice())
        },
        ..Default::default()
    };
    let spans = db.scan_spans_bounded(&scan_filter)?;

    // 3. Build MerkleRolloutForest with ZERO payload chunk reads (unless hydrate_top_k > 0)
    //    and stream scored rows as zero-copy Apache Arrow RecordBatches!
    let (_forest, rows) = crate::rl::forest_io::compute_rollout_forest_from_spans_with_handle(
        &spans,
        &scores,
        &rl_signals,
        &merkle_handle,
        query,
    )?;
    if rows.len() > MAX_FLIGHT_RESULT_ROWS {
        return Err(DbError::ResourceExhausted(format!(
            "Arrow Flight rl_rollout_forest returned {} rows, exceeding limit {MAX_FLIGHT_RESULT_ROWS}",
            rows.len()
        )));
    }

    let schema = crate::rl::forest_io::rollout_forest_arrow_schema();
    let total = rows.len() as i64;
    if rows.is_empty() {
        return Ok((schema, Vec::new(), 0));
    }

    let mut batches = Vec::with_capacity(rows.len().div_ceil(FLIGHT_BATCH_ROWS));
    for chunk in rows.chunks(FLIGHT_BATCH_ROWS) {
        batches.push(crate::rl::forest_io::rollout_forest_record_batch(chunk)?);
    }
    Ok((schema, batches, total))
}

fn execute_flight_command(
    db: &TrajectDb,
    cmd: &FlightCommand,
    resolved_role: Option<&str>,
    is_admin: bool,
    caller_tenant: Option<&str>,
) -> Result<(Arc<Schema>, Vec<RecordBatch>, i64)> {
    match cmd {
        FlightCommand::StatementQuery { sql, .. } => {
            validate_flight_readonly_sql(sql)?;
            let res = db.query_as_role(sql, resolved_role)?;
            if res.rows.len() > MAX_FLIGHT_RESULT_ROWS {
                return Err(DbError::ResourceExhausted(format!(
                    "Arrow Flight query returned {} rows, exceeding limit {MAX_FLIGHT_RESULT_ROWS}",
                    res.rows.len()
                )));
            }
            let total = res.rows.len() as i64;
            let (schema, batches) =
                build_query_arrow_batches(&res.columns, &res.rows, FLIGHT_BATCH_ROWS)?;
            Ok((schema, batches, total))
        }
        FlightCommand::GetCatalogs => {
            let (schema, batches) = build_catalogs_batch()?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok((schema, batches, total))
        }
        FlightCommand::GetDbSchemas {
            catalog,
            schema_filter,
            ..
        } => {
            let (schema, batches) =
                build_db_schemas_batch(catalog.as_deref(), schema_filter.as_deref())?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok((schema, batches, total))
        }
        FlightCommand::GetTables {
            catalog,
            schema_filter,
            table_filter,
            table_types,
            include_schema,
            ..
        } => {
            let (schema, batches) = build_tables_batch(
                db,
                &GetTablesQuery {
                    catalog: catalog.as_deref(),
                    schema_filter: schema_filter.as_deref(),
                    table_filter: table_filter.as_deref(),
                    table_types,
                    include_schema: *include_schema,
                    resolved_role,
                    is_admin,
                    caller_tenant,
                },
            )?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok((schema, batches, total))
        }
        FlightCommand::GetSqlInfo { requested_ids, .. } => {
            let (schema, batches) = build_sql_info_batch(requested_ids)?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok((schema, batches, total))
        }
        FlightCommand::GetTableTypes => {
            let (schema, batches) = build_table_types_batch()?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok((schema, batches, total))
        }
        FlightCommand::RlRolloutForest { query, .. } => {
            execute_rl_rollout_forest_flight(db, query, resolved_role, is_admin)
        }
    }
}

fn build_flight_ticket_bytes(
    secret: &[u8; 32],
    cmd: &FlightCommand,
    resolved_role: Option<&str>,
) -> Vec<u8> {
    match cmd {
        FlightCommand::StatementQuery { sql, is_flight_sql } => {
            let signed = sign_flight_ticket(secret, TICKET_KIND_QUERY, resolved_role, sql.as_bytes());
            if *is_flight_sql {
                // Standard Arrow Flight SQL: TicketStatementQuery { statement_handle } wrapped in google.protobuf.Any
                let mut tsq = ProtoWriter::new();
                tsq.write_bytes(1, &signed);
                encode_pb_any(FLIGHT_SQL_TICKET_STATEMENT_QUERY, &tsq.into_bytes())
            } else {
                signed
            }
        }
        FlightCommand::GetCatalogs => {
            sign_flight_ticket(secret, TICKET_KIND_CATALOGS, resolved_role, &[])
        }
        FlightCommand::GetDbSchemas { raw_proto, .. } => {
            sign_flight_ticket(secret, TICKET_KIND_DB_SCHEMAS, resolved_role, raw_proto)
        }
        FlightCommand::GetTables { raw_proto, .. } => {
            sign_flight_ticket(secret, TICKET_KIND_TABLES, resolved_role, raw_proto)
        }
        FlightCommand::GetSqlInfo { raw_proto, .. } => {
            sign_flight_ticket(secret, TICKET_KIND_SQL_INFO, resolved_role, raw_proto)
        }
        FlightCommand::GetTableTypes => {
            sign_flight_ticket(secret, TICKET_KIND_TABLE_TYPES, resolved_role, &[])
        }
        FlightCommand::RlRolloutForest { spec, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_RL_ROLLOUT_FOREST,
            resolved_role,
            spec.as_bytes(),
        ),
    }
}

fn decode_flight_ticket(
    secret: &[u8; 32],
    raw_ticket: &[u8],
    resolved_role: Option<&str>,
) -> Result<FlightCommand> {
    if raw_ticket.is_empty() {
        return Err(DbError::InvalidArgument("missing Flight Ticket payload".into()));
    }

    // 1. google.protobuf.Any wrapped TicketStatementQuery OR direct Flight SQL Command*
    if let Some((type_url, val)) = parse_pb_any(raw_ticket) {
        let short = type_url.strip_prefix(TYPE_URL_PREFIX).unwrap_or(&type_url);
        if short == "arrow.flight.protocol.sql.TicketStatementQuery" {
            let handle = pb_find_bytes_field(&val, 1)?;
            let (kind, payload) = verify_flight_ticket(secret, &handle, resolved_role)?;
            if kind != TICKET_KIND_QUERY {
                return Err(DbError::InvalidArgument(
                    "TicketStatementQuery handle kind mismatch".into(),
                ));
            }
            let sql = String::from_utf8(payload)
                .map_err(|_| DbError::InvalidArgument("non-UTF-8 SQL in Flight SQL ticket".into()))?;
            return Ok(FlightCommand::StatementQuery {
                sql,
                is_flight_sql: true,
            });
        }
        return parse_flight_sql_any(&type_url, &val);
    }

    // 2. Signed opaque Flight SQL ticket (`TFS1...`)
    if raw_ticket.len() >= 4 && &raw_ticket[..4] == TICKET_MAGIC {
        let (kind, payload) = verify_flight_ticket(secret, raw_ticket, resolved_role)?;
        return match kind {
            TICKET_KIND_QUERY => {
                let sql = String::from_utf8(payload)
                    .map_err(|_| DbError::InvalidArgument("non-UTF-8 SQL in ticket".into()))?;
                Ok(FlightCommand::StatementQuery {
                    sql,
                    is_flight_sql: true,
                })
            }
            TICKET_KIND_CATALOGS => Ok(FlightCommand::GetCatalogs),
            TICKET_KIND_DB_SCHEMAS => {
                let (catalog, schema_filter) = parse_cmd_get_db_schemas(&payload)?;
                Ok(FlightCommand::GetDbSchemas {
                    catalog,
                    schema_filter,
                    raw_proto: payload,
                })
            }
            TICKET_KIND_TABLES => {
                let parsed = parse_cmd_get_tables(&payload)?;
                Ok(FlightCommand::GetTables {
                    catalog: parsed.catalog,
                    schema_filter: parsed.schema_filter,
                    table_filter: parsed.table_filter,
                    table_types: parsed.table_types,
                    include_schema: parsed.include_schema,
                    raw_proto: payload,
                })
            }
            TICKET_KIND_SQL_INFO => {
                let requested_ids = parse_cmd_get_sql_info(&payload)?;
                Ok(FlightCommand::GetSqlInfo {
                    requested_ids,
                    raw_proto: payload,
                })
            }
            TICKET_KIND_TABLE_TYPES => Ok(FlightCommand::GetTableTypes),
            TICKET_KIND_RL_ROLLOUT_FOREST => {
                let spec = String::from_utf8(payload).map_err(|_| {
                    DbError::InvalidArgument(
                        "non-UTF-8 spec in signed rl_rollout_forest Flight ticket".into(),
                    )
                })?;
                let query = crate::rl::forest_io::parse_rollout_forest_ticket_params(&spec)?;
                Ok(FlightCommand::RlRolloutForest { spec, query })
            }
            other => Err(DbError::InvalidArgument(format!(
                "unknown signed Flight ticket kind {other}"
            ))),
        };
    }

    // 3. Legacy raw UTF-8 SQL or native `rl_rollout_forest:` Flight ticket
    let sql = std::str::from_utf8(raw_ticket)
        .map_err(|_| DbError::InvalidArgument("invalid UTF-8 in legacy Flight ticket".into()))?
        .trim()
        .to_string();
    if sql.is_empty() {
        return Err(DbError::InvalidArgument("missing Flight Ticket SQL".into()));
    }
    if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_RL_ROLLOUT_FOREST_PREFIX) {
        let query = crate::rl::forest_io::parse_rollout_forest_ticket_params(spec)?;
        return Ok(FlightCommand::RlRolloutForest {
            spec: spec.to_string(),
            query,
        });
    }
    Ok(FlightCommand::StatementQuery {
        sql,
        is_flight_sql: false,
    })
}

fn encode_flight_info(
    schema_ipc: &[u8],
    descriptor_bytes: &[u8],
    ticket_bytes: &[u8],
    total_records: i64,
) -> Vec<u8> {
    let mut ticket_pw = ProtoWriter::new();
    ticket_pw.write_bytes(1, ticket_bytes);
    let mut ep_pw = ProtoWriter::new();
    ep_pw.write_message(1, &ticket_pw.into_bytes());

    let mut info_pw = ProtoWriter::new();
    if !schema_ipc.is_empty() {
        info_pw.write_bytes(1, schema_ipc);
    }
    if !descriptor_bytes.is_empty() {
        info_pw.write_message(2, descriptor_bytes);
    }
    info_pw.write_message(3, &ep_pw.into_bytes());
    info_pw.write_varint(4, total_records as u64);
    info_pw.write_varint(5, (-1i64) as u64); // total_bytes = -1 (unknown)
    info_pw.into_bytes()
}

fn grpc_error_code_for_db(e: &DbError) -> u32 {
    match e {
        DbError::PermissionDenied(_) => GRPC_PERMISSION_DENIED,
        DbError::ResourceExhausted(_) | DbError::PayloadTooLarge(_) => GRPC_RESOURCE_EXHAUSTED,
        DbError::Timeout(_) => GRPC_DEADLINE_EXCEEDED,
        _ => {
            let low = e.to_string().to_ascii_lowercase();
            if low.contains("permission denied")
                || low.contains("access denied")
                || low.contains("forbidden")
                || low.contains("lacks write privilege")
            {
                GRPC_PERMISSION_DENIED
            } else {
                GRPC_INVALID_ARGUMENT
            }
        }
    }
}

fn dispatch_grpc_stream<W: Write>(
    w: &mut W,
    stream_id: u32,
    st: StreamState,
    db: &TrajectDb,
    draining: &AtomicBool,
    ticket_secret: &[u8; 32],
) -> std::io::Result<()> {
    let path = st.headers.get(":path").map(|s| s.as_str()).unwrap_or("");

    // 1. Standard Kubernetes gRPC Health Check (never requires auth!)
    if path == "/grpc.health.v1.Health/Check" {
        let serving_status: u64 = if draining.load(Ordering::SeqCst) {
            2 // NOT_SERVING
        } else {
            1 // SERVING
        };
        let mut pw = ProtoWriter::new();
        pw.write_varint(1, serving_status);
        return send_grpc_response_messages(w, stream_id, &[pw.into_bytes()], GRPC_OK, None);
    }

    if draining.load(Ordering::SeqCst) {
        return send_grpc_error(w, stream_id, GRPC_UNAVAILABLE, "server is draining");
    }

    // 2. Reuse principal already authenticated on `END_HEADERS` (or fail-closed authenticate if invoked directly).
    let principal = if let Some(p) = st.principal {
        p
    } else {
        let api_key = extract_grpc_api_key(&st.headers);
        match db.authenticate_http_bearer(api_key.as_deref()) {
            Ok(p) => p,
            Err(crate::engine::HttpAuthFailure::Unauthorized(msg)) => {
                return send_grpc_error(w, stream_id, GRPC_UNAUTHENTICATED, &msg);
            }
            Err(crate::engine::HttpAuthFailure::Forbidden(msg)) => {
                return send_grpc_error(w, stream_id, GRPC_PERMISSION_DENIED, &msg);
            }
            Err(crate::engine::HttpAuthFailure::Unavailable(msg)) => {
                return send_grpc_error(w, stream_id, GRPC_UNAVAILABLE, &msg);
            }
        }
    };
    let resolved_role = principal.resolved_role.clone();
    let is_admin = principal.is_admin;
    let caller_tenant: Option<String> = principal.tenant_scopes.iter().find_map(|s| {
        if s == "*" || s.starts_with("scope:") {
            None
        } else if let Some((_, v)) = s.split_once('=') {
            Some(v.to_string())
        } else {
            Some(s.clone())
        }
    });

    match path {
        // 3. OpenTelemetry OTLP/gRPC Trace Export (`:4317`)
        "/opentelemetry.proto.collector.trace.v1.TraceService/Export" => {
            if !principal.can_write {
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_PERMISSION_DENIED,
                    "role lacks write privileges for OTLP trace ingest",
                );
            }
            let msg = match unpack_grpc_message(&st.data) {
                Ok(m) => m,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let mut spans = match parse_otlp_protobuf(msg) {
                Ok(s) => s,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            // Anti-spoofing: strip any client-supplied internal `__trajectdb_raw_*` attributes.
            for sp in &mut spans {
                sp.attributes
                    .retain(|k, _| !crate::model::ids::is_internal_raw_id_attr(k));
            }
            // Enforce tenant RLS write-scope on OTLP/gRPC span ingestion!
            if !principal.is_superuser
                && let Err(e) = db.validate_span_write_scope(&mut spans, resolved_role.as_deref())
            {
                return send_grpc_error(
                    w,
                    stream_id,
                    grpc_error_code_for_db(&e),
                    &e.to_string(),
                );
            }
            match db.ingest_spans(spans) {
                Ok(_) => {
                    // Empty ExportTraceServiceResponse indicates 0 rejected spans per OTLP spec!
                    send_grpc_response_messages(w, stream_id, &[Vec::new()], GRPC_OK, None)
                }
                Err(e) => send_grpc_error(w, stream_id, GRPC_INTERNAL, &e.to_string()),
            }
        }

        // 4. Apache Arrow Flight / Flight SQL: Handshake
        "/arrow.flight.protocol.FlightService/Handshake" => {
            // Bearer/API-key auth already verified above; return empty HandshakeResponse
            send_grpc_response_messages(w, stream_id, &[Vec::new()], GRPC_OK, None)
        }

        // 5. Apache Arrow Flight / Flight SQL: GetFlightInfo
        //    Supports standard Flight SQL `Any`-wrapped commands (`CommandStatementQuery`,
        //    `CommandGetCatalogs`, `CommandGetDbSchemas`, `CommandGetTables`, `CommandGetSqlInfo`,
        //    `CommandGetTableTypes`), PATH descriptors, and legacy raw SQL!
        "/arrow.flight.protocol.FlightService/GetFlightInfo" => {
            let msg = match unpack_grpc_message(&st.data) {
                Ok(m) => m,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let desc = match parse_flight_descriptor(msg) {
                Ok(d) => d,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let cmd = match decode_flight_descriptor_cmd(&desc) {
                Ok(c) => c,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let (schema, _batches, total_records) = match execute_flight_command(
                db,
                &cmd,
                resolved_role.as_deref(),
                is_admin,
                caller_tenant.as_deref(),
            ) {
                Ok(v) => v,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            let schema_ipc = match encode_arrow_ipc_schema(&schema) {
                Ok(b) => b,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INTERNAL, &e.to_string()),
            };
            let ticket_bytes =
                build_flight_ticket_bytes(ticket_secret, &cmd, resolved_role.as_deref());
            let info_bytes = encode_flight_info(&schema_ipc, msg, &ticket_bytes, total_records);
            send_grpc_response_messages(w, stream_id, &[info_bytes], GRPC_OK, None)
        }

        // 6. Apache Arrow Flight / Flight SQL: GetSchema (`FlightDescriptor` -> `SchemaResult`)
        "/arrow.flight.protocol.FlightService/GetSchema" => {
            let msg = match unpack_grpc_message(&st.data) {
                Ok(m) => m,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let desc = match parse_flight_descriptor(msg) {
                Ok(d) => d,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let cmd = match decode_flight_descriptor_cmd(&desc) {
                Ok(c) => c,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let schema = if matches!(cmd, FlightCommand::RlRolloutForest { .. }) {
                // Verify RBAC `spans` SELECT grant without scanning or hydrating the forest!
                if let Some(rn) = resolved_role.as_deref()
                    && !is_admin
                {
                    let inner = match db.inner.read() {
                        Ok(g) => g,
                        Err(e) => {
                            return send_grpc_error(w, stream_id, GRPC_INTERNAL, &e.to_string());
                        }
                    };
                    match inner.eval_lsm.get_role(rn) {
                        Ok(Some(rdef))
                            if rdef.is_superuser
                                || rdef.can_admin
                                || rdef.allowed_tables.is_empty()
                                || rdef.allowed_tables.contains("*")
                                || rdef.allowed_tables.contains("spans") => {}
                        Ok(Some(rdef)) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                &format!(
                                    "role '{}' lacks SELECT privilege on table 'spans'",
                                    rdef.role_name
                                ),
                            );
                        }
                        Ok(None) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                &format!("unknown role '{rn}'"),
                            );
                        }
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                grpc_error_code_for_db(&e),
                                &e.to_string(),
                            );
                        }
                    }
                }
                crate::rl::forest_io::rollout_forest_arrow_schema()
            } else {
                match execute_flight_command(
                    db,
                    &cmd,
                    resolved_role.as_deref(),
                    is_admin,
                    caller_tenant.as_deref(),
                ) {
                    Ok((s, _, _)) => s,
                    Err(e) => {
                        return send_grpc_error(
                            w,
                            stream_id,
                            grpc_error_code_for_db(&e),
                            &e.to_string(),
                        );
                    }
                }
            };
            let schema_ipc = match encode_arrow_ipc_schema(&schema) {
                Ok(b) => b,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INTERNAL, &e.to_string()),
            };
            let mut sr = ProtoWriter::new();
            sr.write_bytes(1, &schema_ipc);
            send_grpc_response_messages(w, stream_id, &[sr.into_bytes()], GRPC_OK, None)
        }

        // 7. Apache Arrow Flight: ListFlights (`Criteria` -> stream of `FlightInfo` for all tables)
        "/arrow.flight.protocol.FlightService/ListFlights" => {
            let filter_expr = if st.data.len() >= 5 {
                match unpack_grpc_message(&st.data) {
                    Ok(m) => pb_find_bytes_field(m, 1)
                        .ok()
                        .and_then(|b| String::from_utf8(b).ok())
                        .unwrap_or_default()
                        .trim()
                        .to_ascii_lowercase(),
                    Err(_) => String::new(),
                }
            } else {
                String::new()
            };
            let mut infos = Vec::new();
            for (tname, tschema) in flight_all_tables(
                db,
                resolved_role.as_deref(),
                is_admin,
                caller_tenant.as_deref(),
            ) {
                if !filter_expr.is_empty() && !tname.to_ascii_lowercase().contains(&filter_expr) {
                    continue;
                }
                let schema_ipc = match encode_arrow_ipc_schema(&tschema) {
                    Ok(b) => b,
                    Err(e) => return send_grpc_error(w, stream_id, GRPC_INTERNAL, &e.to_string()),
                };
                let mut desc_pw = ProtoWriter::new();
                desc_pw.write_varint(1, 1); // DescriptorType::PATH
                desc_pw.write_string(3, "public");
                desc_pw.write_string(3, &tname);
                let desc_bytes = desc_pw.into_bytes();
                let cmd = FlightCommand::StatementQuery {
                    sql: format!("SELECT * FROM {tname}"),
                    is_flight_sql: true,
                };
                let ticket_bytes =
                    build_flight_ticket_bytes(ticket_secret, &cmd, resolved_role.as_deref());
                infos.push(encode_flight_info(&schema_ipc, &desc_bytes, &ticket_bytes, -1));
            }
            send_grpc_response_messages(w, stream_id, &infos, GRPC_OK, None)
        }

        // 8. Apache Arrow Flight / Flight SQL: DoGet
        //    Streams standard zero-copy Arrow IPC `FlightData` messages (`data_header` + `data_body`)!
        "/arrow.flight.protocol.FlightService/DoGet" => {
            let msg = match unpack_grpc_message(&st.data) {
                Ok(m) => m,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let raw_ticket = match pb_find_bytes_field(msg, 1) {
                Ok(b) => b,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string()),
            };
            let cmd = match decode_flight_ticket(ticket_secret, &raw_ticket, resolved_role.as_deref()) {
                Ok(c) => c,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            let (schema, batches, _) = match execute_flight_command(
                db,
                &cmd,
                resolved_role.as_deref(),
                is_admin,
                caller_tenant.as_deref(),
            ) {
                Ok(v) => v,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            let flight_msgs = match encode_flight_data_messages(&schema, &batches) {
                Ok(m) => m,
                Err(e) => {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
            };
            send_grpc_response_messages(w, stream_id, &flight_msgs, GRPC_OK, None)
        }

        // 9. Apache Arrow Flight / Flight SQL: DoPut & DoAction (strictly enforce RBAC write check!)
        "/arrow.flight.protocol.FlightService/DoPut" => {
            if !principal.can_write {
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_PERMISSION_DENIED,
                    "role lacks write privileges for Arrow Flight DoPut",
                );
            }
            send_grpc_error(
                w,
                stream_id,
                GRPC_UNIMPLEMENTED,
                "Arrow Flight SQL server is read-only; DoPut is not supported",
            )
        }

        "/arrow.flight.protocol.FlightService/DoAction" => {
            if !principal.can_write {
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_PERMISSION_DENIED,
                    "role lacks write privileges for Arrow Flight DoAction",
                );
            }
            send_grpc_error(
                w,
                stream_id,
                GRPC_UNIMPLEMENTED,
                "Arrow Flight SQL server is read-only; DoAction is not supported",
            )
        }

        _ => send_grpc_error(
            w,
            stream_id,
            GRPC_UNIMPLEMENTED,
            &format!("unknown gRPC method '{path}'"),
        ),
    }
}

// ── Minimal RFC 7541 HPACK Encoder & Decoder (Static + Dynamic Table + Huffman) ──────────────────

fn percent_encode_grpc_msg(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if (0x20..=0x7e).contains(&b) && b != b'%' {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn hpack_encode_indexed_status_200(out: &mut Vec<u8>) {
    out.push(0x88); // RFC 7541 static index 8 = `:status: 200`
}

fn hpack_encode_int(out: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, mut val: usize) {
    let max_prefix = (1usize << prefix_bits) - 1;
    if val < max_prefix {
        out.push(prefix_mask | (val as u8));
    } else {
        out.push(prefix_mask | (max_prefix as u8));
        val -= max_prefix;
        while val >= 128 {
            out.push(((val & 0x7f) as u8) | 0x80);
            val >>= 7;
        }
        out.push(val as u8);
    }
}

fn hpack_encode_literal(out: &mut Vec<u8>, name: &str, value: &str) {
    out.push(0x00); // Literal Header Field without Indexing — New Name
    hpack_encode_int(out, 7, 0x00, name.len());
    out.extend_from_slice(name.as_bytes());
    hpack_encode_int(out, 7, 0x00, value.len());
    out.extend_from_slice(value.as_bytes());
}

fn hpack_static_entry(idx: usize) -> Option<(&'static str, &'static str)> {
    match idx {
        1 => Some((":authority", "")),
        2 => Some((":method", "GET")),
        3 => Some((":method", "POST")),
        4 => Some((":path", "/")),
        5 => Some((":path", "/index.html")),
        6 => Some((":scheme", "http")),
        7 => Some((":scheme", "https")),
        8 => Some((":status", "200")),
        15 => Some(("accept-charset", "")),
        16 => Some(("accept-encoding", "gzip, deflate")),
        19 => Some(("accept", "")),
        23 => Some(("authorization", "")),
        28 => Some(("content-length", "")),
        31 => Some(("content-type", "")),
        38 => Some(("host", "")),
        57 => Some(("te", "")),
        58 => Some(("user-agent", "")),
        _ => None,
    }
}

fn hpack_lookup(idx: usize, dyn_table: &[(String, String)]) -> Option<(String, String)> {
    if idx == 0 {
        return None;
    }
    if idx <= 61 {
        hpack_static_entry(idx).map(|(k, v)| (k.to_string(), v.to_string()))
    } else {
        dyn_table.get(idx - 62).cloned()
    }
}

fn hpack_decode_int(data: &[u8], pos: &mut usize, prefix_bits: u8) -> Option<usize> {
    if *pos >= data.len() {
        return None;
    }
    let mask = ((1u16 << prefix_bits) - 1) as u8;
    let mut val = (data[*pos] & mask) as usize;
    *pos += 1;
    if val < mask as usize {
        return Some(val);
    }
    let mut shift = 0u32;
    loop {
        if *pos >= data.len() || shift > 28 {
            return None;
        }
        let b = data[*pos];
        *pos += 1;
        val = val.checked_add(((b & 0x7f) as usize) << shift)?;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
}

fn hpack_decode_string(data: &[u8], pos: &mut usize) -> Option<String> {
    if *pos >= data.len() {
        return None;
    }
    let huffman = (data[*pos] & 0x80) != 0;
    let len = hpack_decode_int(data, pos, 7)?;
    if *pos + len > data.len() {
        return None;
    }
    let raw = &data[*pos..*pos + len];
    *pos += len;
    if huffman {
        let decoded = hpack_huffman_decode(raw)?;
        String::from_utf8(decoded).ok()
    } else {
        String::from_utf8(raw.to_vec()).ok()
    }
}

fn decode_hpack_block(
    data: &[u8],
    dyn_table: &mut Vec<(String, String)>,
    out: &mut HashMap<String, String>,
) {
    let mut pos = 0usize;
    while pos < data.len() {
        let b = data[pos];
        if (b & 0x80) != 0 {
            // Indexed Header Field
            let Some(idx) = hpack_decode_int(data, &mut pos, 7) else {
                break;
            };
            if let Some((k, v)) = hpack_lookup(idx, dyn_table) {
                out.insert(k.to_ascii_lowercase(), v);
            }
        } else if (b & 0x40) != 0 {
            // Literal Header Field with Incremental Indexing
            let Some(idx) = hpack_decode_int(data, &mut pos, 6) else {
                break;
            };
            let name = if idx == 0 {
                let Some(n) = hpack_decode_string(data, &mut pos) else {
                    break;
                };
                n
            } else {
                hpack_lookup(idx, dyn_table).map(|(k, _)| k).unwrap_or_default()
            };
            let Some(val) = hpack_decode_string(data, &mut pos) else {
                break;
            };
            let low = name.to_ascii_lowercase();
            // RFC 7541 §4.1 strict aggregate-byte bound (4,096 B max; each entry = name + val + 32 B)
            const HPACK_MAX_TABLE_BYTES: usize = 4_096;
            let entry_bytes = low.len().saturating_add(val.len()).saturating_add(32);
            if entry_bytes <= HPACK_MAX_TABLE_BYTES {
                dyn_table.insert(0, (low.clone(), val.clone()));
                let mut total_bytes: usize = dyn_table
                    .iter()
                    .map(|(k, v)| k.len().saturating_add(v.len()).saturating_add(32))
                    .sum();
                while total_bytes > HPACK_MAX_TABLE_BYTES || dyn_table.len() > 64 {
                    if let Some((ek, ev)) = dyn_table.pop() {
                        total_bytes = total_bytes.saturating_sub(
                            ek.len().saturating_add(ev.len()).saturating_add(32),
                        );
                    } else {
                        break;
                    }
                }
            } else {
                dyn_table.clear();
            }
            out.insert(low, val);
        } else if (b & 0x20) != 0 {
            // Dynamic Table Size Update
            if hpack_decode_int(data, &mut pos, 5).is_none() {
                break;
            }
        } else {
            // Literal without Indexing / Never Indexed
            let Some(idx) = hpack_decode_int(data, &mut pos, 4) else {
                break;
            };
            let name = if idx == 0 {
                let Some(n) = hpack_decode_string(data, &mut pos) else {
                    break;
                };
                n
            } else {
                hpack_lookup(idx, dyn_table).map(|(k, _)| k).unwrap_or_default()
            };
            let Some(val) = hpack_decode_string(data, &mut pos) else {
                break;
            };
            out.insert(name.to_ascii_lowercase(), val);
        }
    }
}

/// Complete RFC 7541 Appendix B Huffman table for printable ASCII + path/header bytes (`0..=127`).
const HPACK_HUFFMAN_ASCII: [(u32, u8); 128] = [
    (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
    (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
    (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
    (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
    (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
    (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
    (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
    (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
    (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
    (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
    (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
    (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
    (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
    (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
    (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
    (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
    (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),
    (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
    (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
    (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
    (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
    (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
    (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),
    (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
    (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
    (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
    (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
    (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
    (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
    (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
    (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
    (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
];

fn hpack_huffman_decode(input: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() * 2);
    let mut acc: u64 = 0;
    let mut nbits: u8 = 0;
    for &byte in input {
        // Max valid RFC 7541 Huffman code length is 30 bits; guard accumulator against u64 shift overflow!
        if nbits >= 30 {
            return None;
        }
        acc = (acc << 8) | (byte as u64);
        nbits += 8;
        loop {
            let mut matched = false;
            for (sym, &(code, clen)) in HPACK_HUFFMAN_ASCII.iter().enumerate() {
                if nbits >= clen {
                    let shift = nbits - clen;
                    let top = ((acc >> shift) & ((1u64 << clen) - 1)) as u32;
                    if top == code {
                        out.push(sym as u8);
                        nbits -= clen;
                        acc &= if nbits == 0 { 0 } else { (1u64 << nbits) - 1 };
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                break;
            }
        }
        // If >= 30 bits remain unmatched (e.g., illegal EOS / repeated 0xFF / unsupported symbol), fail cleanly!
        if nbits >= 30 {
            return None;
        }
    }
    // Remaining padding bits must be <= 7 all-ones EOS prefix
    if nbits > 7 || (nbits > 0 && acc != (1u64 << nbits) - 1) {
        return None;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::DbConfig;
    use crate::model::ids::now_unix_nanos;

    fn send_h2_unary_grpc(addr: &str, path: &str, proto: &[u8], api_key: Option<&str>) -> (u32, Vec<Vec<u8>>) {
        let mut s = TcpStream::connect(addr).unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.write_all(H2_PREFACE).unwrap();
        write_h2_frame(&mut s, FRAME_SETTINGS, 0, 0, &[]).unwrap();

        let mut hdrs = Vec::new();
        hpack_encode_literal(&mut hdrs, ":method", "POST");
        hpack_encode_literal(&mut hdrs, ":scheme", "http");
        hpack_encode_literal(&mut hdrs, ":path", path);
        hpack_encode_literal(&mut hdrs, "content-type", "application/grpc");
        if let Some(k) = api_key {
            hpack_encode_literal(&mut hdrs, "authorization", &format!("Bearer {k}"));
        }
        write_h2_frame(&mut s, FRAME_HEADERS, FLAG_END_HEADERS, 1, &hdrs).unwrap();
        let framed = pack_grpc_message(proto);
        write_h2_frame(&mut s, FRAME_DATA, FLAG_END_STREAM, 1, &framed).unwrap();
        s.flush().unwrap();

        let mut dyn_t = Vec::new();
        let mut resp_hdrs = HashMap::new();
        let mut resp_data = Vec::new();
        while let Ok(Some((ftype, flags, sid, payload))) = read_h2_frame(&mut s) {
            if ftype == FRAME_SETTINGS && (flags & FLAG_ACK) == 0 {
                let _ = write_h2_frame(&mut s, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
                let _ = s.flush();
            } else if sid == 1 && ftype == FRAME_HEADERS {
                decode_hpack_block(&payload, &mut dyn_t, &mut resp_hdrs);
                if (flags & FLAG_END_STREAM) != 0 {
                    break;
                }
            } else if sid == 1 && ftype == FRAME_DATA {
                resp_data.extend_from_slice(&payload);
                if (flags & FLAG_END_STREAM) != 0 {
                    break;
                }
            }
        }
        let status = resp_hdrs
            .get("grpc-status")
            .and_then(|v| v.parse::<u32>().ok())
            .unwrap_or(99);
        let mut msgs = Vec::new();
        let mut pos = 0usize;
        while pos + 5 <= resp_data.len() {
            let mlen = u32::from_be_bytes(resp_data[pos + 1..pos + 5].try_into().unwrap()) as usize;
            if pos + 5 + mlen > resp_data.len() {
                break;
            }
            msgs.push(resp_data[pos + 5..pos + 5 + mlen].to_vec());
            pos += 5 + mlen;
        }
        (status, msgs)
    }

    #[test]
    fn test_native_grpc_otlp_flight_and_health_e2e() {
        let dir = std::env::temp_dir().join(format!("trajectdb_grpc_e2e_{}", now_unix_nanos()));
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["sk-grpc-secret".into()];
        let db = TrajectDb::open(cfg).unwrap();
        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

        // 1. gRPC Health Check (no auth required) -> SERVING (1)
        let (st_h, msgs_h) = send_h2_unary_grpc(&srv.addr, "/grpc.health.v1.Health/Check", &[], None);
        assert_eq!(st_h, GRPC_OK);
        assert!(!msgs_h.is_empty());

        // 2. Unauthenticated OTLP/gRPC Export -> GRPC_UNAUTHENTICATED (16)
        let (st_unauth, _) = send_h2_unary_grpc(
            &srv.addr,
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            &[],
            None,
        );
        assert_eq!(st_unauth, GRPC_UNAUTHENTICATED);

        // 3. Authenticated OTLP/gRPC Export with real binary Protobuf ExportTraceServiceRequest!
        let mut span_pw = ProtoWriter::new();
        span_pw.write_bytes(1, &[0xAB; 16]); // trace_id
        span_pw.write_bytes(2, &[0xCD; 8]); // span_id
        span_pw.write_string(5, "grpc_agent_step"); // name
        span_pw.write_fixed64(7, 1_700_000_000_000_000_000); // start_time_unix_nano
        span_pw.write_fixed64(8, 1_700_000_000_050_000_000); // end_time_unix_nano
        let mut scope_pw = ProtoWriter::new();
        scope_pw.write_message(2, &span_pw.into_bytes());
        let mut res_pw = ProtoWriter::new();
        res_pw.write_message(2, &scope_pw.into_bytes());
        let mut exp_pw = ProtoWriter::new();
        exp_pw.write_message(1, &res_pw.into_bytes());

        let (st_otlp, _) = send_h2_unary_grpc(
            &srv.addr,
            "/opentelemetry.proto.collector.trace.v1.TraceService/Export",
            &exp_pw.into_bytes(),
            Some("sk-grpc-secret"),
        );
        assert_eq!(st_otlp, GRPC_OK);
        let qr = db.query("SELECT name FROM spans").unwrap();
        assert_eq!(qr.rows.len(), 1);
        assert_eq!(qr.rows[0][0].as_str(), Some("grpc_agent_step"));

        // 4. Native Arrow Flight gRPC: GetFlightInfo + DoGet streaming real Arrow IPC RecordBatch!
        let sql = "SELECT COUNT(*) AS cnt FROM spans";
        let mut fdesc = ProtoWriter::new();
        fdesc.write_bytes(2, sql.as_bytes());
        let (st_fi, msgs_fi) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetFlightInfo",
            &fdesc.into_bytes(),
            Some("sk-grpc-secret"),
        );
        assert_eq!(st_fi, GRPC_OK);
        assert_eq!(msgs_fi.len(), 1);

        let mut ticket = ProtoWriter::new();
        ticket.write_bytes(1, sql.as_bytes());
        let (st_dg, msgs_dg) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &ticket.into_bytes(),
            Some("sk-grpc-secret"),
        );
        assert_eq!(st_dg, GRPC_OK);
        assert!(!msgs_dg.is_empty(), "Arrow Flight DoGet must stream FlightData chunks");

        // 5. Arrow Flight DoGet rejects mutating SQL!
        let mut bad_ticket = ProtoWriter::new();
        bad_ticket.write_bytes(1, b"CREATE TABLE evil (id INT)");
        let (st_bad, _) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &bad_ticket.into_bytes(),
            Some("sk-grpc-secret"),
        );
        assert_eq!(st_bad, GRPC_INVALID_ARGUMENT);

        srv.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn decode_flight_data_batches(flight_msgs: &[Vec<u8>]) -> (Arc<Schema>, Vec<RecordBatch>) {
        use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
        use arrow_ipc::writer::EncodedData;
        use std::io::Cursor;

        let opts = IpcWriteOptions::default();
        let mut ipc_stream = Vec::new();
        for msg in flight_msgs {
            let mut r = ProtoReader::new(msg);
            let mut data_header = Vec::new();
            let mut data_body = Vec::new();
            while let Some((field, wire)) = r.read_tag().unwrap() {
                match (field, wire) {
                    (2, WireType::LengthDelimited) => data_header = r.read_bytes().unwrap().to_vec(),
                    (4, WireType::LengthDelimited) => data_body = r.read_bytes().unwrap().to_vec(),
                    _ => r.skip(wire).unwrap(),
                }
            }
            assert!(!data_header.is_empty());
            write_message(
                &mut ipc_stream,
                EncodedData {
                    ipc_message: data_header,
                    arrow_data: data_body,
                },
                &opts,
            )
            .unwrap();
        }
        ipc_stream.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
        let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_stream), None).unwrap();
        let schema = reader.schema();
        let batches = reader.map(|b| b.unwrap()).collect();
        (schema, batches)
    }

    fn extract_flight_info_ticket_and_count(info_msg: &[u8]) -> (Vec<u8>, i64) {
        let mut r = ProtoReader::new(info_msg);
        let mut ticket = Vec::new();
        let mut total_records = -1i64;
        while let Some((field, wire)) = r.read_tag().unwrap() {
            match (field, wire) {
                (3, WireType::LengthDelimited) => {
                    let ep_bytes = r.read_bytes().unwrap();
                    let mut er = ProtoReader::new(ep_bytes);
                    while let Some((ef, ew)) = er.read_tag().unwrap() {
                        if ef == 1 && ew == WireType::LengthDelimited {
                            let t_bytes = er.read_bytes().unwrap();
                            let mut tr = ProtoReader::new(t_bytes);
                            while let Some((tf, tw)) = tr.read_tag().unwrap() {
                                if tf == 1 && tw == WireType::LengthDelimited {
                                    ticket = tr.read_bytes().unwrap().to_vec();
                                } else {
                                    tr.skip(tw).unwrap();
                                }
                            }
                        } else {
                            er.skip(ew).unwrap();
                        }
                    }
                }
                (4, WireType::Varint) => total_records = r.read_varint().unwrap() as i64,
                _ => r.skip(wire).unwrap(),
            }
        }
        (ticket, total_records)
    }

    #[test]
    fn test_flight_rl_rollout_forest_streaming_and_rls_tenant_isolation() {
        use arrow_array::{Float64Array, StringArray, UInt64Array};
        use crate::model::ids::{SpanId, TraceId};
        use crate::model::rl::RlSignal;
        use crate::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
        use crate::security::{RlsPolicy, RoleDef};
        use std::collections::HashSet;

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_grpc_rl_forest_{}",
            now_unix_nanos()
        ));
        let mut cfg = DbConfig::new(&dir);
        cfg.api_keys = vec!["sk-admin-root".into()];
        let db = TrajectDb::open(cfg).unwrap();

        // Create tenant_alpha (RLS: project_id = alpha), tenant_beta (RLS: project_id = beta),
        // and no_spans_role (denied SELECT on spans).
        let alpha_role = RoleDef {
            role_name: "tenant_alpha".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::new(),
            api_key: None,
            created_ns: now_unix_nanos(),
        };
        db.create_role(alpha_role).unwrap();
        db.set_role_api_key("tenant_alpha", Some("sk-alpha")).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "rls_alpha_spans".into(),
            role_name: "tenant_alpha".into(),
            table_name: "spans".into(),
            filter_column: "project_id".into(),
            filter_value: "alpha".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        let beta_role = RoleDef {
            role_name: "tenant_beta".into(),
            is_superuser: false,
            can_write: true,
            can_admin: false,
            allowed_tables: HashSet::new(),
            api_key: None,
            created_ns: now_unix_nanos(),
        };
        db.create_role(beta_role).unwrap();
        db.set_role_api_key("tenant_beta", Some("sk-beta")).unwrap();
        db.create_policy(RlsPolicy {
            policy_name: "rls_beta_spans".into(),
            role_name: "tenant_beta".into(),
            table_name: "spans".into(),
            filter_column: "project_id".into(),
            filter_value: "beta".into(),
            created_ns: now_unix_nanos(),
        })
        .unwrap();

        let nospan_role = RoleDef {
            role_name: "no_spans_role".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["scores".to_string()]),
            api_key: None,
            created_ns: now_unix_nanos(),
        };
        db.create_role(nospan_role).unwrap();
        db.set_role_api_key("no_spans_role", Some("sk-nospans")).unwrap();

        // Ingest two rollouts for tenant alpha (rewards 1.0 & 0.0 -> mean 0.5)
        // and two rollouts for tenant beta (rewards 0.9 & 0.1 -> mean 0.5) under the SAME prompt_group!
        let ingest_rollout = |project: &str, sys_msg: &str, action_msg: &str, reward: f64| {
            let tid = TraceId::new_random();
            let mut sp = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: "rollout_step".into(),
                kind: SpanKind::Llm,
                status: SpanStatus::Ok,
                rollout_group_id: "math-1".into(),
                start_ns: now_unix_nanos(),
                end_ns: now_unix_nanos() + 1_000,
                input_messages: vec![
                    ChatMessage::new("system", sys_msg),
                    ChatMessage::new("assistant", action_msg),
                ],
                ..Span::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String(project.into()));
            db.ingest_span(sp).unwrap();
            db.put_rl_signal(RlSignal {
                trace_id: tid,
                rollout_group_id: "math-1".into(),
                outcome_reward: Some(reward),
                ..RlSignal::default()
            })
            .unwrap();
            db.get_trace_spans(&tid).unwrap()[0]
                .context_dag_head
                .unwrap()
                .to_hex()
        };

        let alpha_win_head = ingest_rollout("alpha", "ALPHA_SYS_PROMPT", "ALPHA_WIN_BRANCH", 1.0);
        let alpha_lose_head = ingest_rollout("alpha", "ALPHA_SYS_PROMPT", "ALPHA_LOSE_BRANCH", 0.0);
        let beta_win_head = ingest_rollout("beta", "BETA_SYS_PROMPT", "BETA_WIN_BRANCH", 0.9);
        let beta_lose_head = ingest_rollout("beta", "BETA_SYS_PROMPT", "BETA_LOSE_BRANCH", 0.1);

        let srv = spawn_grpc_server(db.clone(), GrpcServerConfig::new("127.0.0.1:0")).unwrap();

        // 1. Unauthenticated request -> GRPC_UNAUTHENTICATED
        let mut desc_unauth = ProtoWriter::new();
        desc_unauth.write_bytes(2, b"rl_rollout_forest:{\"prompt_group\":\"math-1\",\"method\":\"grpo\"}");
        let (st_unauth, _) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetFlightInfo",
            &desc_unauth.into_bytes(),
            None,
        );
        assert_eq!(st_unauth, GRPC_UNAUTHENTICATED);

        // 2. GetSchema for rl_rollout_forest returns canonical 14-column Arrow schema
        let cmd_alpha_json =
            r#"rl_rollout_forest:{"prompt_group":"math-1","method":"grpo","gamma":0.99,"limit":100}"#;
        let mut fdesc = ProtoWriter::new();
        fdesc.write_bytes(2, cmd_alpha_json.as_bytes());
        let fdesc_bytes = fdesc.into_bytes();
        let (st_gs, msgs_gs) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetSchema",
            &fdesc_bytes,
            Some("sk-alpha"),
        );
        assert_eq!(st_gs, GRPC_OK);
        assert_eq!(msgs_gs.len(), 1);

        // 3. GetFlightInfo + DoGet as tenant_alpha -> strictly isolated to alpha's 3 DAG nodes!
        let (st_fi, msgs_fi) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/GetFlightInfo",
            &fdesc_bytes,
            Some("sk-alpha"),
        );
        assert_eq!(st_fi, GRPC_OK);
        let (signed_alpha_ticket, total_records) = extract_flight_info_ticket_and_count(&msgs_fi[0]);
        assert_eq!(total_records, 3, "alpha tree has 1 shared root + 2 branch leaves = 3 nodes");
        assert!(!signed_alpha_ticket.is_empty());

        let mut ticket_pb = ProtoWriter::new();
        ticket_pb.write_bytes(1, &signed_alpha_ticket);
        let ticket_pb_bytes = ticket_pb.into_bytes();
        let (st_dg, msgs_dg) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &ticket_pb_bytes,
            Some("sk-alpha"),
        );
        assert_eq!(st_dg, GRPC_OK);
        let (schema, batches) = decode_flight_data_batches(&msgs_dg);
        assert_eq!(schema.fields().len(), 14);
        assert_eq!(batches.len(), 1);
        let b = &batches[0];
        assert_eq!(b.num_rows(), 3);
        let hashes: HashSet<String> = b
            .column(0)
            .as_any()
            .downcast_ref::<StringArray>()
            .unwrap()
            .iter()
            .map(|s| s.unwrap().to_string())
            .collect();
        assert!(hashes.contains(&alpha_win_head));
        assert!(hashes.contains(&alpha_lose_head));
        assert!(!hashes.contains(&beta_win_head), "tenant_alpha MUST NEVER see tenant_beta nodes");
        assert!(!hashes.contains(&beta_lose_head), "tenant_alpha MUST NEVER see tenant_beta nodes");
        let methods = b.column(12).as_any().downcast_ref::<StringArray>().unwrap();
        assert_eq!(methods.value(0), "grpo");

        // 4. Cross-role signed ticket replay: tenant_beta replaying tenant_alpha's ticket -> PERMISSION_DENIED!
        let (st_replay, _) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &ticket_pb_bytes,
            Some("sk-beta"),
        );
        assert_eq!(st_replay, GRPC_PERMISSION_DENIED);

        // 5. Cross-tenant probe: tenant_alpha explicitly asks for project_id=beta -> 0 rows!
        let mut probe_ticket = ProtoWriter::new();
        probe_ticket.write_bytes(
            1,
            b"rl_rollout_forest:prompt_group=math-1&project_id=beta&method=rloo",
        );
        let (st_probe, msgs_probe) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &probe_ticket.into_bytes(),
            Some("sk-alpha"),
        );
        assert_eq!(st_probe, GRPC_OK);
        let (_, probe_batches) = decode_flight_data_batches(&msgs_probe);
        let probe_rows: usize = probe_batches.iter().map(|rb| rb.num_rows()).sum();
        assert_eq!(probe_rows, 0, "tenant_alpha MUST get 0 rows when probing project_id=beta");

        // 6. Direct query-string DoGet as tenant_beta with RLOO method -> ONLY beta nodes & exact RLOO!
        let mut beta_ticket = ProtoWriter::new();
        beta_ticket.write_bytes(1, b"rl_rollout_forest:prompt_group=math-1&method=rloo");
        let beta_ticket_bytes = beta_ticket.into_bytes();
        let (st_beta, msgs_beta) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &beta_ticket_bytes,
            Some("sk-beta"),
        );
        assert_eq!(st_beta, GRPC_OK);
        let (_, beta_batches) = decode_flight_data_batches(&msgs_beta);
        assert_eq!(beta_batches.len(), 1);
        let bb = &beta_batches[0];
        assert_eq!(bb.num_rows(), 3);
        let b_hashes = bb.column(0).as_any().downcast_ref::<StringArray>().unwrap();
        let b_cnts = bb.column(3).as_any().downcast_ref::<UInt64Array>().unwrap();
        let b_advs = bb.column(7).as_any().downcast_ref::<Float64Array>().unwrap();
        let b_meth = bb.column(12).as_any().downcast_ref::<StringArray>().unwrap();
        let mut seen_beta = HashSet::new();
        for i in 0..bb.num_rows() {
            let h = b_hashes.value(i).to_string();
            assert_eq!(b_meth.value(i), "rloo");
            if h == beta_win_head {
                // V=0.9, other rollout V=0.1 -> RLOO adv = 0.9 - 0.1 = +0.8!
                assert!((b_advs.value(i) - 0.8).abs() < 1e-12);
                assert_eq!(b_cnts.value(i), 1);
            } else if h == beta_lose_head {
                assert!((b_advs.value(i) - (-0.8)).abs() < 1e-12);
                assert_eq!(b_cnts.value(i), 1);
            }
            seen_beta.insert(h);
        }
        assert!(seen_beta.contains(&beta_win_head));
        assert!(seen_beta.contains(&beta_lose_head));
        assert!(!seen_beta.contains(&alpha_win_head));
        assert!(!seen_beta.contains(&alpha_lose_head));

        // 7. RBAC table-grant enforcement: role lacking `spans` SELECT -> GRPC_PERMISSION_DENIED!
        let (st_nospan, _) = send_h2_unary_grpc(
            &srv.addr,
            "/arrow.flight.protocol.FlightService/DoGet",
            &beta_ticket_bytes,
            Some("sk-nospans"),
        );
        assert_eq!(st_nospan, GRPC_PERMISSION_DENIED);

        srv.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
