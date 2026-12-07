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

use std::collections::{BTreeMap, HashMap};
use std::io::{Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use arrow_array::builder::{
    BinaryBuilder, BooleanBuilder, Float64Builder, Int32Builder, Int64Builder, ListBuilder,
    StringBuilder, UInt32Builder,
};
use arrow_array::{
    Array, ArrayRef, BinaryArray, BinaryViewArray, BooleanArray, Date32Array, Date64Array,
    Decimal128Array, FixedSizeBinaryArray, FixedSizeListArray, Float16Array, Float32Array,
    Float64Array, Int16Array, Int32Array, Int64Array, Int8Array, LargeBinaryArray, LargeListArray,
    LargeStringArray, ListArray, RecordBatch, StringArray, StringViewArray, StructArray,
    Time32MillisecondArray, Time32SecondArray, Time64MicrosecondArray, Time64NanosecondArray,
    TimestampMicrosecondArray, TimestampMillisecondArray, TimestampNanosecondArray,
    TimestampSecondArray, UInt16Array, UInt32Array, UInt64Array, UInt8Array, UnionArray,
};
use arrow_ipc::reader::StreamReader as ArrowIpcStreamReader;
use arrow_ipc::writer::{
    write_message, DictionaryTracker, EncodedData, IpcDataGenerator, IpcWriteOptions,
};
use arrow_schema::{DataType, Field, Fields, Schema, TimeUnit, UnionFields, UnionMode};

use crate::codec::base64::base64_encode;
use crate::codec::json::JsonValue;
use crate::codec::protobuf::{ProtoReader, ProtoWriter, WireType};
use crate::crypto::blake3::{self, hmac_sha256};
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
const MAX_GRPC_STREAM_MESSAGES: usize = 65_536;
const MAX_FLIGHT_RESULT_ROWS: usize = 500_000;
const MAX_FLIGHT_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
const MAX_FLIGHT_INGEST_ROWS: usize = 250_000;
const MAX_FLIGHT_INGEST_BYTES: usize = 32 * 1024 * 1024;
const MAX_FLIGHT_PARTITIONS: usize = 64;
const FLIGHT_AUTO_PARTITION_THRESHOLD: usize = 16_384;
const MAX_PREPARED_STATEMENTS_GLOBAL: usize = 4_096;
const MAX_PREPARED_STATEMENTS_PER_ROLE: usize = 512;
const MAX_PREPARED_STATEMENTS_TOTAL_BYTES: usize = 32 * 1024 * 1024;
const MAX_PREPARED_STATEMENTS_PER_ROLE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PREPARED_QUERY_PARAM_BYTES: usize = 256 * 1024;
const PREPARED_STATEMENT_TTL: Duration = Duration::from_secs(3600);
const MAX_FLIGHT_TRANSACTIONS_GLOBAL: usize = 1_024;
const MAX_FLIGHT_TRANSACTIONS_PER_ROLE: usize = 64;
const FLIGHT_TRANSACTION_TTL: Duration = Duration::from_secs(600);
const MAX_PARTITION_SNAPSHOTS: usize = 64;
const MAX_PARTITION_SNAPSHOTS_PER_OWNER: usize = 8;
const MAX_PARTITION_SNAPSHOT_TOTAL_BYTES: usize = 128 * 1024 * 1024;
const MAX_PARTITION_SNAPSHOT_BYTES_PER_OWNER: usize = 16 * 1024 * 1024;
const PARTITION_SNAPSHOT_TTL: Duration = Duration::from_secs(300);
const MAX_CANCELLED_TICKETS: usize = 4_096;
const CANCELLED_TICKET_TTL: Duration = Duration::from_secs(600);
const MAX_EXPANDED_FLIGHT_SQL_BYTES: usize = 2 * 1024 * 1024;

// Standard gRPC status codes
const GRPC_OK: u32 = 0;
const GRPC_CANCELLED: u32 = 1;
const GRPC_INVALID_ARGUMENT: u32 = 3;
const GRPC_DEADLINE_EXCEEDED: u32 = 4;
const GRPC_NOT_FOUND: u32 = 5;
const GRPC_PERMISSION_DENIED: u32 = 7;
const GRPC_RESOURCE_EXHAUSTED: u32 = 8;
const GRPC_ABORTED: u32 = 10;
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
    let flight_state = Arc::new(FlightSqlSessionState::new(secret_bytes));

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
        let state_w = flight_state.clone();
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
                let state_c = state_w.clone();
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
                    handle_h2_connection(transport, &db_c, &sd_c, &dr_c, &reqs_c, &state_c);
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
    flight_state: &FlightSqlSessionState,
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
                    if dispatch_grpc_stream(&mut stream, sid, st, db, draining, flight_state)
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
                    if dispatch_grpc_stream(&mut stream, sid, st, db, draining, flight_state)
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
                    if dispatch_grpc_stream(&mut stream, sid, st, db, draining, flight_state)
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

/// Unpack a sequence of 5-byte length-prefixed gRPC messages from a client-streaming RPC
/// (such as Arrow Flight `DoPut`), enforcing strict framing and message-count caps.
fn unpack_grpc_messages(data: &[u8]) -> Result<Vec<&[u8]>> {
    let mut msgs = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        if msgs.len() >= MAX_GRPC_STREAM_MESSAGES {
            return Err(DbError::ResourceExhausted(format!(
                "gRPC stream exceeds {MAX_GRPC_STREAM_MESSAGES} message limit"
            )));
        }
        if data.len() - pos < 5 {
            return Err(DbError::InvalidArgument(
                "truncated gRPC 5-byte length-prefixed frame in stream".into(),
            ));
        }
        let compressed = data[pos];
        if compressed != 0 {
            return Err(DbError::InvalidArgument(
                "compressed gRPC frames (grpc-encoding != identity) are unsupported".into(),
            ));
        }
        let msg_len = u32::from_be_bytes([
            data[pos + 1],
            data[pos + 2],
            data[pos + 3],
            data[pos + 4],
        ]) as usize;
        let payload_start = pos + 5;
        let payload_end = payload_start
            .checked_add(msg_len)
            .filter(|&e| e <= data.len())
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "gRPC stream message length {msg_len} exceeds remaining payload {}",
                    data.len() - payload_start
                ))
            })?;
        msgs.push(&data[payload_start..payload_end]);
        pos = payload_end;
    }
    Ok(msgs)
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
pub const FLIGHT_SQL_CMD_STATEMENT_UPDATE: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandStatementUpdate";
pub const FLIGHT_SQL_CMD_STATEMENT_INGEST: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandStatementIngest";
pub const FLIGHT_SQL_CMD_PREPARED_STATEMENT_QUERY: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandPreparedStatementQuery";
pub const FLIGHT_SQL_CMD_PREPARED_STATEMENT_UPDATE: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.CommandPreparedStatementUpdate";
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
pub const FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_REQ: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionCreatePreparedStatementRequest";
pub const FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_RES: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionCreatePreparedStatementResult";
pub const FLIGHT_SQL_ACTION_CLOSE_PREPARED_STATEMENT_REQ: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionClosePreparedStatementRequest";
pub const FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_REQ: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionBeginTransactionRequest";
pub const FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_RES: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionBeginTransactionResult";
pub const FLIGHT_SQL_ACTION_END_TRANSACTION_REQ: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionEndTransactionRequest";
pub const FLIGHT_SQL_ACTION_CANCEL_QUERY_REQ: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionCancelQueryRequest";
pub const FLIGHT_SQL_ACTION_CANCEL_QUERY_RES: &str =
    "type.googleapis.com/arrow.flight.protocol.sql.ActionCancelQueryResult";
pub const FLIGHT_SQL_TICKET_RLVR_STREAM: &str =
    "type.googleapis.com/trajectdb.flight.v1.TicketRlvrStream";
pub const FLIGHT_SQL_TICKET_VLA_STREAM: &str =
    "type.googleapis.com/trajectdb.flight.v1.TicketVlaStream";
pub const FLIGHT_CMD_RL_ROLLOUT_FOREST_PREFIX: &str = "rl_rollout_forest:";
pub const FLIGHT_CMD_RLVR_STREAM_PREFIX: &str = "rlvr_stream:";
pub const FLIGHT_CMD_VLA_STREAM_PREFIX: &str = "vla_stream:";
pub const FLIGHT_HEADER_PARTITIONS: &str = "x-trajectdb-partitions";

const TICKET_MAGIC: &[u8; 4] = b"TFS1";
const HANDLE_MAGIC: &[u8; 4] = b"TFH1";
const HANDLE_KIND_PREPARED: u8 = 1;
const HANDLE_KIND_TRANSACTION: u8 = 2;

const TICKET_KIND_QUERY: u8 = 1;
const TICKET_KIND_CATALOGS: u8 = 2;
const TICKET_KIND_DB_SCHEMAS: u8 = 3;
const TICKET_KIND_TABLES: u8 = 4;
const TICKET_KIND_SQL_INFO: u8 = 5;
const TICKET_KIND_TABLE_TYPES: u8 = 6;
const TICKET_KIND_RL_ROLLOUT_FOREST: u8 = 7;
const TICKET_KIND_RLVR_STREAM: u8 = 8;
const TICKET_KIND_VLA_STREAM: u8 = 9;
const TICKET_KIND_PARTITIONED_QUERY: u8 = 10;
const TICKET_KIND_PREPARED_QUERY: u8 = 11;

const FLIGHT_BATCH_ROWS: usize = 4096;

#[derive(Debug, Clone)]
struct PreparedStmtEntry {
    sql_template: String,
    is_read_only: bool,
    param_count: usize,
    owner_role: String,
    owner_tenant: String,
    tx_session: Option<String>,
    dataset_schema_ipc: Vec<u8>,
    bound_param_rows: Vec<Vec<JsonValue>>,
    approx_bytes: usize,
    created_at: Instant,
    last_used_at: Instant,
}

fn approx_json_value_bytes(v: &JsonValue) -> usize {
    match v {
        JsonValue::Null | JsonValue::Bool(_) => 8,
        JsonValue::Int(_) | JsonValue::Float(_) => 16,
        JsonValue::String(s) => 24usize.saturating_add(s.len()),
        JsonValue::Array(arr) => arr
            .iter()
            .fold(24usize, |acc, item| acc.saturating_add(approx_json_value_bytes(item))),
        JsonValue::Object(map) => map.iter().fold(24usize, |acc, (k, val)| {
            acc.saturating_add(24)
                .saturating_add(k.len())
                .saturating_add(approx_json_value_bytes(val))
        }),
    }
}

fn estimate_param_rows_bytes(rows: &[Vec<JsonValue>]) -> usize {
    rows.iter().fold(0usize, |acc, row| {
        let row_sz = row.iter().fold(24usize, |racc, cell| {
            racc.saturating_add(approx_json_value_bytes(cell))
        });
        acc.saturating_add(row_sz)
    })
}

fn cancelled_ticket_key(owner_role: &str, owner_tenant: &str, raw_ticket: &[u8]) -> [u8; 32] {
    let mut h = blake3::Blake3Hasher::new();
    h.update(owner_role.as_bytes());
    h.update(b"\0");
    h.update(owner_tenant.as_bytes());
    h.update(b"\0");
    h.update(raw_ticket);
    h.finalize()
}

#[derive(Debug, Clone)]
struct FlightTxEntry {
    session_id: String,
    owner_role: String,
    owner_tenant: String,
    created_at: Instant,
}

#[derive(Debug, Clone)]
struct PartitionedResultSnapshot {
    schema: Arc<Schema>,
    partitions: Vec<Vec<RecordBatch>>,
    approx_bytes: usize,
    owner_role: String,
    owner_tenant: String,
    created_at: Instant,
}

/// Server-wide bounded Arrow Flight SQL session state: prepared statements, transactions,
/// snapshot-pinned multi-partition fanout buffers, and cancelled ticket tracking.
struct FlightSqlSessionState {
    ticket_secret: [u8; 32],
    next_id: AtomicU64,
    prepared: Mutex<HashMap<u64, PreparedStmtEntry>>,
    transactions: Mutex<HashMap<u64, FlightTxEntry>>,
    partition_snapshots: Mutex<HashMap<u64, PartitionedResultSnapshot>>,
    cancelled_tickets: Mutex<HashMap<[u8; 32], Instant>>,
}

impl FlightSqlSessionState {
    fn new(ticket_secret: [u8; 32]) -> Self {
        Self {
            ticket_secret,
            next_id: AtomicU64::new(1),
            prepared: Mutex::new(HashMap::new()),
            transactions: Mutex::new(HashMap::new()),
            partition_snapshots: Mutex::new(HashMap::new()),
            cancelled_tickets: Mutex::new(HashMap::new()),
        }
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn retain_prepared_locked(guard: &mut HashMap<u64, PreparedStmtEntry>, now: Instant) {
        guard.retain(|_, e| {
            now.saturating_duration_since(e.last_used_at) <= PREPARED_STATEMENT_TTL
                && now.saturating_duration_since(e.created_at) <= PREPARED_STATEMENT_TTL * 4
        });
    }

    fn is_ticket_cancelled(&self, owner_role: &str, owner_tenant: &str, raw_ticket: &[u8]) -> bool {
        let key = cancelled_ticket_key(owner_role, owner_tenant, raw_ticket);
        let Ok(mut guard) = self.cancelled_tickets.lock() else {
            return false;
        };
        let now = Instant::now();
        guard.retain(|_, ts| now.saturating_duration_since(*ts) <= CANCELLED_TICKET_TTL);
        guard.contains_key(&key)
    }

    fn mark_ticket_cancelled(&self, owner_role: &str, owner_tenant: &str, raw_ticket: &[u8]) {
        let key = cancelled_ticket_key(owner_role, owner_tenant, raw_ticket);
        if let Ok(mut guard) = self.cancelled_tickets.lock() {
            let now = Instant::now();
            guard.retain(|_, ts| now.saturating_duration_since(*ts) <= CANCELLED_TICKET_TTL);
            if guard.len() >= MAX_CANCELLED_TICKETS
                && let Some(oldest_k) = guard
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| *k)
            {
                guard.remove(&oldest_k);
            }
            guard.insert(key, now);
        }
    }

    fn store_partition_snapshot(
        &self,
        snapshot_id: u64,
        snap: PartitionedResultSnapshot,
    ) {
        if let Ok(mut guard) = self.partition_snapshots.lock() {
            let now = Instant::now();
            guard.retain(|_, s| now.saturating_duration_since(s.created_at) <= PARTITION_SNAPSHOT_TTL);
            if snap.approx_bytes > MAX_PARTITION_SNAPSHOT_BYTES_PER_OWNER
                || snap.approx_bytes > MAX_PARTITION_SNAPSHOT_TOTAL_BYTES
            {
                return;
            }
            // 1. Enforce per-(owner_role, owner_tenant) snapshot & byte quotas first so one tenant
            //    can never evict another tenant's partition snapshots.
            loop {
                let (owner_count, owner_bytes) = guard
                    .values()
                    .filter(|s| {
                        s.owner_role == snap.owner_role && s.owner_tenant == snap.owner_tenant
                    })
                    .fold((0usize, 0usize), |(c, b), s| {
                        (c + 1, b.saturating_add(s.approx_bytes))
                    });
                if owner_count < MAX_PARTITION_SNAPSHOTS_PER_OWNER
                    && owner_bytes.saturating_add(snap.approx_bytes)
                        <= MAX_PARTITION_SNAPSHOT_BYTES_PER_OWNER
                {
                    break;
                }
                let Some(oldest_owner_id) = guard
                    .iter()
                    .filter(|(_, s)| {
                        s.owner_role == snap.owner_role && s.owner_tenant == snap.owner_tenant
                    })
                    .min_by_key(|(_, s)| s.created_at)
                    .map(|(k, _)| *k)
                else {
                    break;
                };
                guard.remove(&oldest_owner_id);
            }
            // 2. Enforce global server-wide snapshot & byte quotas.
            let mut total_bytes: usize = guard.values().map(|s| s.approx_bytes).sum();
            while (guard.len() >= MAX_PARTITION_SNAPSHOTS
                || total_bytes.saturating_add(snap.approx_bytes) > MAX_PARTITION_SNAPSHOT_TOTAL_BYTES)
                && !guard.is_empty()
            {
                if let Some(oldest_id) = guard
                    .iter()
                    .min_by_key(|(_, s)| s.created_at)
                    .map(|(k, _)| *k)
                    && let Some(removed) = guard.remove(&oldest_id)
                {
                    total_bytes = total_bytes.saturating_sub(removed.approx_bytes);
                } else {
                    break;
                }
            }
            guard.insert(snapshot_id, snap);
        }
    }

    fn get_partition_batches(
        &self,
        snapshot_id: u64,
        partition_idx: usize,
        owner_role: &str,
        owner_tenant: &str,
    ) -> Result<Option<(Arc<Schema>, Vec<RecordBatch>)>> {
        let Ok(mut guard) = self.partition_snapshots.lock() else {
            return Ok(None);
        };
        let now = Instant::now();
        guard.retain(|_, s| now.saturating_duration_since(s.created_at) <= PARTITION_SNAPSHOT_TTL);
        let Some(snap) = guard.get(&snapshot_id) else {
            return Ok(None);
        };
        if snap.owner_role != owner_role || snap.owner_tenant != owner_tenant {
            return Err(DbError::PermissionDenied(
                "permission denied: Flight partition snapshot owner mismatch".into(),
            ));
        }
        let Some(part) = snap.partitions.get(partition_idx) else {
            return Err(DbError::InvalidArgument(format!(
                "partition_idx {partition_idx} out of bounds for snapshot {snapshot_id}"
            )));
        };
        Ok(Some((Arc::clone(&snap.schema), part.clone())))
    }

    fn remove_partition_snapshot(&self, snapshot_id: u64, owner_role: &str, owner_tenant: &str) {
        if let Ok(mut guard) = self.partition_snapshots.lock()
            && let Some(snap) = guard.get(&snapshot_id)
            && snap.owner_role == owner_role
            && snap.owner_tenant == owner_tenant
        {
            guard.remove(&snapshot_id);
        }
    }

    fn resolve_tx_session(
        &self,
        raw_tx_id: &[u8],
        owner_role: &str,
        owner_tenant: &str,
    ) -> Result<String> {
        let tx_id = verify_flight_handle(
            &self.ticket_secret,
            HANDLE_KIND_TRANSACTION,
            raw_tx_id,
            owner_role,
            owner_tenant,
        )?;
        let mut guard = self
            .transactions
            .lock()
            .map_err(|_| DbError::LockPoisoned("Flight transaction map poisoned".into()))?;
        let now = Instant::now();
        guard.retain(|_, e| now.saturating_duration_since(e.created_at) <= FLIGHT_TRANSACTION_TTL);
        let entry = guard.get(&tx_id).ok_or_else(|| {
            DbError::InvalidArgument("Flight SQL transaction_id not found or expired".into())
        })?;
        if entry.owner_role != owner_role || entry.owner_tenant != owner_tenant {
            return Err(DbError::PermissionDenied(
                "permission denied: Flight SQL transaction owner mismatch".into(),
            ));
        }
        Ok(entry.session_id.clone())
    }
}

fn canonical_owner_binding(principal: &crate::engine::AuthenticatedPrincipal) -> (String, String) {
    let role = principal
        .resolved_role
        .as_deref()
        .unwrap_or("")
        .to_ascii_lowercase();
    let tenant = if principal.is_admin || principal.is_superuser {
        "*".to_string()
    } else {
        let mut scopes: Vec<String> = principal
            .tenant_scopes
            .iter()
            .map(|s| s.trim().to_ascii_lowercase())
            .filter(|s| !s.is_empty())
            .collect();
        scopes.sort();
        scopes.dedup();
        scopes.join(",")
    };
    (role, tenant)
}

fn sign_flight_handle(
    secret: &[u8; 32],
    kind: u8,
    owner_role: &str,
    owner_tenant: &str,
    handle_id: u64,
) -> Vec<u8> {
    let rb = owner_role.as_bytes();
    let rlen = rb.len().min(u16::MAX as usize);
    let tb = owner_tenant.as_bytes();
    let tlen = tb.len().min(u16::MAX as usize);
    let mut buf = Vec::with_capacity(4 + 1 + 2 + rlen + 2 + tlen + 8 + 32);
    buf.extend_from_slice(HANDLE_MAGIC);
    buf.push(kind);
    buf.extend_from_slice(&(rlen as u16).to_be_bytes());
    buf.extend_from_slice(&rb[..rlen]);
    buf.extend_from_slice(&(tlen as u16).to_be_bytes());
    buf.extend_from_slice(&tb[..tlen]);
    buf.extend_from_slice(&handle_id.to_be_bytes());
    let mac = hmac_sha256(secret, &buf);
    buf.extend_from_slice(&mac);
    buf
}

fn verify_flight_handle(
    secret: &[u8; 32],
    expected_kind: u8,
    raw: &[u8],
    expected_role: &str,
    expected_tenant: &str,
) -> Result<u64> {
    if raw.len() < 49 || &raw[..4] != HANDLE_MAGIC {
        return Err(DbError::PermissionDenied(
            "permission denied: invalid Arrow Flight SQL handle envelope".into(),
        ));
    }
    let body_end = raw.len() - 32;
    let expected_mac = hmac_sha256(secret, &raw[..body_end]);
    if !ct_eq_32(&expected_mac, &raw[body_end..]) {
        return Err(DbError::PermissionDenied(
            "permission denied: Arrow Flight SQL handle signature verification failed".into(),
        ));
    }
    let kind = raw[4];
    if kind != expected_kind {
        return Err(DbError::PermissionDenied(
            "permission denied: Arrow Flight SQL handle kind mismatch".into(),
        ));
    }
    let rlen = u16::from_be_bytes([raw[5], raw[6]]) as usize;
    let r_start = 7usize;
    let r_end = r_start
        .checked_add(rlen)
        .filter(|&e| e.checked_add(2).is_some_and(|x| x <= body_end))
        .ok_or_else(|| DbError::InvalidArgument("malformed Flight SQL handle role".into()))?;
    let h_role = std::str::from_utf8(&raw[r_start..r_end])
        .map_err(|_| DbError::InvalidArgument("invalid UTF-8 in Flight SQL handle role".into()))?;
    let tlen = u16::from_be_bytes([raw[r_end], raw[r_end + 1]]) as usize;
    let t_start = r_end + 2;
    let t_end = t_start
        .checked_add(tlen)
        .filter(|&e| e.checked_add(8) == Some(body_end))
        .ok_or_else(|| DbError::InvalidArgument("malformed Flight SQL handle tenant".into()))?;
    let h_tenant = std::str::from_utf8(&raw[t_start..t_end])
        .map_err(|_| DbError::InvalidArgument("invalid UTF-8 in Flight SQL handle tenant".into()))?;
    if h_role != expected_role || h_tenant != expected_tenant {
        return Err(DbError::PermissionDenied(
            "permission denied: Arrow Flight SQL handle cross-role or cross-tenant theft rejected"
                .into(),
        ));
    }
    let id = u64::from_be_bytes(raw[t_end..t_end + 8].try_into().unwrap());
    Ok(id)
}

#[derive(Debug, Clone)]
struct ParsedFlightDescriptor {
    cmd: Vec<u8>,
    path: Vec<String>,
}

#[derive(Debug, Clone)]
struct ParsedFlightData {
    descriptor: Option<ParsedFlightDescriptor>,
    data_header: Vec<u8>,
    #[allow(dead_code)]
    app_metadata: Vec<u8>,
    data_body: Vec<u8>,
}

#[derive(Debug, Clone)]
struct GrpoFlightStreamParams {
    rank: usize,
    world_size: usize,
    batch_size: usize,
    epoch: u64,
    seed: u64,
    min_group_size: usize,
    min_policy_version: u64,
    skip_zero_variance: bool,
    cursor_token: Option<String>,
    tenant_id: Option<String>,
}

#[derive(Debug, Clone)]
enum FlightCommand {
    StatementQuery {
        sql: String,
        is_flight_sql: bool,
        transaction_id: Option<Vec<u8>>,
    },
    PreparedStatementQuery {
        handle: Vec<u8>,
    },
    PartitionedQuery {
        snapshot_id: u64,
        partition_idx: usize,
        total_partitions: usize,
        sql: String,
        is_flight_sql: bool,
        tx_session: Option<String>,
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
    RlvrStream {
        spec: String,
        prompt_group: Option<String>,
        method: Option<String>,
        partition_idx: usize,
        total_partitions: usize,
        limit: Option<usize>,
        grpo: Option<GrpoFlightStreamParams>,
    },
    VlaStream {
        spec: String,
        embodiment_id: Option<String>,
        partition_idx: usize,
        total_partitions: usize,
        limit: Option<usize>,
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

fn sign_flight_ticket(
    secret: &[u8; 32],
    kind: u8,
    owner_role: &str,
    owner_tenant: &str,
    payload: &[u8],
) -> Vec<u8> {
    let role_bytes = owner_role.as_bytes();
    let role_len = role_bytes.len().min(u16::MAX as usize);
    let tenant_bytes = owner_tenant.as_bytes();
    let tenant_len = tenant_bytes.len().min(u16::MAX as usize);
    let mut buf =
        Vec::with_capacity(4 + 1 + 2 + role_len + 2 + tenant_len + 4 + payload.len() + 32);
    buf.extend_from_slice(TICKET_MAGIC);
    buf.push(kind);
    buf.extend_from_slice(&(role_len as u16).to_be_bytes());
    buf.extend_from_slice(&role_bytes[..role_len]);
    buf.extend_from_slice(&(tenant_len as u16).to_be_bytes());
    buf.extend_from_slice(&tenant_bytes[..tenant_len]);
    buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    buf.extend_from_slice(payload);
    let mac = hmac_sha256(secret, &buf);
    buf.extend_from_slice(&mac);
    buf
}

fn verify_flight_ticket(
    secret: &[u8; 32],
    raw: &[u8],
    expected_role: &str,
    expected_tenant: &str,
) -> Result<(u8, Vec<u8>)> {
    if raw.len() < 45 || &raw[..4] != TICKET_MAGIC {
        return Err(DbError::InvalidArgument(
            "invalid Arrow Flight SQL ticket envelope".into(),
        ));
    }
    let body_end = raw.len() - 32;
    let expected_mac = hmac_sha256(secret, &raw[..body_end]);
    if !ct_eq_32(&expected_mac, &raw[body_end..]) {
        return Err(DbError::PermissionDenied(
            "permission denied: Arrow Flight SQL ticket signature verification failed".into(),
        ));
    }
    let kind = raw[4];
    let role_len = u16::from_be_bytes([raw[5], raw[6]]) as usize;
    let role_start = 7usize;
    let role_end = role_start
        .checked_add(role_len)
        .filter(|&re| re.checked_add(2).is_some_and(|e| e <= body_end))
        .ok_or_else(|| {
            DbError::InvalidArgument("malformed Arrow Flight SQL ticket role field".into())
        })?;
    let ticket_role = std::str::from_utf8(&raw[role_start..role_end]).map_err(|_| {
        DbError::InvalidArgument("invalid UTF-8 in Arrow Flight SQL ticket role field".into())
    })?;
    let tenant_len = u16::from_be_bytes([raw[role_end], raw[role_end + 1]]) as usize;
    let tenant_start = role_end + 2;
    let tenant_end = tenant_start
        .checked_add(tenant_len)
        .filter(|&te| te.checked_add(4).is_some_and(|e| e <= body_end))
        .ok_or_else(|| {
            DbError::InvalidArgument("malformed Arrow Flight SQL ticket tenant field".into())
        })?;
    let ticket_tenant = std::str::from_utf8(&raw[tenant_start..tenant_end]).map_err(|_| {
        DbError::InvalidArgument("invalid UTF-8 in Arrow Flight SQL ticket tenant field".into())
    })?;
    if ticket_role != expected_role || ticket_tenant != expected_tenant {
        return Err(DbError::PermissionDenied(
            "permission denied: Arrow Flight SQL ticket role or tenant mismatch".into(),
        ));
    }
    let payload_len =
        u32::from_be_bytes(raw[tenant_end..tenant_end + 4].try_into().unwrap()) as usize;
    let payload_start = tenant_end + 4;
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
        || tu.starts_with("type.googleapis.com/trajectdb.flight.")
        || tu.starts_with("trajectdb.flight.")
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

fn parse_flight_data(msg: &[u8]) -> Result<ParsedFlightData> {
    let mut r = ProtoReader::new(msg);
    let mut descriptor = None;
    let mut data_header = Vec::new();
    let mut app_metadata = Vec::new();
    let mut data_body = Vec::new();
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                let dbytes = r.read_bytes()?;
                if !dbytes.is_empty() {
                    descriptor = Some(parse_flight_descriptor(dbytes)?);
                }
            }
            (2, WireType::LengthDelimited) => {
                data_header = r.read_bytes()?.to_vec();
            }
            (3, WireType::LengthDelimited) => {
                app_metadata = r.read_bytes()?.to_vec();
            }
            (4, WireType::LengthDelimited) => {
                data_body = r.read_bytes()?.to_vec();
            }
            _ => r.skip(wire)?,
        }
    }
    Ok(ParsedFlightData {
        descriptor,
        data_header,
        app_metadata,
        data_body,
    })
}

fn parse_action(msg: &[u8]) -> Result<(String, Vec<u8>)> {
    let mut r = ProtoReader::new(msg);
    let mut action_type = String::new();
    let mut body = Vec::new();
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => action_type = r.read_string()?,
            (2, WireType::LengthDelimited) => body = r.read_bytes()?.to_vec(),
            _ => r.skip(wire)?,
        }
    }
    Ok((action_type, body))
}

fn unwrap_any_or_raw<'a>(data: &'a [u8], expected_short: &str) -> Result<std::borrow::Cow<'a, [u8]>> {
    if let Some((tu, val)) = parse_pb_any(data) {
        let short = tu.strip_prefix(TYPE_URL_PREFIX).unwrap_or(&tu);
        if short != expected_short {
            return Err(DbError::InvalidArgument(format!(
                "expected Any type '{expected_short}', got '{short}'"
            )));
        }
        return Ok(std::borrow::Cow::Owned(val));
    }
    Ok(std::borrow::Cow::Borrowed(data))
}

fn parse_string_and_tx_id(data: &[u8]) -> Result<(String, Option<Vec<u8>>)> {
    let mut r = ProtoReader::new(data);
    let mut query = String::new();
    let mut tx_id = None;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => query = r.read_string()?,
            (2, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if !b.is_empty() {
                    tx_id = Some(b.to_vec());
                }
            }
            _ => r.skip(wire)?,
        }
    }
    Ok((query, tx_id))
}

fn parse_cmd_statement_ingest(data: &[u8]) -> Result<(String, Option<Vec<u8>>)> {
    let mut r = ProtoReader::new(data);
    let mut table = String::new();
    let mut tx_id = None;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (2, WireType::LengthDelimited) => table = r.read_string()?,
            (6, WireType::LengthDelimited) => {
                let b = r.read_bytes()?;
                if !b.is_empty() {
                    tx_id = Some(b.to_vec());
                }
            }
            _ => r.skip(wire)?,
        }
    }
    Ok((table, tx_id))
}

fn parse_end_transaction_req(data: &[u8]) -> Result<(Vec<u8>, u64)> {
    let mut r = ProtoReader::new(data);
    let mut tx_id = Vec::new();
    let mut action = 0u64;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => tx_id = r.read_bytes()?.to_vec(),
            (2, WireType::Varint) => action = r.read_varint()?,
            _ => r.skip(wire)?,
        }
    }
    Ok((tx_id, action))
}

fn extract_tickets_from_flight_info(info_bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut r = ProtoReader::new(info_bytes);
    let mut tickets = Vec::new();
    while let Some((field, wire)) = r.read_tag()? {
        if field == 3 && wire == WireType::LengthDelimited {
            let ep_bytes = r.read_bytes()?;
            let mut er = ProtoReader::new(ep_bytes);
            while let Some((ef, ew)) = er.read_tag()? {
                if ef == 1 && ew == WireType::LengthDelimited {
                    let t_bytes = er.read_bytes()?;
                    let tk = pb_find_bytes_field(t_bytes, 1)?;
                    if !tk.is_empty() {
                        tickets.push(tk);
                    }
                } else {
                    er.skip(ew)?;
                }
            }
        } else {
            r.skip(wire)?;
        }
    }
    Ok(tickets)
}

fn parse_rlvr_stream_proto(value: &[u8]) -> Result<FlightCommand> {
    let mut r = ProtoReader::new(value);
    let mut prompt_group: Option<String> = None;
    let mut method: Option<String> = None;
    let mut partition_idx: usize = 0;
    let mut total_partitions: usize = 1;
    let mut limit: Option<usize> = None;
    let mut mode: Option<String> = None;
    let mut rank_opt: Option<usize> = None;
    let mut world_size_opt: Option<usize> = None;
    let mut batch_size_opt: Option<usize> = None;
    let mut epoch_opt: Option<u64> = None;
    let mut seed_opt: Option<u64> = None;
    let mut min_group_size_opt: Option<usize> = None;
    let mut min_policy_version_opt: Option<u64> = None;
    let mut skip_zero_variance_opt: Option<bool> = None;
    let mut cursor_token: Option<String> = None;
    let mut tenant_id: Option<String> = None;

    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.is_empty() {
                    prompt_group = Some(s);
                }
            }
            (2, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.is_empty() {
                    method = Some(s);
                }
            }
            (3, WireType::Varint) => partition_idx = r.read_varint()? as usize,
            (4, WireType::Varint) => total_partitions = (r.read_varint()? as usize).max(1),
            (5, WireType::Varint) => {
                let l = r.read_varint()? as usize;
                if l > 0 {
                    limit = Some(l);
                }
            }
            (6, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.trim().is_empty() {
                    mode = Some(s.trim().to_ascii_lowercase());
                }
            }
            (7, WireType::Varint) => rank_opt = Some(r.read_varint()? as usize),
            (8, WireType::Varint) => world_size_opt = Some(r.read_varint()? as usize),
            (9, WireType::Varint) => batch_size_opt = Some(r.read_varint()? as usize),
            (10, WireType::Varint) => epoch_opt = Some(r.read_varint()?),
            (11, WireType::Varint) => seed_opt = Some(r.read_varint()?),
            (12, WireType::Varint) => min_group_size_opt = Some(r.read_varint()? as usize),
            (13, WireType::Varint) => min_policy_version_opt = Some(r.read_varint()?),
            (14, WireType::Varint) => skip_zero_variance_opt = Some(r.read_varint()? != 0),
            (15, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.trim().is_empty() {
                    cursor_token = Some(s.trim().to_string());
                }
            }
            (16, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.trim().is_empty() {
                    tenant_id = Some(s.trim().to_string());
                }
            }
            _ => r.skip(wire)?,
        }
    }
    let any_grpo = rank_opt.is_some()
        || world_size_opt.is_some()
        || batch_size_opt.is_some()
        || epoch_opt.is_some()
        || seed_opt.is_some()
        || min_group_size_opt.is_some()
        || min_policy_version_opt.is_some()
        || skip_zero_variance_opt.is_some()
        || cursor_token.is_some()
        || tenant_id.is_some();
    let use_grpo = match mode.as_deref() {
        Some("grpo" | "live_grpo" | "grpo_live") => true,
        Some("forest" | "rollout_forest") => false,
        Some(other) => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported TicketRlvrStream mode '{other}' (expected 'grpo' or 'forest')"
            )));
        }
        None => any_grpo,
    };

    if use_grpo {
        let world_size = world_size_opt.unwrap_or(1);
        let rank = rank_opt.unwrap_or(0);
        let batch_size = batch_size_opt.unwrap_or(4);
        let epoch = epoch_opt.unwrap_or(0);
        let seed = seed_opt.unwrap_or(42);
        let min_group_size = min_group_size_opt.unwrap_or(2);
        let min_policy_version = min_policy_version_opt.unwrap_or(0);
        let skip_zero_variance = skip_zero_variance_opt.unwrap_or(true);
        if world_size == 0 || world_size > 65_536 || rank >= world_size {
            return Err(DbError::InvalidArgument(format!(
                "invalid TicketRlvrStream GRPO rank {rank}/{world_size}"
            )));
        }
        if batch_size == 0 || batch_size > 65_536 {
            return Err(DbError::InvalidArgument(format!(
                "invalid TicketRlvrStream GRPO batch_size {batch_size} (must be 1..=65536)"
            )));
        }
        if min_group_size == 0 || min_group_size > 10_000 {
            return Err(DbError::InvalidArgument(format!(
                "invalid TicketRlvrStream GRPO min_group_size {min_group_size} (must be 1..=10000)"
            )));
        }
        let mut obj = BTreeMap::new();
        obj.insert("mode".into(), JsonValue::String("grpo".into()));
        obj.insert("rank".into(), JsonValue::Int(rank as i64));
        obj.insert("world_size".into(), JsonValue::Int(world_size as i64));
        obj.insert("batch_size".into(), JsonValue::Int(batch_size as i64));
        obj.insert("epoch".into(), JsonValue::Int(epoch as i64));
        obj.insert("seed".into(), JsonValue::Int(seed as i64));
        obj.insert(
            "min_group_size".into(),
            JsonValue::Int(min_group_size as i64),
        );
        obj.insert(
            "min_policy_version".into(),
            JsonValue::Int(min_policy_version as i64),
        );
        obj.insert(
            "skip_zero_variance".into(),
            JsonValue::Bool(skip_zero_variance),
        );
        if let Some(ref cur) = cursor_token {
            obj.insert("cursor_token".into(), JsonValue::String(cur.clone()));
        }
        if let Some(ref tid) = tenant_id {
            obj.insert("tenant_id".into(), JsonValue::String(tid.clone()));
        }
        let spec = JsonValue::Object(obj).to_canonical_string();
        return Ok(FlightCommand::RlvrStream {
            spec,
            prompt_group,
            method,
            partition_idx: 0,
            total_partitions: 1,
            limit,
            grpo: Some(GrpoFlightStreamParams {
                rank,
                world_size,
                batch_size,
                epoch,
                seed,
                min_group_size,
                min_policy_version,
                skip_zero_variance,
                cursor_token,
                tenant_id,
            }),
        });
    }

    if total_partitions > MAX_FLIGHT_PARTITIONS || partition_idx >= total_partitions {
        return Err(DbError::InvalidArgument(format!(
            "invalid TicketRlvrStream partition {partition_idx}/{total_partitions}"
        )));
    }
    let mut obj = BTreeMap::new();
    obj.insert("mode".into(), JsonValue::String("forest".into()));
    if let Some(ref pg) = prompt_group {
        obj.insert("prompt_group".into(), JsonValue::String(pg.clone()));
    }
    if let Some(ref m) = method {
        obj.insert("method".into(), JsonValue::String(m.clone()));
    }
    obj.insert("partition_idx".into(), JsonValue::Int(partition_idx as i64));
    obj.insert(
        "total_partitions".into(),
        JsonValue::Int(total_partitions as i64),
    );
    if let Some(l) = limit {
        obj.insert("limit".into(), JsonValue::Int(l as i64));
    }
    let spec = JsonValue::Object(obj).to_canonical_string();
    Ok(FlightCommand::RlvrStream {
        spec,
        prompt_group,
        method,
        partition_idx,
        total_partitions,
        limit,
        grpo: None,
    })
}

fn parse_vla_stream_proto(value: &[u8]) -> Result<FlightCommand> {
    let mut r = ProtoReader::new(value);
    let mut embodiment_id: Option<String> = None;
    let mut partition_idx: usize = 0;
    let mut total_partitions: usize = 1;
    let mut limit: Option<usize> = None;
    while let Some((field, wire)) = r.read_tag()? {
        match (field, wire) {
            (1, WireType::LengthDelimited) => {
                let s = r.read_string()?;
                if !s.is_empty() {
                    embodiment_id = Some(s);
                }
            }
            (2, WireType::Varint) => partition_idx = r.read_varint()? as usize,
            (3, WireType::Varint) => total_partitions = (r.read_varint()? as usize).max(1),
            (4, WireType::Varint) => {
                let l = r.read_varint()? as usize;
                if l > 0 {
                    limit = Some(l);
                }
            }
            _ => r.skip(wire)?,
        }
    }
    if total_partitions > MAX_FLIGHT_PARTITIONS || partition_idx >= total_partitions {
        return Err(DbError::InvalidArgument(format!(
            "invalid TicketVlaStream partition {partition_idx}/{total_partitions}"
        )));
    }
    let mut obj = BTreeMap::new();
    if let Some(ref emb) = embodiment_id {
        obj.insert("embodiment_id".into(), JsonValue::String(emb.clone()));
    }
    obj.insert("partition_idx".into(), JsonValue::Int(partition_idx as i64));
    obj.insert(
        "total_partitions".into(),
        JsonValue::Int(total_partitions as i64),
    );
    if let Some(l) = limit {
        obj.insert("limit".into(), JsonValue::Int(l as i64));
    }
    let spec = JsonValue::Object(obj).to_canonical_string();
    Ok(FlightCommand::VlaStream {
        spec,
        embodiment_id,
        partition_idx,
        total_partitions,
        limit,
    })
}

fn parse_kv_stream_params(spec: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let trimmed = spec.trim();
    if trimmed.starts_with('{')
        && let Ok(JsonValue::Object(map)) = crate::codec::json::parse(trimmed)
    {
        for (k, v) in map {
            let s = match v {
                JsonValue::String(st) => st,
                JsonValue::Int(i) => i.to_string(),
                JsonValue::Float(f) => f.to_string(),
                JsonValue::Bool(b) => b.to_string(),
                _ => continue,
            };
            out.insert(k.to_ascii_lowercase(), s);
        }
        return out;
    }
    for pair in trimmed.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let k = k.trim().to_ascii_lowercase();
            let v = v.trim().to_string();
            if !k.is_empty() && !v.is_empty() {
                out.insert(k, v);
            }
        }
    }
    out
}

fn parse_rlvr_stream_spec(spec: &str) -> Result<FlightCommand> {
    let map = parse_kv_stream_params(spec);
    let prompt_group = map.get("prompt_group").cloned().filter(|s| !s.is_empty());
    let method = map.get("method").cloned().filter(|s| !s.is_empty());
    let mode = map
        .get("mode")
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    let parse_opt_usize = |k: &str| -> Result<Option<usize>> {
        match map.get(k) {
            None => Ok(None),
            Some(s) => s
                .parse::<usize>()
                .map(Some)
                .map_err(|_| DbError::InvalidArgument(format!("invalid integer '{k}' = '{s}'"))),
        }
    };
    let parse_opt_u64 = |k: &str| -> Result<Option<u64>> {
        match map.get(k) {
            None => Ok(None),
            Some(s) => s
                .parse::<u64>()
                .map(Some)
                .map_err(|_| DbError::InvalidArgument(format!("invalid integer '{k}' = '{s}'"))),
        }
    };
    let rank_opt = parse_opt_usize("rank")?;
    let world_size_opt = parse_opt_usize("world_size")?;
    let batch_size_opt = parse_opt_usize("batch_size")?;
    let epoch_opt = parse_opt_u64("epoch")?;
    let seed_opt = parse_opt_u64("seed")?;
    let min_group_size_opt = parse_opt_usize("min_group_size")?;
    let min_policy_version_opt = parse_opt_u64("min_policy_version")?;
    let skip_zero_variance_opt = match map.get("skip_zero_variance") {
        None => None,
        Some(s) => match s.trim().to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" => Some(true),
            "0" | "false" | "no" => Some(false),
            _ => {
                return Err(DbError::InvalidArgument(format!(
                    "invalid boolean 'skip_zero_variance' = '{s}'"
                )));
            }
        },
    };
    let cursor_token = map
        .get("cursor_token")
        .or_else(|| map.get("cursor"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());
    let tenant_id = map
        .get("tenant_id")
        .or_else(|| map.get("tenant"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    let any_grpo = rank_opt.is_some()
        || world_size_opt.is_some()
        || batch_size_opt.is_some()
        || epoch_opt.is_some()
        || seed_opt.is_some()
        || min_group_size_opt.is_some()
        || min_policy_version_opt.is_some()
        || skip_zero_variance_opt.is_some()
        || cursor_token.is_some()
        || tenant_id.is_some();
    let use_grpo = match mode.as_deref() {
        Some("grpo" | "live_grpo" | "grpo_live") => true,
        Some("forest" | "rollout_forest") => false,
        Some(other) => {
            return Err(DbError::InvalidArgument(format!(
                "unsupported rlvr_stream mode '{other}' (expected 'grpo' or 'forest')"
            )));
        }
        None => any_grpo,
    };

    if use_grpo {
        let world_size = world_size_opt.unwrap_or(1);
        let rank = rank_opt.unwrap_or(0);
        let batch_size = batch_size_opt.unwrap_or(4);
        let epoch = epoch_opt.unwrap_or(0);
        let seed = seed_opt.unwrap_or(42);
        let min_group_size = min_group_size_opt.unwrap_or(2);
        let min_policy_version = min_policy_version_opt.unwrap_or(0);
        let skip_zero_variance = skip_zero_variance_opt.unwrap_or(true);
        if world_size == 0 || world_size > 65_536 || rank >= world_size {
            return Err(DbError::InvalidArgument(format!(
                "invalid rlvr_stream GRPO rank {rank}/{world_size}"
            )));
        }
        if batch_size == 0 || batch_size > 65_536 {
            return Err(DbError::InvalidArgument(format!(
                "invalid rlvr_stream GRPO batch_size {batch_size} (must be 1..=65536)"
            )));
        }
        if min_group_size == 0 || min_group_size > 10_000 {
            return Err(DbError::InvalidArgument(format!(
                "invalid rlvr_stream GRPO min_group_size {min_group_size} (must be 1..=10000)"
            )));
        }
        return Ok(FlightCommand::RlvrStream {
            spec: spec.to_string(),
            prompt_group,
            method,
            partition_idx: 0,
            total_partitions: 1,
            limit: None,
            grpo: Some(GrpoFlightStreamParams {
                rank,
                world_size,
                batch_size,
                epoch,
                seed,
                min_group_size,
                min_policy_version,
                skip_zero_variance,
                cursor_token,
                tenant_id,
            }),
        });
    }

    let partition_idx = map
        .get("partition_idx")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let total_partitions = map
        .get("total_partitions")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let limit = map
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0);
    if total_partitions > MAX_FLIGHT_PARTITIONS || partition_idx >= total_partitions {
        return Err(DbError::InvalidArgument(format!(
            "invalid rlvr_stream partition {partition_idx}/{total_partitions}"
        )));
    }
    Ok(FlightCommand::RlvrStream {
        spec: spec.to_string(),
        prompt_group,
        method,
        partition_idx,
        total_partitions,
        limit,
        grpo: None,
    })
}

fn parse_vla_stream_spec(spec: &str) -> Result<FlightCommand> {
    let map = parse_kv_stream_params(spec);
    let embodiment_id = map.get("embodiment_id").cloned().filter(|s| !s.is_empty());
    let partition_idx = map
        .get("partition_idx")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(0);
    let total_partitions = map
        .get("total_partitions")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(1)
        .max(1);
    let limit = map
        .get("limit")
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0);
    if total_partitions > MAX_FLIGHT_PARTITIONS || partition_idx >= total_partitions {
        return Err(DbError::InvalidArgument(format!(
            "invalid vla_stream partition {partition_idx}/{total_partitions}"
        )));
    }
    Ok(FlightCommand::VlaStream {
        spec: spec.to_string(),
        embodiment_id,
        partition_idx,
        total_partitions,
        limit,
    })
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
            let (raw_sql, transaction_id) = parse_string_and_tx_id(value)?;
            let sql = raw_sql.trim().to_string();
            if sql.is_empty() {
                return Err(DbError::InvalidArgument(
                    "CommandStatementQuery.query must not be empty".into(),
                ));
            }
            Ok(FlightCommand::StatementQuery {
                sql,
                is_flight_sql: true,
                transaction_id,
            })
        }
        "arrow.flight.protocol.sql.CommandPreparedStatementQuery" => {
            let handle = pb_find_bytes_field(value, 1)?;
            if handle.is_empty() {
                return Err(DbError::InvalidArgument(
                    "CommandPreparedStatementQuery.prepared_statement_handle must not be empty"
                        .into(),
                ));
            }
            Ok(FlightCommand::PreparedStatementQuery { handle })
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
        "trajectdb.flight.v1.TicketRlvrStream" => parse_rlvr_stream_proto(value),
        "trajectdb.flight.v1.TicketVlaStream" => parse_vla_stream_proto(value),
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
        if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_RLVR_STREAM_PREFIX) {
            return parse_rlvr_stream_spec(spec);
        }
        if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_VLA_STREAM_PREFIX) {
            return parse_vla_stream_spec(spec);
        }
        return Ok(FlightCommand::StatementQuery {
            sql,
            is_flight_sql: false,
            transaction_id: None,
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
                transaction_id: None,
            });
        }
    }
    Err(DbError::InvalidArgument(
        "FlightDescriptor must specify cmd (SQL / Flight SQL Any) or valid table path".into(),
    ))
}

fn is_readonly_statement(stmt: &crate::query::ast::Statement) -> bool {
    matches!(
        stmt,
        crate::query::ast::Statement::Select(_)
            | crate::query::ast::Statement::SetOp { .. }
            | crate::query::ast::Statement::Explain(_)
            | crate::query::ast::Statement::Stats
            | crate::query::ast::Statement::ShowTables
    )
}

fn validate_flight_readonly_sql(sql: &str) -> Result<()> {
    match crate::query::parser::parse_query(sql) {
        Ok(ref stmt) if is_readonly_statement(stmt) => Ok(()),
        Ok(_) => Err(DbError::InvalidArgument(
            "Arrow Flight strictly allows read-only SELECT queries".into(),
        )),
        Err(e) => Err(e),
    }
}

/// Normalize a Flight SQL prepared template: converts unquoted JDBC/Flight `?` placeholders
/// into `$1, $2, ...` while respecting SQL comments, `E'...'`/`e'...'` escape string literals,
/// and standard quoted literals, returning `(normalized_template, max_param_index)`.
/// Mixing `?` and `$N` placeholders in the same statement is rejected.
fn normalize_flight_sql_placeholders(sql: &str) -> Result<(String, usize)> {
    if sql.len() > MAX_EXPANDED_FLIGHT_SQL_BYTES {
        return Err(DbError::InvalidArgument(
            "prepared SQL template exceeds maximum byte length".into(),
        ));
    }
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(sql.len() + 16);
    let mut i = 0usize;
    let mut q_counter = 0usize;
    let mut saw_dollar_param = false;
    let mut max_param = 0usize;

    while i < bytes.len() {
        // Line comment `-- ... \n`
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Block comment `/* ... */`
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            out.push_str(&sql[start..i]);
            continue;
        }
        // PostgreSQL `E'...'` / `e'...'` escape string literals (matches `src/query/lexer.rs`)
        if (bytes[i] == b'E' || bytes[i] == b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let start = i;
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    i += sql[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                }
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Single/double-quoted literals & backtick identifiers
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let q = bytes[i];
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                }
            }
            out.push_str(&sql[start..i]);
            continue;
        }
        // Positional `$N` placeholder
        if bytes[i] == b'$' && bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit()) {
            if q_counter > 0 {
                return Err(DbError::InvalidArgument(
                    "cannot mix '?' and '$N' placeholders in the same prepared statement".into(),
                ));
            }
            saw_dollar_param = true;
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let idx: usize = sql[start..end]
                .parse()
                .map_err(|_| DbError::InvalidArgument("invalid SQL parameter index".into()))?;
            if idx == 0 || idx > 4096 {
                return Err(DbError::InvalidArgument(format!(
                    "SQL parameter index ${idx} out of supported range 1..=4096"
                )));
            }
            max_param = max_param.max(idx);
            out.push_str(&sql[i..end]);
            i = end;
            continue;
        }
        // JDBC/Flight `?` positional placeholder
        if bytes[i] == b'?' {
            if saw_dollar_param {
                return Err(DbError::InvalidArgument(
                    "cannot mix '?' and '$N' placeholders in the same prepared statement".into(),
                ));
            }
            q_counter += 1;
            if q_counter > 4096 {
                return Err(DbError::InvalidArgument(
                    "SQL parameter count exceeds limit of 4096".into(),
                ));
            }
            max_param = max_param.max(q_counter);
            out.push('$');
            out.push_str(&q_counter.to_string());
            i += 1;
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok((out, max_param))
}

fn format_typed_sql_literal(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => "NULL".to_string(),
        JsonValue::Bool(b) => if *b { "TRUE" } else { "FALSE" }.to_string(),
        JsonValue::Int(i) => {
            if *i < 0 {
                format!("({i})")
            } else {
                i.to_string()
            }
        }
        JsonValue::Float(f) => {
            if f.is_finite() {
                let s = f.to_string();
                if s.starts_with('-') {
                    format!("({s})")
                } else {
                    s
                }
            } else {
                "NULL".to_string()
            }
        }
        JsonValue::String(s) => {
            let escaped = s.replace('\0', "").replace('\'', "''");
            format!("'{escaped}'")
        }
        other => {
            let s = other.to_canonical_string().replace('\0', "").replace('\'', "''");
            format!("'{s}'")
        }
    }
}

/// Type-preserving, SQL-injection-proof lexical parameter binder for Arrow Flight SQL prepared
/// statements (`$1, $2, ...`), strictly skipping comments, `E'...'`/`e'...'` escape strings,
/// and quoted literals while enforcing `MAX_EXPANDED_FLIGHT_SQL_BYTES` and preventing token gluing.
fn bind_arrow_params_to_sql(template: &str, params: &[JsonValue]) -> Result<String> {
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len().saturating_add(64));
    let push_bounded = |dst: &mut String, piece: &str| -> Result<()> {
        if dst.len().saturating_add(piece.len()) > MAX_EXPANDED_FLIGHT_SQL_BYTES {
            return Err(DbError::ResourceExhausted(format!(
                "bound SQL statement exceeds {MAX_EXPANDED_FLIGHT_SQL_BYTES} byte safety cap"
            )));
        }
        dst.push_str(piece);
        Ok(())
    };
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_bounded(&mut out, &template[start..i])?;
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            push_bounded(&mut out, &template[start..i])?;
            continue;
        }
        // PostgreSQL `E'...'` / `e'...'` escape string literals (matches `src/query/lexer.rs`)
        if (bytes[i] == b'E' || bytes[i] == b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let start = i;
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                    i += template[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += template[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                }
            }
            push_bounded(&mut out, &template[start..i])?;
            continue;
        }
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let q = bytes[i];
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += template[i..].chars().next().map(|c| c.len_utf8()).unwrap_or(1);
                }
            }
            push_bounded(&mut out, &template[start..i])?;
            continue;
        }
        if bytes[i] == b'$' && bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit()) {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let idx: usize = template[start..end]
                .parse()
                .map_err(|_| DbError::InvalidArgument("invalid prepared parameter index".into()))?;
            if idx == 0 || idx > params.len() {
                return Err(DbError::InvalidArgument(format!(
                    "prepared parameter ${idx} out of range (have {} bound parameters)",
                    params.len()
                )));
            }
            // Prevent token gluing such as `E$1` -> `E'...'` or `SELECT$1` -> `SELECTNULL`.
            if out
                .as_bytes()
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                push_bounded(&mut out, " ")?;
            }
            let lit = format_typed_sql_literal(&params[idx - 1]);
            push_bounded(&mut out, &lit)?;
            if lit
                .as_bytes()
                .last()
                .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
                && bytes
                    .get(end)
                    .is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
            {
                push_bounded(&mut out, " ")?;
            }
            i = end;
            continue;
        }
        let ch = template[i..].chars().next().unwrap();
        let clen = ch.len_utf8();
        push_bounded(&mut out, &template[i..i + clen])?;
        i += clen;
    }
    Ok(out)
}

fn parse_and_validate_prepared_sql(
    normalized_sql: &str,
    param_count: usize,
) -> Result<crate::query::ast::Statement> {
    if param_count == 0 {
        return crate::query::parser::parse_query(normalized_sql);
    }
    let null_params = vec![JsonValue::Null; param_count];
    let probe_null = bind_arrow_params_to_sql(normalized_sql, &null_params)?;
    match crate::query::parser::parse_query(&probe_null) {
        Ok(stmt) => Ok(stmt),
        Err(_) => {
            let int_params = vec![JsonValue::Int(1); param_count];
            let probe_int = bind_arrow_params_to_sql(normalized_sql, &int_params)?;
            crate::query::parser::parse_query(&probe_int)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn infer_prepared_schemas(
    db: &TrajectDb,
    stmt: &crate::query::ast::Statement,
    normalized_sql: &str,
    param_count: usize,
    resolved_role: Option<&str>,
    is_admin: bool,
    caller_tenant: Option<&str>,
    tx_session: Option<&str>,
) -> Result<(Vec<u8>, Vec<u8>)> {
    // 1. Parameter schema (inferred from INSERT column types if available, else Utf8)
    let param_schema = if param_count == 0 {
        Schema::empty()
    } else {
        let mut param_fields: Vec<Field> = (1..=param_count)
            .map(|i| Field::new(format!("param_{i}"), DataType::Utf8, true))
            .collect();
        if let crate::query::ast::Statement::InsertInto { table, columns, .. } = stmt {
            let all_tables = flight_all_tables(db, resolved_role, is_admin, caller_tenant);
            if let Some((_, tschema)) = all_tables
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(table))
            {
                let target_cols: Vec<String> = if columns.is_empty() {
                    tschema.fields().iter().map(|f| f.name().clone()).collect()
                } else {
                    columns.clone()
                };
                for (idx, cname) in target_cols.iter().enumerate() {
                    if idx < param_fields.len() {
                        let dt = tschema
                            .fields()
                            .iter()
                            .find(|f| f.name().eq_ignore_ascii_case(cname))
                            .map(|f| f.data_type().clone())
                            .unwrap_or(DataType::Utf8);
                        param_fields[idx] = Field::new(cname.clone(), dt, true);
                    }
                }
            }
        }
        Schema::new(param_fields)
    };
    let parameter_schema_ipc = encode_arrow_ipc_schema(&param_schema)?;

    // 2. Dataset schema (empty for DML/DDL updates, real Arrow IPC Schema for queries!)
    if !is_readonly_statement(stmt) {
        return Ok((Vec::new(), parameter_schema_ipc));
    }

    // Fast path for SELECT from a known table without scanning data
    if let crate::query::ast::Statement::Select(sel) = stmt {
        let all_tables = flight_all_tables(db, resolved_role, is_admin, caller_tenant);
        let table_name = sel.from_raw_name.as_deref().or(match &sel.from {
            crate::query::ast::TableRef::Spans => Some("spans"),
            crate::query::ast::TableRef::Traces => Some("traces"),
            crate::query::ast::TableRef::Users => Some("users"),
            crate::query::ast::TableRef::Conversations => Some("conversations"),
            crate::query::ast::TableRef::Scores => Some("scores"),
            crate::query::ast::TableRef::SensorFrames => Some("sensor_frames"),
            crate::query::ast::TableRef::Memories => Some("memories"),
            crate::query::ast::TableRef::Experiments => Some("experiments"),
            crate::query::ast::TableRef::VoiceSessions => Some("voice_sessions"),
            crate::query::ast::TableRef::VoiceTurns => Some("voice_turns"),
            crate::query::ast::TableRef::MediaTracks => Some("media_tracks"),
            crate::query::ast::TableRef::Datasets => Some("datasets"),
            crate::query::ast::TableRef::MaterializedView(name) => Some(name.as_str()),
            _ => None,
        });
        if let Some(tname) = table_name
            && let Some((_, tschema)) = all_tables
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(tname))
            && sel.joins.is_empty()
        {
            let mut out_fields: Vec<Field> = Vec::new();
            let mut all_resolved = !sel.projections.is_empty();
            for item in &sel.projections {
                match item {
                    crate::query::ast::SelectItem::Wildcard => {
                        for f in tschema.fields() {
                            out_fields.push((**f).clone());
                        }
                    }
                    crate::query::ast::SelectItem::Expr { expr, alias } => {
                        if let crate::query::ast::Expr::Column(col) = expr {
                            let bare = col.rsplit('.').next().unwrap_or(col);
                            if let Some(f) = tschema
                                .fields()
                                .iter()
                                .find(|f| f.name().eq_ignore_ascii_case(bare))
                            {
                                let out_name = alias.clone().unwrap_or_else(|| f.name().clone());
                                out_fields.push(Field::new(out_name, f.data_type().clone(), true));
                            } else {
                                all_resolved = false;
                                break;
                            }
                        } else {
                            all_resolved = false;
                            break;
                        }
                    }
                }
            }
            if all_resolved && !out_fields.is_empty() {
                let ds = Schema::new(out_fields);
                return Ok((encode_arrow_ipc_schema(&ds)?, parameter_schema_ipc));
            }
        }
    }

    // General path: probe schema with LIMIT 0 wrapper so preparing a query never runs an
    // unbounded table scan, falling back to Int(1) when NULL fails syntax parsing (e.g. `LIMIT ?`).
    let base_probe_sql = if param_count == 0 {
        normalized_sql.to_string()
    } else {
        let probe_null =
            bind_arrow_params_to_sql(normalized_sql, &vec![JsonValue::Null; param_count])?;
        if crate::query::parser::parse_query(&probe_null).is_ok() {
            probe_null
        } else {
            bind_arrow_params_to_sql(normalized_sql, &vec![JsonValue::Int(1); param_count])?
        }
    };
    let probe_sql = if matches!(
        stmt,
        crate::query::ast::Statement::Select(_) | crate::query::ast::Statement::SetOp { .. }
    ) {
        let inner = base_probe_sql.trim().trim_end_matches(';').trim();
        let wrapped = format!("SELECT * FROM ({inner}) AS __probe LIMIT 0");
        if crate::query::parser::parse_query(&wrapped).is_ok() {
            wrapped
        } else {
            base_probe_sql
        }
    } else {
        base_probe_sql
    };
    let res = match tx_session {
        Some(sid) => db.query_in_session(&probe_sql, resolved_role, sid)?,
        None => db.query_as_role(&probe_sql, resolved_role)?,
    };
    if res.columns.is_empty() {
        return Ok((encode_arrow_ipc_schema(&Schema::empty())?, parameter_schema_ipc));
    }
    let (schema, _) = build_query_arrow_batches(&res.columns, &res.rows, FLIGHT_BATCH_ROWS)?;
    Ok((encode_arrow_ipc_schema(&schema)?, parameter_schema_ipc))
}

fn flight_arrow_cell_to_json(
    array: &dyn Array,
    row_idx: usize,
    cell_bytes_acc: &mut usize,
    max_cell_bytes: usize,
) -> Result<JsonValue> {
    let charge = |acc: &mut usize, delta: usize| -> Result<()> {
        *acc = acc.saturating_add(delta);
        if *acc > max_cell_bytes {
            return Err(DbError::ResourceExhausted(format!(
                "Arrow Flight DoPut payload exceeded {max_cell_bytes} byte safety limit"
            )));
        }
        Ok(())
    };
    if array.is_null(row_idx) {
        charge(cell_bytes_acc, 1)?;
        return Ok(JsonValue::Null);
    }
    match array.data_type() {
        DataType::Null => {
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Null)
        }
        DataType::Boolean => {
            let a = array
                .as_any()
                .downcast_ref::<BooleanArray>()
                .ok_or_else(|| DbError::Codec("Arrow BooleanArray downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Bool(a.value(row_idx)))
        }
        DataType::Int8 => {
            let a = array
                .as_any()
                .downcast_ref::<Int8Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int8Array downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int16 => {
            let a = array
                .as_any()
                .downcast_ref::<Int16Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int16Array downcast failed".into()))?;
            charge(cell_bytes_acc, 2)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int32 => {
            let a = array
                .as_any()
                .downcast_ref::<Int32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Int64 => {
            let a = array
                .as_any()
                .downcast_ref::<Int64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Int64Array downcast failed".into()))?;
            charge(cell_bytes_acc, 8)?;
            Ok(JsonValue::Int(a.value(row_idx)))
        }
        DataType::UInt8 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt8Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt8Array downcast failed".into()))?;
            charge(cell_bytes_acc, 1)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt16 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt16Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt16Array downcast failed".into()))?;
            charge(cell_bytes_acc, 2)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt32 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt32Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::UInt64 => {
            let a = array
                .as_any()
                .downcast_ref::<UInt64Array>()
                .ok_or_else(|| DbError::Codec("Arrow UInt64Array downcast failed".into()))?;
            let v = a.value(row_idx);
            charge(cell_bytes_acc, 8)?;
            if v <= i64::MAX as u64 {
                Ok(JsonValue::Int(v as i64))
            } else {
                Ok(JsonValue::String(v.to_string()))
            }
        }
        DataType::Float16 => {
            let a = array
                .as_any()
                .downcast_ref::<Float16Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float16Array downcast failed".into()))?;
            let f = a.value(row_idx).to_f64();
            charge(cell_bytes_acc, 2)?;
            Ok(if f.is_finite() { JsonValue::Float(f) } else { JsonValue::Null })
        }
        DataType::Float32 => {
            let a = array
                .as_any()
                .downcast_ref::<Float32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float32Array downcast failed".into()))?;
            let f = a.value(row_idx) as f64;
            charge(cell_bytes_acc, 4)?;
            Ok(if f.is_finite() { JsonValue::Float(f) } else { JsonValue::Null })
        }
        DataType::Float64 => {
            let a = array
                .as_any()
                .downcast_ref::<Float64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Float64Array downcast failed".into()))?;
            let f = a.value(row_idx);
            charge(cell_bytes_acc, 8)?;
            Ok(if f.is_finite() { JsonValue::Float(f) } else { JsonValue::Null })
        }
        DataType::Utf8 => {
            let a = array
                .as_any()
                .downcast_ref::<StringArray>()
                .ok_or_else(|| DbError::Codec("Arrow StringArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::LargeUtf8 => {
            let a = array
                .as_any()
                .downcast_ref::<LargeStringArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeStringArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::Utf8View => {
            let a = array
                .as_any()
                .downcast_ref::<StringViewArray>()
                .ok_or_else(|| DbError::Codec("Arrow StringViewArray downcast failed".into()))?;
            let s = a.value(row_idx);
            charge(cell_bytes_acc, s.len().max(1))?;
            Ok(JsonValue::String(s.to_string()))
        }
        DataType::Binary => {
            let a = array
                .as_any()
                .downcast_ref::<BinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow BinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::LargeBinary => {
            let a = array
                .as_any()
                .downcast_ref::<LargeBinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeBinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::BinaryView => {
            let a = array
                .as_any()
                .downcast_ref::<BinaryViewArray>()
                .ok_or_else(|| DbError::Codec("Arrow BinaryViewArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::FixedSizeBinary(_) => {
            let a = array
                .as_any()
                .downcast_ref::<FixedSizeBinaryArray>()
                .ok_or_else(|| DbError::Codec("Arrow FixedSizeBinaryArray downcast failed".into()))?;
            let b = a.value(row_idx);
            charge(cell_bytes_acc, b.len().max(1))?;
            Ok(JsonValue::String(base64_encode(b)))
        }
        DataType::Timestamp(unit, _) => {
            charge(cell_bytes_acc, 8)?;
            let v = match unit {
                TimeUnit::Second => array
                    .as_any()
                    .downcast_ref::<TimestampSecondArray>()
                    .ok_or_else(|| DbError::Codec("TimestampSecondArray downcast failed".into()))?
                    .value(row_idx),
                TimeUnit::Millisecond => array
                    .as_any()
                    .downcast_ref::<TimestampMillisecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampMillisecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                TimeUnit::Microsecond => array
                    .as_any()
                    .downcast_ref::<TimestampMicrosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampMicrosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                TimeUnit::Nanosecond => array
                    .as_any()
                    .downcast_ref::<TimestampNanosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("TimestampNanosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
            };
            Ok(JsonValue::Int(v))
        }
        DataType::Date32 => {
            let a = array
                .as_any()
                .downcast_ref::<Date32Array>()
                .ok_or_else(|| DbError::Codec("Arrow Date32Array downcast failed".into()))?;
            charge(cell_bytes_acc, 4)?;
            Ok(JsonValue::Int(a.value(row_idx) as i64))
        }
        DataType::Date64 => {
            let a = array
                .as_any()
                .downcast_ref::<Date64Array>()
                .ok_or_else(|| DbError::Codec("Arrow Date64Array downcast failed".into()))?;
            charge(cell_bytes_acc, 8)?;
            Ok(JsonValue::Int(a.value(row_idx)))
        }
        DataType::Time32(unit) => {
            charge(cell_bytes_acc, 4)?;
            let v = match unit {
                TimeUnit::Second => array
                    .as_any()
                    .downcast_ref::<Time32SecondArray>()
                    .ok_or_else(|| DbError::Codec("Time32SecondArray downcast failed".into()))?
                    .value(row_idx),
                TimeUnit::Millisecond => array
                    .as_any()
                    .downcast_ref::<Time32MillisecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("Time32MillisecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                _ => return Err(DbError::Codec(format!("unexpected Time32 unit {unit:?}"))),
            };
            Ok(JsonValue::Int(v as i64))
        }
        DataType::Time64(unit) => {
            charge(cell_bytes_acc, 8)?;
            let v = match unit {
                TimeUnit::Microsecond => array
                    .as_any()
                    .downcast_ref::<Time64MicrosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("Time64MicrosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                TimeUnit::Nanosecond => array
                    .as_any()
                    .downcast_ref::<Time64NanosecondArray>()
                    .ok_or_else(|| {
                        DbError::Codec("Time64NanosecondArray downcast failed".into())
                    })?
                    .value(row_idx),
                _ => return Err(DbError::Codec(format!("unexpected Time64 unit {unit:?}"))),
            };
            Ok(JsonValue::Int(v))
        }
        DataType::Decimal128(_, scale) => {
            let a = array
                .as_any()
                .downcast_ref::<Decimal128Array>()
                .ok_or_else(|| DbError::Codec("Arrow Decimal128Array downcast failed".into()))?;
            let raw = a.value(row_idx);
            charge(cell_bytes_acc, 16)?;
            if *scale == 0
                && let Ok(i) = i64::try_from(raw)
            {
                Ok(JsonValue::Int(i))
            } else {
                Ok(JsonValue::Float((raw as f64) / 10f64.powi(*scale as i32)))
            }
        }
        DataType::List(_) => {
            let a = array
                .as_any()
                .downcast_ref::<ListArray>()
                .ok_or_else(|| DbError::Codec("Arrow ListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(flight_arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::LargeList(_) => {
            let a = array
                .as_any()
                .downcast_ref::<LargeListArray>()
                .ok_or_else(|| DbError::Codec("Arrow LargeListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(flight_arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::FixedSizeList(_, _) => {
            let a = array
                .as_any()
                .downcast_ref::<FixedSizeListArray>()
                .ok_or_else(|| DbError::Codec("Arrow FixedSizeListArray downcast failed".into()))?;
            let sub = a.value(row_idx);
            let mut out = Vec::with_capacity(sub.len());
            for i in 0..sub.len() {
                out.push(flight_arrow_cell_to_json(
                    sub.as_ref(),
                    i,
                    cell_bytes_acc,
                    max_cell_bytes,
                )?);
            }
            Ok(JsonValue::Array(out))
        }
        DataType::Struct(fields) => {
            let a = array
                .as_any()
                .downcast_ref::<StructArray>()
                .ok_or_else(|| DbError::Codec("Arrow StructArray downcast failed".into()))?;
            let mut m = BTreeMap::new();
            for (fi, field) in fields.iter().enumerate() {
                m.insert(
                    field.name().clone(),
                    flight_arrow_cell_to_json(
                        a.column(fi).as_ref(),
                        row_idx,
                        cell_bytes_acc,
                        max_cell_bytes,
                    )?,
                );
            }
            Ok(JsonValue::Object(m))
        }
        other => Err(DbError::InvalidArgument(format!(
            "unsupported Arrow Flight DoPut column data type '{other}'"
        ))),
    }
}

/// Decode streaming `FlightData` messages into `(Option<Arc<Schema>>, Vec<RecordBatch>)` with strict
/// byte and row DoS caps. Returns `(None, Vec::new())` if no `data_header` IPC messages were sent.
fn decode_doput_flight_data_batches(
    frames: &[ParsedFlightData],
) -> Result<(Option<Arc<Schema>>, Vec<RecordBatch>)> {
    let ipc_frames: Vec<&ParsedFlightData> = frames
        .iter()
        .filter(|f| !f.data_header.is_empty())
        .collect();
    if ipc_frames.is_empty() {
        return Ok((None, Vec::new()));
    }
    let mut raw_total = 0usize;
    for f in &ipc_frames {
        raw_total = raw_total
            .saturating_add(f.data_header.len())
            .saturating_add(f.data_body.len())
            .saturating_add(16);
        if raw_total > MAX_FLIGHT_INGEST_BYTES {
            return Err(DbError::ResourceExhausted(format!(
                "Arrow Flight DoPut stream exceeds {MAX_FLIGHT_INGEST_BYTES} byte limit"
            )));
        }
    }
    let opts = IpcWriteOptions::default();
    let mut ipc_stream = Vec::with_capacity(raw_total + 16);
    for f in &ipc_frames {
        write_message(
            &mut ipc_stream,
            EncodedData {
                ipc_message: f.data_header.clone(),
                arrow_data: f.data_body.clone(),
            },
            &opts,
        )
        .map_err(|e| DbError::InvalidArgument(format!("invalid Arrow IPC FlightData frame: {e}")))?;
    }
    ipc_stream.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);

    let reader = ArrowIpcStreamReader::try_new(Cursor::new(ipc_stream), None)
        .map_err(|e| DbError::InvalidArgument(format!("Arrow IPC stream decode failed: {e}")))?;
    let schema = reader.schema();
    let mut batches = Vec::new();
    let mut total_rows = 0usize;
    for batch_res in reader {
        let batch = batch_res
            .map_err(|e| DbError::InvalidArgument(format!("Arrow IPC RecordBatch error: {e}")))?;
        total_rows = total_rows.saturating_add(batch.num_rows());
        if total_rows > MAX_FLIGHT_INGEST_ROWS {
            return Err(DbError::ResourceExhausted(format!(
                "Arrow Flight DoPut stream exceeds {MAX_FLIGHT_INGEST_ROWS} row limit"
            )));
        }
        batches.push(batch);
    }
    Ok((Some(schema), batches))
}

fn batches_to_positional_param_rows_bounded(
    batches: &[RecordBatch],
    max_rows: usize,
    max_bytes: usize,
) -> Result<(Vec<Vec<JsonValue>>, usize)> {
    let mut rows = Vec::new();
    let mut cell_bytes = 0usize;
    for batch in batches {
        let ncols = batch.num_columns();
        for r in 0..batch.num_rows() {
            if rows.len() >= max_rows {
                return Err(if max_rows == 1 {
                    DbError::InvalidArgument(
                        "prepared read-only query accepts at most 1 bound parameter row".into(),
                    )
                } else {
                    DbError::ResourceExhausted(format!(
                        "Arrow Flight DoPut parameter rows exceed {max_rows} limit"
                    ))
                });
            }
            let mut vals = Vec::with_capacity(ncols);
            for c in 0..ncols {
                vals.push(flight_arrow_cell_to_json(
                    batch.column(c).as_ref(),
                    r,
                    &mut cell_bytes,
                    max_bytes,
                )?);
            }
            rows.push(vals);
        }
    }
    let approx_bytes = estimate_param_rows_bytes(&rows).max(cell_bytes);
    if approx_bytes > max_bytes {
        return Err(DbError::ResourceExhausted(format!(
            "Arrow Flight DoPut bound parameters exceed {max_bytes} byte safety limit"
        )));
    }
    Ok((rows, approx_bytes))
}

fn batches_to_positional_param_rows(batches: &[RecordBatch]) -> Result<Vec<Vec<JsonValue>>> {
    let (rows, _) = batches_to_positional_param_rows_bounded(
        batches,
        MAX_FLIGHT_INGEST_ROWS,
        MAX_FLIGHT_INGEST_BYTES,
    )?;
    Ok(rows)
}

fn batches_to_named_rows(
    schema: &Schema,
    batches: &[RecordBatch],
) -> Result<Vec<BTreeMap<String, JsonValue>>> {
    let col_names: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
    let mut rows = Vec::new();
    let mut cell_bytes = 0usize;
    for batch in batches {
        for r in 0..batch.num_rows() {
            if rows.len() >= MAX_FLIGHT_INGEST_ROWS {
                return Err(DbError::ResourceExhausted(format!(
                    "Arrow Flight DoPut ingest exceeds {MAX_FLIGHT_INGEST_ROWS} row limit"
                )));
            }
            let mut map = BTreeMap::new();
            for (c, cname) in col_names.iter().enumerate() {
                let v = flight_arrow_cell_to_json(
                    batch.column(c).as_ref(),
                    r,
                    &mut cell_bytes,
                    MAX_FLIGHT_INGEST_BYTES,
                )?;
                map.insert(cname.clone(), v);
            }
            rows.push(map);
        }
    }
    Ok(rows)
}

fn encode_do_put_update_result(record_count: i64) -> Vec<u8> {
    let mut dur = ProtoWriter::new();
    dur.write_varint(1, record_count as u64);
    let mut pr = ProtoWriter::new();
    pr.write_bytes(1, &dur.into_bytes());
    pr.into_bytes()
}

fn encode_do_put_prepared_result(handle: &[u8]) -> Vec<u8> {
    let mut dpr = ProtoWriter::new();
    dpr.write_bytes(1, handle);
    let mut pr = ProtoWriter::new();
    pr.write_bytes(1, &dpr.into_bytes());
    pr.into_bytes()
}

fn extract_affected_record_count(res: &crate::query::executor::QueryResult) -> i64 {
    let status = res
        .rows
        .first()
        .and_then(|r| r.first())
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let affected = res
        .columns
        .iter()
        .position(|c| c.eq_ignore_ascii_case("affected"))
        .and_then(|ci| res.rows.first().and_then(|r| r.get(ci)))
        .and_then(|v| v.as_i64());
    if status.starts_with("INSERT") || status.starts_with("UPDATE") || status.starts_with("DELETE")
    {
        affected.unwrap_or(0)
    } else if status.starts_with("CREATE")
        || status.starts_with("DROP")
        || status.starts_with("ALTER")
        || status.starts_with("TRUNCATE")
        || status.starts_with("RENAME")
    {
        0
    } else {
        affected.unwrap_or(0)
    }
}

fn slice_batches_range(
    batches: &[RecordBatch],
    start: usize,
    end: usize,
) -> Vec<RecordBatch> {
    if start >= end {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut cursor = 0usize;
    for b in batches {
        let blen = b.num_rows();
        let b_end = cursor + blen;
        let lo = start.max(cursor);
        let hi = end.min(b_end);
        if lo < hi {
            out.push(b.slice(lo - cursor, hi - lo));
        }
        cursor = b_end;
        if cursor >= end {
            break;
        }
    }
    out
}

fn partition_batches_disjoint(
    batches: &[RecordBatch],
    total_rows: usize,
    total_partitions: usize,
) -> Vec<Vec<RecordBatch>> {
    let n = total_partitions.max(1);
    let mut parts = Vec::with_capacity(n);
    for p in 0..n {
        let start = (total_rows * p) / n;
        let end = (total_rows * (p + 1)) / n;
        parts.push(slice_batches_range(batches, start, end));
    }
    parts
}

fn encode_partitioned_ticket_payload(
    snapshot_id: u64,
    partition_idx: usize,
    total_partitions: usize,
    is_flight_sql: bool,
    tx_session: Option<&str>,
    sql: &str,
) -> Vec<u8> {
    let tx_b = tx_session.unwrap_or("").as_bytes();
    let tx_len = tx_b.len().min(u16::MAX as usize);
    let mut buf = Vec::with_capacity(8 + 4 + 4 + 1 + 2 + tx_len + sql.len());
    buf.extend_from_slice(&snapshot_id.to_be_bytes());
    buf.extend_from_slice(&(partition_idx as u32).to_be_bytes());
    buf.extend_from_slice(&(total_partitions as u32).to_be_bytes());
    buf.push(if is_flight_sql { 1 } else { 0 });
    buf.extend_from_slice(&(tx_len as u16).to_be_bytes());
    buf.extend_from_slice(&tx_b[..tx_len]);
    buf.extend_from_slice(sql.as_bytes());
    buf
}

fn decode_partitioned_ticket_payload(payload: &[u8]) -> Result<FlightCommand> {
    if payload.len() < 19 {
        return Err(DbError::InvalidArgument(
            "malformed partitioned Arrow Flight ticket payload".into(),
        ));
    }
    let snapshot_id = u64::from_be_bytes(payload[0..8].try_into().unwrap());
    let partition_idx = u32::from_be_bytes(payload[8..12].try_into().unwrap()) as usize;
    let total_partitions = u32::from_be_bytes(payload[12..16].try_into().unwrap()) as usize;
    let is_flight_sql = (payload[16] & 1) != 0;
    let tx_len = u16::from_be_bytes(payload[17..19].try_into().unwrap()) as usize;
    if total_partitions == 0
        || total_partitions > MAX_FLIGHT_PARTITIONS
        || partition_idx >= total_partitions
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid partition {partition_idx}/{total_partitions} in Flight ticket"
        )));
    }
    let tx_end = 19usize
        .checked_add(tx_len)
        .filter(|&e| e <= payload.len())
        .ok_or_else(|| {
            DbError::InvalidArgument("malformed tx_session in partitioned Flight ticket".into())
        })?;
    let tx_session = if tx_len == 0 {
        None
    } else {
        Some(
            std::str::from_utf8(&payload[19..tx_end])
                .map_err(|_| DbError::InvalidArgument("invalid UTF-8 tx_session".into()))?
                .to_string(),
        )
    };
    let sql = std::str::from_utf8(&payload[tx_end..])
        .map_err(|_| DbError::InvalidArgument("invalid UTF-8 SQL in partitioned Flight ticket".into()))?
        .to_string();
    Ok(FlightCommand::PartitionedQuery {
        snapshot_id,
        partition_idx,
        total_partitions,
        sql,
        is_flight_sql,
        tx_session,
    })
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
        let bmeta = batch.schema();
        if bmeta
            .metadata()
            .get("tdb_batch_kind")
            .map(String::as_str)
            == Some("grpo_rlvr")
            && let Some(cur) = bmeta.metadata().get("cursor_token")
        {
            let mut am = BTreeMap::new();
            am.insert("cursor_token".into(), JsonValue::String(cur.clone()));
            if let Some(bs) = bmeta.metadata().get("batch_seq") {
                am.insert("batch_seq".into(), JsonValue::String(bs.clone()));
            }
            if let Some(sl) = bmeta.metadata().get("seq_len") {
                am.insert("seq_len".into(), JsonValue::String(sl.clone()));
            }
            if let Some(gc) = bmeta.metadata().get("group_count") {
                am.insert("group_count".into(), JsonValue::String(gc.clone()));
            }
            bfd.write_bytes(3, JsonValue::Object(am).to_canonical_string().as_bytes());
        }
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
        (3, SqlInfoVal::Bool(false)),                          // FLIGHT_SQL_SERVER_READ_ONLY (Full R/W!)
        (4, SqlInfoVal::Bool(true)),                           // FLIGHT_SQL_SERVER_SQL
        (5, SqlInfoVal::Bool(false)),                          // FLIGHT_SQL_SERVER_SUBSTRAIT
        (6, SqlInfoVal::Bool(true)),                           // FLIGHT_SQL_SERVER_CANCEL
        (8, SqlInfoVal::Bool(true)),                           // FLIGHT_SQL_SERVER_BULK_INGESTION
        (9, SqlInfoVal::Bool(true)),                           // FLIGHT_SQL_SERVER_INGEST_TRANSACTIONS_SUPPORTED
        (500, SqlInfoVal::Bool(false)),                        // SQL_DDL_CATALOG
        (501, SqlInfoVal::Bool(false)),                        // SQL_DDL_SCHEMA
        (502, SqlInfoVal::Bool(true)),                         // SQL_DDL_TABLE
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
                "END", "INSERT", "INTO", "VALUES", "UPDATE", "SET", "DELETE", "CREATE", "TABLE",
                "DROP", "ALTER", "BEGIN", "COMMIT", "ROLLBACK",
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
        (512, SqlInfoVal::Bool(true)),                         // SQL_TRANSACTIONS_SUPPORTED
        (513, SqlInfoVal::BigInt(1)),                          // SQL_SUPPORTED_TRANSACTIONS_ISOLATION_LEVELS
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

struct FlightExecCtx<'a> {
    db: &'a TrajectDb,
    state: &'a FlightSqlSessionState,
    principal: &'a crate::engine::AuthenticatedPrincipal,
    resolved_role: Option<&'a str>,
    is_admin: bool,
    caller_tenant: Option<&'a str>,
    owner_role: &'a str,
    owner_tenant: &'a str,
}

fn grpo_rlvr_arrow_schema(meta: HashMap<String, String>) -> Arc<Schema> {
    Arc::new(Schema::new_with_metadata(
        vec![
            Field::new("rollout_id", DataType::UInt64, false),
            Field::new("rollout_group_id", DataType::UInt64, false),
            Field::new("policy_version", DataType::UInt64, false),
            Field::new("token_ids", DataType::Binary, false),
            Field::new("attention_mask", DataType::Binary, false),
            Field::new("reward", DataType::Float32, false),
            Field::new("advantage", DataType::Float32, false),
        ],
        meta,
    ))
}

fn extract_grpc_principal_tenant_scopes(
    principal: &crate::engine::AuthenticatedPrincipal,
    oidc_col: Option<&str>,
) -> Vec<String> {
    let mut allowed_tenants: Vec<String> = Vec::new();
    for raw in &principal.tenant_scopes {
        if raw == "*" || raw.starts_with("scope:") || raw.starts_with("role:") {
            continue;
        }
        if let Some(body) = raw.strip_prefix("rls:") {
            for pred in body.split('&') {
                if let Some((col, val)) = pred.split_once('=') {
                    let c = col.trim().to_ascii_lowercase();
                    let v = val.trim();
                    if v.is_empty() {
                        continue;
                    }
                    let is_tenant_col = matches!(
                        c.as_str(),
                        "tenant_id"
                            | "project_id"
                            | "org_id"
                            | "workspace_id"
                            | "customer_id"
                            | "user_id"
                    ) || oidc_col.is_some_and(|oc| oc == c.as_str());
                    if is_tenant_col && !allowed_tenants.iter().any(|e| e == v) {
                        allowed_tenants.push(v.to_string());
                    }
                }
            }
        } else if !raw.contains(':') {
            let v = raw.trim();
            if !v.is_empty() && !allowed_tenants.iter().any(|e| e == v) {
                allowed_tenants.push(v.to_string());
            }
        }
    }
    allowed_tenants
}

fn resolve_grpc_tenant_required(
    db: &TrajectDb,
    principal: &crate::engine::AuthenticatedPrincipal,
    requested_tenant: Option<&str>,
) -> Result<String> {
    let req_clean: Option<String> = match requested_tenant {
        Some(raw) => {
            let t = raw.trim();
            if t.is_empty() || t.len() > 256 {
                return Err(DbError::InvalidArgument(
                    "tenant_id must be a non-empty string <= 256 bytes".into(),
                ));
            }
            Some(t.to_string())
        }
        None => None,
    };

    if principal.is_superuser {
        return Ok(req_clean
            .unwrap_or_else(|| crate::storage::branching::DEFAULT_TENANT_ID.to_string()));
    }
    if req_clean.as_deref() == Some(crate::query::streaming_alerts::GLOBAL_TENANT_SCOPE) {
        return Err(DbError::PermissionDenied(
            "wildcard tenant '*' requires SUPERUSER privileges".into(),
        ));
    }

    let resolved = crate::query::executor::resolve_merkle_tenant_scope(
        db,
        req_clean.as_deref(),
        principal.resolved_role.as_deref(),
    )?;

    let oidc_col = db
        .oidc_verifier()
        .config_snapshot()
        .map(|c| c.tenant_rls_column.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());

    if !principal.tenant_scopes.iter().any(|s| s == "*") {
        let allowed_tenants = extract_grpc_principal_tenant_scopes(principal, oidc_col.as_deref());
        if !allowed_tenants.is_empty() {
            if let Some(ref rt) = resolved {
                if !allowed_tenants.iter().any(|allowed| allowed == rt) {
                    return Err(DbError::PermissionDenied(format!(
                        "forbidden: tenant '{rt}' is outside caller RLS scope"
                    )));
                }
                return Ok(rt.clone());
            }
            return Ok(allowed_tenants[0].clone());
        }
        if !principal.is_admin && !principal.unscoped_single_tenant {
            return Err(DbError::PermissionDenied(
                "forbidden: caller lacks an authorized tenant RLS scope in a multi-tenant deployment"
                    .into(),
            ));
        }
    }

    Ok(resolved.unwrap_or_else(|| crate::storage::branching::DEFAULT_TENANT_ID.to_string()))
}

fn check_grpc_rlvr_read_rbac(ctx: &FlightExecCtx<'_>) -> Result<()> {
    if let Some(rn) = ctx.resolved_role
        && !ctx.is_admin
    {
        let inner = ctx
            .db
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        match inner.eval_lsm.get_role(rn)? {
            Some(rdef)
                if rdef.is_superuser
                    || rdef.can_admin
                    || rdef.allowed_tables.is_empty()
                    || rdef.allowed_tables.contains("*")
                    || rdef.allowed_tables.contains("spans")
                    || rdef.allowed_tables.contains("rl_signals") => {}
            Some(rdef) => {
                return Err(DbError::PermissionDenied(format!(
                    "role '{}' lacks SELECT privilege on RLVR stream tables",
                    rdef.role_name
                )));
            }
            None => {
                return Err(DbError::PermissionDenied(format!("unknown role '{rn}'")));
            }
        }
    }
    Ok(())
}

struct FlightExecResult {
    schema: Arc<Schema>,
    batches: Vec<RecordBatch>,
    total_records: i64,
    segments_scanned: usize,
    resolved_sql: Option<String>,
    resolved_tx_session: Option<String>,
    is_flight_sql: bool,
}

fn execute_flight_command(
    ctx: &FlightExecCtx<'_>,
    cmd: &FlightCommand,
) -> Result<FlightExecResult> {
    match cmd {
        FlightCommand::StatementQuery {
            sql,
            is_flight_sql,
            transaction_id,
        } => {
            validate_flight_readonly_sql(sql)?;
            let tx_session = match transaction_id {
                Some(raw_tx) if !raw_tx.is_empty() => Some(ctx.state.resolve_tx_session(
                    raw_tx,
                    ctx.owner_role,
                    ctx.owner_tenant,
                )?),
                _ => None,
            };
            let res = match tx_session.as_deref() {
                Some(sid) => ctx.db.query_in_session(sql, ctx.resolved_role, sid)?,
                None => ctx.db.query_as_role(sql, ctx.resolved_role)?,
            };
            if res.rows.len() > MAX_FLIGHT_RESULT_ROWS {
                return Err(DbError::ResourceExhausted(format!(
                    "Arrow Flight query returned {} rows, exceeding limit {MAX_FLIGHT_RESULT_ROWS}",
                    res.rows.len()
                )));
            }
            let total = res.rows.len() as i64;
            let (schema, batches) =
                build_query_arrow_batches(&res.columns, &res.rows, FLIGHT_BATCH_ROWS)?;
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                segments_scanned: res.segments_scanned,
                resolved_sql: Some(sql.clone()),
                resolved_tx_session: tx_session,
                is_flight_sql: *is_flight_sql,
            })
        }
        FlightCommand::PreparedStatementQuery { handle } => {
            let stmt_id = verify_flight_handle(
                &ctx.state.ticket_secret,
                HANDLE_KIND_PREPARED,
                handle,
                ctx.owner_role,
                ctx.owner_tenant,
            )?;
            let (sql_template, param_count, bound_rows, tx_session) = {
                let mut guard = ctx
                    .state
                    .prepared
                    .lock()
                    .map_err(|_| DbError::LockPoisoned("prepared statement map poisoned".into()))?;
                let now = Instant::now();
                FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                let entry = guard.get_mut(&stmt_id).ok_or_else(|| {
                    DbError::InvalidArgument(
                        "prepared statement handle not found, closed, or expired".into(),
                    )
                })?;
                if entry.owner_role != ctx.owner_role || entry.owner_tenant != ctx.owner_tenant {
                    return Err(DbError::PermissionDenied(
                        "permission denied: prepared statement owner mismatch".into(),
                    ));
                }
                if !entry.is_read_only {
                    return Err(DbError::InvalidArgument(
                        "prepared statement is an update/DDL statement; execute via DoPut".into(),
                    ));
                }
                entry.last_used_at = now;
                (
                    entry.sql_template.clone(),
                    entry.param_count,
                    entry.bound_param_rows.clone(),
                    entry.tx_session.clone(),
                )
            };
            let bound_sql = if param_count > 0 {
                let params = bound_rows.first().ok_or_else(|| {
                    DbError::InvalidArgument(format!(
                        "prepared query requires {param_count} bound parameter(s); submit via DoPut before GetFlightInfo"
                    ))
                })?;
                bind_arrow_params_to_sql(&sql_template, params)?
            } else {
                sql_template
            };
            validate_flight_readonly_sql(&bound_sql)?;
            let res = match tx_session.as_deref() {
                Some(sid) => ctx.db.query_in_session(&bound_sql, ctx.resolved_role, sid)?,
                None => ctx.db.query_as_role(&bound_sql, ctx.resolved_role)?,
            };
            if res.rows.len() > MAX_FLIGHT_RESULT_ROWS {
                return Err(DbError::ResourceExhausted(format!(
                    "Arrow Flight prepared query returned {} rows, exceeding limit {MAX_FLIGHT_RESULT_ROWS}",
                    res.rows.len()
                )));
            }
            let total = res.rows.len() as i64;
            let (schema, batches) =
                build_query_arrow_batches(&res.columns, &res.rows, FLIGHT_BATCH_ROWS)?;
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                segments_scanned: res.segments_scanned,
                resolved_sql: Some(bound_sql),
                resolved_tx_session: tx_session,
                is_flight_sql: true,
            })
        }
        FlightCommand::PartitionedQuery {
            snapshot_id,
            partition_idx,
            total_partitions,
            sql,
            is_flight_sql,
            tx_session,
        } => {
            if let Some((schema, batches)) = ctx.state.get_partition_batches(
                *snapshot_id,
                *partition_idx,
                ctx.owner_role,
                ctx.owner_tenant,
            )? {
                let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
                return Ok(FlightExecResult {
                    schema,
                    batches,
                    total_records: total,
                    segments_scanned: 0,
                    resolved_sql: Some(sql.clone()),
                    resolved_tx_session: tx_session.clone(),
                    is_flight_sql: *is_flight_sql,
                });
            }
            // Fallback if snapshot expired from memory cache: re-execute deterministically and slice!
            // For non-SQL streams (e.g. `RlvrStream { grpo: None }` where `sql` is empty), fail
            // cleanly with ABORTED so the client re-issues `GetFlightInfo` instead of running `""`.
            if sql.trim().is_empty() {
                return Err(DbError::QueryExec(
                    "aborted: Arrow Flight partition snapshot expired or evicted; re-issue GetFlightInfo"
                        .into(),
                ));
            }
            validate_flight_readonly_sql(sql)?;
            let res = match tx_session.as_deref() {
                Some(sid) => ctx.db.query_in_session(sql, ctx.resolved_role, sid)?,
                None => ctx.db.query_as_role(sql, ctx.resolved_role)?,
            };
            if res.rows.len() > MAX_FLIGHT_RESULT_ROWS {
                return Err(DbError::ResourceExhausted(format!(
                    "Arrow Flight query returned {} rows, exceeding limit {MAX_FLIGHT_RESULT_ROWS}",
                    res.rows.len()
                )));
            }
            let total_rows = res.rows.len();
            let start = (total_rows * *partition_idx) / (*total_partitions).max(1);
            let end = (total_rows * (*partition_idx + 1)) / (*total_partitions).max(1);
            let (schema, all_batches) =
                build_query_arrow_batches(&res.columns, &res.rows, FLIGHT_BATCH_ROWS)?;
            let part_batches = slice_batches_range(&all_batches, start, end);
            let part_rows: i64 = part_batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches: part_batches,
                total_records: part_rows,
                segments_scanned: res.segments_scanned,
                resolved_sql: Some(sql.clone()),
                resolved_tx_session: tx_session.clone(),
                is_flight_sql: *is_flight_sql,
            })
        }
        FlightCommand::GetCatalogs => {
            let (schema, batches) = build_catalogs_batch()?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                segments_scanned: 0,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::GetDbSchemas {
            catalog,
            schema_filter,
            ..
        } => {
            let (schema, batches) =
                build_db_schemas_batch(catalog.as_deref(), schema_filter.as_deref())?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                segments_scanned: 0,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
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
                ctx.db,
                &GetTablesQuery {
                    catalog: catalog.as_deref(),
                    schema_filter: schema_filter.as_deref(),
                    table_filter: table_filter.as_deref(),
                    table_types,
                    include_schema: *include_schema,
                    resolved_role: ctx.resolved_role,
                    is_admin: ctx.is_admin,
                    caller_tenant: ctx.caller_tenant,
                },
            )?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                segments_scanned: 0,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::GetSqlInfo { requested_ids, .. } => {
            let (schema, batches) = build_sql_info_batch(requested_ids)?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                segments_scanned: 0,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::GetTableTypes => {
            let (schema, batches) = build_table_types_batch()?;
            let total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                segments_scanned: 0,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: true,
            })
        }
        FlightCommand::RlRolloutForest { query, .. } => {
            let (schema, batches, total) = execute_rl_rollout_forest_flight(
                ctx.db,
                query,
                ctx.resolved_role,
                ctx.is_admin,
            )?;
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: total,
                segments_scanned: 0,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: false,
            })
        }
        FlightCommand::RlvrStream {
            prompt_group,
            method,
            partition_idx,
            total_partitions,
            limit,
            grpo,
            ..
        } => {
            if let Some(g) = grpo {
                check_grpc_rlvr_read_rbac(ctx)?;
                let eff_tenant =
                    resolve_grpc_tenant_required(ctx.db, ctx.principal, g.tenant_id.as_deref())?;
                let (grpo_batches, next_cursor) = ctx.db.stream_grpo_batches(
                    &eff_tenant,
                    g.rank,
                    g.world_size,
                    g.batch_size,
                    g.epoch,
                    g.seed,
                    g.min_group_size,
                    g.min_policy_version,
                    g.skip_zero_variance,
                    g.cursor_token.as_deref(),
                )?;
                let mut arrow_batches = Vec::with_capacity(grpo_batches.len());
                let mut total_rows: usize = 0;
                for b in &grpo_batches {
                    let rb = crate::storage::dlpack_feeder::pack_grpo_batch_to_arrow(b)?;
                    total_rows = total_rows.saturating_add(rb.num_rows());
                    if total_rows > MAX_FLIGHT_RESULT_ROWS {
                        return Err(DbError::ResourceExhausted(format!(
                            "Arrow Flight GRPO stream returned {total_rows} rows, exceeding limit {MAX_FLIGHT_RESULT_ROWS}"
                        )));
                    }
                    arrow_batches.push(rb);
                }
                let schema = if arrow_batches.len() == 1 {
                    arrow_batches[0].schema()
                } else {
                    let mut meta = HashMap::new();
                    meta.insert("tdb_batch_kind".into(), "grpo_rlvr".into());
                    meta.insert("tenant_id".into(), eff_tenant);
                    meta.insert("rank".into(), g.rank.to_string());
                    meta.insert("world_size".into(), g.world_size.to_string());
                    meta.insert("epoch".into(), g.epoch.to_string());
                    meta.insert("batch_count".into(), arrow_batches.len().to_string());
                    if let Some(cur) = next_cursor {
                        meta.insert("cursor_token".into(), cur);
                    }
                    if let Some(last) = grpo_batches.last() {
                        meta.insert("batch_seq".into(), last.batch_seq.to_string());
                        meta.insert("seq_len".into(), last.packed.seq_len.to_string());
                        let total_groups: usize =
                            grpo_batches.iter().map(|x| x.group_count).sum();
                        meta.insert("group_count".into(), total_groups.to_string());
                    }
                    grpo_rlvr_arrow_schema(meta)
                };
                return Ok(FlightExecResult {
                    schema,
                    batches: arrow_batches,
                    total_records: total_rows as i64,
                    segments_scanned: 0,
                    resolved_sql: None,
                    resolved_tx_session: None,
                    is_flight_sql: false,
                });
            }
            let parsed_method = match method.as_deref() {
                Some(m) if !m.trim().is_empty() => {
                    crate::rl::forest_io::RolloutForestMethod::from_str_opt(m).ok_or_else(|| {
                        DbError::InvalidArgument(format!(
                            "unsupported rollout forest advantage method '{m}' (expected grpo|bellman|gae|rloo)"
                        ))
                    })?
                }
                _ => crate::rl::forest_io::RolloutForestMethod::Grpo,
            };
            let query = crate::rl::forest_io::RolloutForestQuery {
                prompt_group: prompt_group
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
                method: parsed_method,
                limit: *limit,
                ..crate::rl::forest_io::RolloutForestQuery::default()
            };
            let (schema, all_batches, total) = execute_rl_rollout_forest_flight(
                ctx.db,
                &query,
                ctx.resolved_role,
                ctx.is_admin,
            )?;
            let batches = if *total_partitions > 1 {
                let n = (*total_partitions).max(1);
                let tot = total.max(0) as usize;
                let start = (tot * *partition_idx) / n;
                let end = (tot * (*partition_idx + 1)) / n;
                slice_batches_range(&all_batches, start, end)
            } else {
                all_batches
            };
            let part_total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: part_total,
                segments_scanned: 0,
                resolved_sql: None,
                resolved_tx_session: None,
                is_flight_sql: false,
            })
        }
        FlightCommand::VlaStream {
            embodiment_id,
            partition_idx,
            total_partitions,
            limit,
            ..
        } => {
            let mut sql = String::from("SELECT * FROM sensor_frames");
            if let Some(emb) = embodiment_id {
                let esc = emb.replace('\0', "").replace('\'', "''");
                sql.push_str(&format!(" WHERE embodiment_id = '{esc}'"));
            }
            if let Some(lim) = limit {
                sql.push_str(&format!(" LIMIT {}", (*lim).min(MAX_FLIGHT_RESULT_ROWS)));
            }
            let res = ctx.db.query_as_role(&sql, ctx.resolved_role)?;
            if res.rows.len() > MAX_FLIGHT_RESULT_ROWS {
                return Err(DbError::ResourceExhausted(format!(
                    "Arrow Flight VLA stream returned {} rows, exceeding limit {MAX_FLIGHT_RESULT_ROWS}",
                    res.rows.len()
                )));
            }
            let (schema, all_batches) =
                build_query_arrow_batches(&res.columns, &res.rows, FLIGHT_BATCH_ROWS)?;
            let batches = if *total_partitions > 1 {
                let n = (*total_partitions).max(1);
                let tot = res.rows.len();
                let start = (tot * *partition_idx) / n;
                let end = (tot * (*partition_idx + 1)) / n;
                slice_batches_range(&all_batches, start, end)
            } else {
                all_batches
            };
            let part_total: i64 = batches.iter().map(|b| b.num_rows() as i64).sum();
            Ok(FlightExecResult {
                schema,
                batches,
                total_records: part_total,
                segments_scanned: res.segments_scanned,
                resolved_sql: Some(sql),
                resolved_tx_session: None,
                is_flight_sql: false,
            })
        }
    }
}

fn build_flight_ticket_bytes(
    secret: &[u8; 32],
    cmd: &FlightCommand,
    owner_role: &str,
    owner_tenant: &str,
    resolved_sql: Option<&str>,
    resolved_tx_session: Option<&str>,
) -> Vec<u8> {
    match cmd {
        FlightCommand::StatementQuery {
            sql,
            is_flight_sql,
            ..
        } => {
            let effective_sql = resolved_sql.unwrap_or(sql.as_str());
            let signed = if resolved_tx_session.is_some() {
                let payload = encode_partitioned_ticket_payload(
                    0,
                    0,
                    1,
                    *is_flight_sql,
                    resolved_tx_session,
                    effective_sql,
                );
                sign_flight_ticket(
                    secret,
                    TICKET_KIND_PARTITIONED_QUERY,
                    owner_role,
                    owner_tenant,
                    &payload,
                )
            } else {
                sign_flight_ticket(
                    secret,
                    TICKET_KIND_QUERY,
                    owner_role,
                    owner_tenant,
                    effective_sql.as_bytes(),
                )
            };
            if *is_flight_sql {
                let mut tsq = ProtoWriter::new();
                tsq.write_bytes(1, &signed);
                encode_pb_any(FLIGHT_SQL_TICKET_STATEMENT_QUERY, &tsq.into_bytes())
            } else {
                signed
            }
        }
        FlightCommand::PreparedStatementQuery { handle } => {
            let signed = if let Some(sql) = resolved_sql {
                if resolved_tx_session.is_some() {
                    let payload = encode_partitioned_ticket_payload(
                        0,
                        0,
                        1,
                        true,
                        resolved_tx_session,
                        sql,
                    );
                    sign_flight_ticket(
                        secret,
                        TICKET_KIND_PARTITIONED_QUERY,
                        owner_role,
                        owner_tenant,
                        &payload,
                    )
                } else {
                    sign_flight_ticket(
                        secret,
                        TICKET_KIND_QUERY,
                        owner_role,
                        owner_tenant,
                        sql.as_bytes(),
                    )
                }
            } else {
                sign_flight_ticket(
                    secret,
                    TICKET_KIND_PREPARED_QUERY,
                    owner_role,
                    owner_tenant,
                    handle,
                )
            };
            let mut tsq = ProtoWriter::new();
            tsq.write_bytes(1, &signed);
            encode_pb_any(FLIGHT_SQL_TICKET_STATEMENT_QUERY, &tsq.into_bytes())
        }
        FlightCommand::PartitionedQuery {
            snapshot_id,
            partition_idx,
            total_partitions,
            sql,
            is_flight_sql,
            tx_session,
        } => {
            let payload = encode_partitioned_ticket_payload(
                *snapshot_id,
                *partition_idx,
                *total_partitions,
                *is_flight_sql,
                tx_session.as_deref(),
                sql,
            );
            let signed = sign_flight_ticket(
                secret,
                TICKET_KIND_PARTITIONED_QUERY,
                owner_role,
                owner_tenant,
                &payload,
            );
            if *is_flight_sql {
                let mut tsq = ProtoWriter::new();
                tsq.write_bytes(1, &signed);
                encode_pb_any(FLIGHT_SQL_TICKET_STATEMENT_QUERY, &tsq.into_bytes())
            } else {
                signed
            }
        }
        FlightCommand::GetCatalogs => {
            sign_flight_ticket(secret, TICKET_KIND_CATALOGS, owner_role, owner_tenant, &[])
        }
        FlightCommand::GetDbSchemas { raw_proto, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_DB_SCHEMAS,
            owner_role,
            owner_tenant,
            raw_proto,
        ),
        FlightCommand::GetTables { raw_proto, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_TABLES,
            owner_role,
            owner_tenant,
            raw_proto,
        ),
        FlightCommand::GetSqlInfo { raw_proto, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_SQL_INFO,
            owner_role,
            owner_tenant,
            raw_proto,
        ),
        FlightCommand::GetTableTypes => sign_flight_ticket(
            secret,
            TICKET_KIND_TABLE_TYPES,
            owner_role,
            owner_tenant,
            &[],
        ),
        FlightCommand::RlRolloutForest { spec, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_RL_ROLLOUT_FOREST,
            owner_role,
            owner_tenant,
            spec.as_bytes(),
        ),
        FlightCommand::RlvrStream { spec, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_RLVR_STREAM,
            owner_role,
            owner_tenant,
            spec.as_bytes(),
        ),
        FlightCommand::VlaStream { spec, .. } => sign_flight_ticket(
            secret,
            TICKET_KIND_VLA_STREAM,
            owner_role,
            owner_tenant,
            spec.as_bytes(),
        ),
    }
}

fn decode_flight_ticket(
    secret: &[u8; 32],
    raw_ticket: &[u8],
    owner_role: &str,
    owner_tenant: &str,
    require_signed: bool,
) -> Result<FlightCommand> {
    if raw_ticket.is_empty() {
        return Err(DbError::InvalidArgument("missing Flight Ticket payload".into()));
    }

    // 1. google.protobuf.Any wrapped TicketStatementQuery OR direct Flight SQL Command* / Stream Ticket
    if let Some((type_url, val)) = parse_pb_any(raw_ticket) {
        let short = type_url.strip_prefix(TYPE_URL_PREFIX).unwrap_or(&type_url);
        if short == "arrow.flight.protocol.sql.TicketStatementQuery" {
            let handle = pb_find_bytes_field(&val, 1)?;
            let (kind, payload) =
                verify_flight_ticket(secret, &handle, owner_role, owner_tenant)?;
            return match kind {
                TICKET_KIND_QUERY => {
                    let sql = String::from_utf8(payload).map_err(|_| {
                        DbError::InvalidArgument("non-UTF-8 SQL in Flight SQL ticket".into())
                    })?;
                    Ok(FlightCommand::StatementQuery {
                        sql,
                        is_flight_sql: true,
                        transaction_id: None,
                    })
                }
                TICKET_KIND_PARTITIONED_QUERY => decode_partitioned_ticket_payload(&payload),
                TICKET_KIND_PREPARED_QUERY => {
                    Ok(FlightCommand::PreparedStatementQuery { handle: payload })
                }
                _ => Err(DbError::InvalidArgument(
                    "TicketStatementQuery handle kind mismatch".into(),
                )),
            };
        }
        if require_signed {
            return Err(DbError::InvalidArgument(
                "CancelFlightInfo requires a server-signed Flight SQL ticket (TFS1)".into(),
            ));
        }
        return parse_flight_sql_any(&type_url, &val);
    }

    // 2. Signed opaque Flight SQL ticket (`TFS1...`)
    if raw_ticket.len() >= 4 && &raw_ticket[..4] == TICKET_MAGIC {
        let (kind, payload) = verify_flight_ticket(secret, raw_ticket, owner_role, owner_tenant)?;
        return match kind {
            TICKET_KIND_QUERY => {
                let sql = String::from_utf8(payload)
                    .map_err(|_| DbError::InvalidArgument("non-UTF-8 SQL in ticket".into()))?;
                Ok(FlightCommand::StatementQuery {
                    sql,
                    is_flight_sql: true,
                    transaction_id: None,
                })
            }
            TICKET_KIND_PARTITIONED_QUERY => decode_partitioned_ticket_payload(&payload),
            TICKET_KIND_PREPARED_QUERY => {
                Ok(FlightCommand::PreparedStatementQuery { handle: payload })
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
            TICKET_KIND_RLVR_STREAM => {
                let spec = String::from_utf8(payload).map_err(|_| {
                    DbError::InvalidArgument("non-UTF-8 spec in signed rlvr_stream ticket".into())
                })?;
                parse_rlvr_stream_spec(&spec)
            }
            TICKET_KIND_VLA_STREAM => {
                let spec = String::from_utf8(payload).map_err(|_| {
                    DbError::InvalidArgument("non-UTF-8 spec in signed vla_stream ticket".into())
                })?;
                parse_vla_stream_spec(&spec)
            }
            other => Err(DbError::InvalidArgument(format!(
                "unknown signed Flight ticket kind {other}"
            ))),
        };
    }

    if require_signed {
        return Err(DbError::InvalidArgument(
            "CancelFlightInfo requires a server-signed Flight SQL ticket (TFS1)".into(),
        ));
    }

    // 3. Legacy raw UTF-8 SQL or native stream prefixes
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
    if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_RLVR_STREAM_PREFIX) {
        return parse_rlvr_stream_spec(spec);
    }
    if let Some(spec) = sql.strip_prefix(FLIGHT_CMD_VLA_STREAM_PREFIX) {
        return parse_vla_stream_spec(spec);
    }
    Ok(FlightCommand::StatementQuery {
        sql,
        is_flight_sql: false,
        transaction_id: None,
    })
}

fn encode_flight_info_endpoints(
    schema_ipc: &[u8],
    descriptor_bytes: &[u8],
    endpoints: &[(Vec<u8>, Option<Vec<u8>>)],
    total_records: i64,
) -> Vec<u8> {
    let mut info_pw = ProtoWriter::new();
    if !schema_ipc.is_empty() {
        info_pw.write_bytes(1, schema_ipc);
    }
    if !descriptor_bytes.is_empty() {
        info_pw.write_message(2, descriptor_bytes);
    }
    for (ticket_bytes, app_meta) in endpoints {
        let mut ticket_pw = ProtoWriter::new();
        ticket_pw.write_bytes(1, ticket_bytes);
        let mut ep_pw = ProtoWriter::new();
        ep_pw.write_message(1, &ticket_pw.into_bytes());
        if let Some(meta) = app_meta
            && !meta.is_empty()
        {
            ep_pw.write_bytes(4, meta);
        }
        info_pw.write_message(3, &ep_pw.into_bytes());
    }
    info_pw.write_varint(4, total_records as u64);
    info_pw.write_varint(5, (-1i64) as u64); // total_bytes = -1 (unknown)
    info_pw.into_bytes()
}

fn encode_flight_info(
    schema_ipc: &[u8],
    descriptor_bytes: &[u8],
    ticket_bytes: &[u8],
    total_records: i64,
) -> Vec<u8> {
    encode_flight_info_endpoints(
        schema_ipc,
        descriptor_bytes,
        &[(ticket_bytes.to_vec(), None)],
        total_records,
    )
}

fn ingest_arrow_batches_into_table(
    db: &TrajectDb,
    table_name: &str,
    schema: &Schema,
    batches: &[RecordBatch],
    resolved_role: Option<&str>,
    tx_session: Option<&str>,
) -> Result<usize> {
    let clean = table_name.trim();
    if clean.is_empty()
        || clean.len() > 128
        || !clean
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid Arrow Flight bulk ingest target table '{table_name}'"
        )));
    }
    // 1. Direct high-speed ingest into built-in `spans` (with anti-spoofing + RBAC + tenant RLS!)
    if clean.eq_ignore_ascii_case("spans") {
        if tx_session.is_some() {
            return Err(DbError::InvalidArgument(
                "transactional Arrow Flight bulk ingest is not supported for non-transactional table 'spans'; omit transaction_id"
                    .into(),
            ));
        }
        let named_rows = batches_to_named_rows(schema, batches)?;
        if named_rows.is_empty() {
            return Ok(0);
        }
        let mut spans = Vec::with_capacity(named_rows.len());
        for row_map in named_rows {
            let mut sp = crate::model::span::Span::from_json(&JsonValue::Object(row_map))?;
            sp.attributes
                .retain(|k, _| !crate::model::ids::is_internal_raw_id_attr(k));
            spans.push(sp);
        }
        return db.ingest_spans_as_role(spans, resolved_role);
    }

    // 2. Direct high-speed ingest into custom tables (MergeTree / ReplacingMergeTree / etc.)
    if let Ok(custom_list) = db.custom_tables().list_tables()
        && let Some(found) = custom_list
            .iter()
            .find(|t| t.name.eq_ignore_ascii_case(clean))
    {
        if tx_session.is_some() {
            return Err(DbError::InvalidArgument(format!(
                "transactional Arrow Flight bulk ingest is not supported for non-transactional custom table '{}'; omit transaction_id",
                found.name
            )));
        }
        let named_rows = batches_to_named_rows(schema, batches)?;
        if named_rows.is_empty() {
            return Ok(0);
        }
        return db.insert_custom_rows_as_role(&found.name, named_rows, resolved_role);
    }

    let named_rows = batches_to_named_rows(schema, batches)?;
    if named_rows.is_empty() {
        return Ok(0);
    }

    // 3. User SQL tables (created via standard SQL `CREATE TABLE`) via safe chunked SQL INSERT
    let user_tables = db.list_user_table_schemas();
    if let Some((actual_name, _)) = user_tables
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case(clean))
    {
        let col_names: Vec<String> = schema.fields().iter().map(|f| f.name().clone()).collect();
        for cn in &col_names {
            if cn.is_empty()
                || !cn
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            {
                return Err(DbError::InvalidArgument(format!(
                    "invalid column identifier '{cn}' in Arrow Flight bulk ingest"
                )));
            }
        }
        let col_list = col_names.join(", ");
        let mut total_inserted = 0usize;
        for chunk in named_rows.chunks(256) {
            let mut sql = format!("INSERT INTO {actual_name} ({col_list}) VALUES ");
            for (ri, row) in chunk.iter().enumerate() {
                if ri > 0 {
                    sql.push_str(", ");
                }
                sql.push('(');
                for (ci, cn) in col_names.iter().enumerate() {
                    if ci > 0 {
                        sql.push_str(", ");
                    }
                    let val = row.get(cn).unwrap_or(&JsonValue::Null);
                    sql.push_str(&format_typed_sql_literal(val));
                }
                sql.push(')');
            }
            let res = match tx_session {
                Some(sid) => db.query_in_session(&sql, resolved_role, sid)?,
                None => db.query_as_role(&sql, resolved_role)?,
            };
            total_inserted =
                total_inserted.saturating_add(extract_affected_record_count(&res).max(0) as usize);
        }
        return Ok(total_inserted);
    }

    Err(DbError::InvalidArgument(format!(
        "target table '{clean}' not found for Arrow Flight bulk ingest"
    )))
}

fn grpc_error_code_for_db(e: &DbError) -> u32 {
    match e {
        DbError::PermissionDenied(_) => GRPC_PERMISSION_DENIED,
        DbError::ResourceExhausted(_) | DbError::PayloadTooLarge(_) => GRPC_RESOURCE_EXHAUSTED,
        DbError::Timeout(_) => GRPC_DEADLINE_EXCEEDED,
        DbError::NotFound(_) => GRPC_NOT_FOUND,
        _ => {
            let low = e.to_string().to_ascii_lowercase();
            if low.contains("permission denied")
                || low.contains("access denied")
                || low.contains("forbidden")
                || low.contains("lacks write privilege")
            {
                GRPC_PERMISSION_DENIED
            } else if low.contains("aborted:")
                || low.contains("snapshot expired")
                || low.contains("snapshot evicted")
            {
                GRPC_ABORTED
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
    flight_state: &FlightSqlSessionState,
) -> std::io::Result<()> {
    let path = st.headers.get(":path").map(|s| s.as_str()).unwrap_or("");
    let ticket_secret = &flight_state.ticket_secret;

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
    let oidc_col = db
        .oidc_verifier()
        .config_snapshot()
        .map(|c| c.tenant_rls_column.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty());
    let caller_tenant: Option<String> =
        extract_grpc_principal_tenant_scopes(&principal, oidc_col.as_deref())
            .into_iter()
            .next();
    let (owner_role, owner_tenant) = canonical_owner_binding(&principal);
    let exec_ctx = FlightExecCtx {
        db,
        state: flight_state,
        principal: &principal,
        resolved_role: resolved_role.as_deref(),
        is_admin,
        caller_tenant: caller_tenant.as_deref(),
        owner_role: &owner_role,
        owner_tenant: &owner_tenant,
    };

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
        //    `CommandPreparedStatementQuery`, `CommandGetCatalogs`, `CommandGetDbSchemas`,
        //    `CommandGetTables`, `CommandGetSqlInfo`, `CommandGetTableTypes`),
        //    `TicketRlvrStream` / `TicketVlaStream`, multi-partition parallel `FlightEndpoint`
        //    fanout (`X-TrajectDB-Partitions: N` or auto multi-segment fanout), PATH descriptors,
        //    and legacy raw SQL!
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
            let requested_partitions: Option<usize> = match st.headers.get(FLIGHT_HEADER_PARTITIONS) {
                Some(raw_p) => match raw_p.trim().parse::<usize>() {
                    Ok(n) if (1..=MAX_FLIGHT_PARTITIONS).contains(&n) => Some(n),
                    _ => {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_INVALID_ARGUMENT,
                            "X-TrajectDB-Partitions header must be an integer in 1..=64",
                        );
                    }
                },
                None => None,
            };
            let exec_res = match execute_flight_command(&exec_ctx, &cmd) {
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
            let schema_ipc = match encode_arrow_ipc_schema(&exec_res.schema) {
                Ok(b) => b,
                Err(e) => return send_grpc_error(w, stream_id, GRPC_INTERNAL, &e.to_string()),
            };

            let already_partitioned = matches!(
                cmd,
                FlightCommand::RlvrStream { total_partitions, .. }
                | FlightCommand::VlaStream { total_partitions, .. }
                    if total_partitions > 1
            );
            let partitionable = !already_partitioned
                && (exec_res.resolved_sql.is_some()
                    || matches!(
                        cmd,
                        FlightCommand::RlvrStream { grpo: None, .. } | FlightCommand::VlaStream { .. }
                    ));
            let num_partitions = if !partitionable {
                1
            } else if let Some(n) = requested_partitions {
                n
            } else if exec_res.resolved_sql.is_some()
                && ((exec_res.total_records as usize) > FLIGHT_AUTO_PARTITION_THRESHOLD
                    || (exec_res.segments_scanned > 1
                        && (exec_res.total_records as usize) >= FLIGHT_BATCH_ROWS))
            {
                ((exec_res.total_records as usize).div_ceil(FLIGHT_BATCH_ROWS)).clamp(2, 8)
            } else {
                1
            };

            let info_bytes = if num_partitions > 1 {
                let total_rows = exec_res.total_records.max(0) as usize;
                let part_batches =
                    partition_batches_disjoint(&exec_res.batches, total_rows, num_partitions);
                let approx_bytes: usize = exec_res
                    .batches
                    .iter()
                    .map(|b| b.get_array_memory_size())
                    .sum();
                let snapshot_id = flight_state.alloc_id();
                let part_row_counts: Vec<usize> = part_batches
                    .iter()
                    .map(|pb| pb.iter().map(|b| b.num_rows()).sum())
                    .collect();
                flight_state.store_partition_snapshot(
                    snapshot_id,
                    PartitionedResultSnapshot {
                        schema: Arc::clone(&exec_res.schema),
                        partitions: part_batches,
                        approx_bytes,
                        owner_role: owner_role.clone(),
                        owner_tenant: owner_tenant.clone(),
                        created_at: Instant::now(),
                    },
                );
                let sql_for_ticket = exec_res.resolved_sql.clone().unwrap_or_default();
                let mut endpoints = Vec::with_capacity(num_partitions);
                for (p_idx, p_rows) in part_row_counts.into_iter().enumerate() {
                    let p_cmd = FlightCommand::PartitionedQuery {
                        snapshot_id,
                        partition_idx: p_idx,
                        total_partitions: num_partitions,
                        sql: sql_for_ticket.clone(),
                        is_flight_sql: exec_res.is_flight_sql,
                        tx_session: exec_res.resolved_tx_session.clone(),
                    };
                    let tk = build_flight_ticket_bytes(
                        ticket_secret,
                        &p_cmd,
                        &owner_role,
                        &owner_tenant,
                        None,
                        None,
                    );
                    let meta = format!(
                        r#"{{"partition_idx":{p_idx},"total_partitions":{num_partitions},"row_count":{p_rows}}}"#
                    );
                    endpoints.push((tk, Some(meta.into_bytes())));
                }
                encode_flight_info_endpoints(&schema_ipc, msg, &endpoints, exec_res.total_records)
            } else {
                let ticket_bytes = build_flight_ticket_bytes(
                    ticket_secret,
                    &cmd,
                    &owner_role,
                    &owner_tenant,
                    exec_res.resolved_sql.as_deref(),
                    exec_res.resolved_tx_session.as_deref(),
                );
                encode_flight_info(&schema_ipc, msg, &ticket_bytes, exec_res.total_records)
            };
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
            if let FlightCommand::PreparedStatementQuery { ref handle } = cmd {
                let stmt_id = match verify_flight_handle(
                    ticket_secret,
                    HANDLE_KIND_PREPARED,
                    handle,
                    &owner_role,
                    &owner_tenant,
                ) {
                    Ok(id) => id,
                    Err(e) => {
                        return send_grpc_error(
                            w,
                            stream_id,
                            grpc_error_code_for_db(&e),
                            &e.to_string(),
                        );
                    }
                };
                let cached_schema_ipc = {
                    let Ok(mut guard) = flight_state.prepared.lock() else {
                        return send_grpc_error(w, stream_id, GRPC_INTERNAL, "prepared map poisoned");
                    };
                    let now = Instant::now();
                    FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                    match guard.get_mut(&stmt_id) {
                        Some(entry)
                            if entry.owner_role == owner_role
                                && entry.owner_tenant == owner_tenant =>
                        {
                            entry.last_used_at = now;
                            entry.dataset_schema_ipc.clone()
                        }
                        Some(_) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "permission denied: prepared statement owner mismatch",
                            );
                        }
                        None => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                "prepared statement handle not found, closed, or expired",
                            );
                        }
                    }
                };
                let mut sr = ProtoWriter::new();
                sr.write_bytes(1, &cached_schema_ipc);
                return send_grpc_response_messages(w, stream_id, &[sr.into_bytes()], GRPC_OK, None);
            }
            let schema = if matches!(
                cmd,
                FlightCommand::RlRolloutForest { .. } | FlightCommand::RlvrStream { .. }
            ) {
                // Verify RBAC `spans` SELECT grant without scanning or hydrating the forest!
                if let Err(e) = check_grpc_rlvr_read_rbac(&exec_ctx) {
                    return send_grpc_error(
                        w,
                        stream_id,
                        grpc_error_code_for_db(&e),
                        &e.to_string(),
                    );
                }
                if let FlightCommand::RlvrStream { grpo: Some(ref g), .. } = cmd {
                    let eff_tenant = match resolve_grpc_tenant_required(
                        db,
                        &principal,
                        g.tenant_id.as_deref(),
                    ) {
                        Ok(t) => t,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                grpc_error_code_for_db(&e),
                                &e.to_string(),
                            );
                        }
                    };
                    let mut meta = HashMap::new();
                    meta.insert("tdb_batch_kind".into(), "grpo_rlvr".into());
                    meta.insert("tenant_id".into(), eff_tenant);
                    meta.insert("rank".into(), g.rank.to_string());
                    meta.insert("world_size".into(), g.world_size.to_string());
                    meta.insert("epoch".into(), g.epoch.to_string());
                    grpo_rlvr_arrow_schema(meta)
                } else {
                    crate::rl::forest_io::rollout_forest_arrow_schema()
                }
            } else {
                match execute_flight_command(&exec_ctx, &cmd) {
                    Ok(res) => res.schema,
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
                    transaction_id: None,
                };
                let ticket_bytes = build_flight_ticket_bytes(
                    ticket_secret,
                    &cmd,
                    &owner_role,
                    &owner_tenant,
                    None,
                    None,
                );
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
            if flight_state.is_ticket_cancelled(&owner_role, &owner_tenant, &raw_ticket) {
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_CANCELLED,
                    "Arrow Flight query ticket was cancelled",
                );
            }
            let cmd = match decode_flight_ticket(
                ticket_secret,
                &raw_ticket,
                &owner_role,
                &owner_tenant,
                false,
            ) {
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
            let exec_res = match execute_flight_command(&exec_ctx, &cmd) {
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
            let flight_msgs = match encode_flight_data_messages(&exec_res.schema, &exec_res.batches) {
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

        // 9. Apache Arrow Flight / Flight SQL: DoPut
        //    Full Write Support:
        //    - `CommandStatementUpdate` (SQL DML/DDL -> `DoPutUpdateResult { record_count }`)
        //    - `CommandPreparedStatementUpdate` (Prepared DML + Arrow IPC param batches -> `DoPutUpdateResult`)
        //    - `CommandPreparedStatementQuery` (Bind Arrow IPC param batches -> `DoPutPreparedStatementResult`)
        //    - `CommandStatementIngest` & Direct PATH Bulk Ingest (`["spans"]` / `["table"]` -> `DoPutUpdateResult`)
        "/arrow.flight.protocol.FlightService/DoPut" => {
            let raw_msgs = match unpack_grpc_messages(&st.data) {
                Ok(m) => m,
                Err(e) => {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight DoPut",
                        );
                    }
                    return send_grpc_error(w, stream_id, grpc_error_code_for_db(&e), &e.to_string());
                }
            };
            if raw_msgs.is_empty() {
                if !principal.can_write {
                    return send_grpc_error(
                        w,
                        stream_id,
                        GRPC_PERMISSION_DENIED,
                        "role lacks write privileges for Arrow Flight DoPut",
                    );
                }
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_INVALID_ARGUMENT,
                    "DoPut stream must contain at least one FlightData message",
                );
            }
            let mut frames = Vec::with_capacity(raw_msgs.len());
            for rm in raw_msgs {
                match parse_flight_data(rm) {
                    Ok(fd) => frames.push(fd),
                    Err(e) => {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_INVALID_ARGUMENT,
                            &e.to_string(),
                        );
                    }
                }
            }
            let Some(desc) = frames[0].descriptor.clone() else {
                if !principal.can_write {
                    return send_grpc_error(
                        w,
                        stream_id,
                        GRPC_PERMISSION_DENIED,
                        "role lacks write privileges for Arrow Flight DoPut",
                    );
                }
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_INVALID_ARGUMENT,
                    "first DoPut FlightData message must include flight_descriptor",
                );
            };

            // Dispatch on Any-wrapped Flight SQL command OR Direct PATH bulk ingest
            if !desc.cmd.is_empty() {
                let Some((type_url, val)) = parse_pb_any(&desc.cmd) else {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight DoPut",
                        );
                    }
                    return send_grpc_error(
                        w,
                        stream_id,
                        GRPC_INVALID_ARGUMENT,
                        "DoPut FlightDescriptor.cmd must be a google.protobuf.Any Flight SQL command",
                    );
                };
                let short = type_url.strip_prefix(TYPE_URL_PREFIX).unwrap_or(&type_url);
                match short {
                    // Bind parameter batches to a prepared SELECT query (allowed for read-only
                    // roles ONLY when the verified handle is a read-only SELECT owned by caller!)
                    "arrow.flight.protocol.sql.CommandPreparedStatementQuery" => {
                        let handle = match pb_find_bytes_field(&val, 1) {
                            Ok(h) if !h.is_empty() => h,
                            _ => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "CommandPreparedStatementQuery missing prepared_statement_handle",
                                );
                            }
                        };
                        let stmt_id = match verify_flight_handle(
                            ticket_secret,
                            HANDLE_KIND_PREPARED,
                            &handle,
                            &owner_role,
                            &owner_tenant,
                        ) {
                            Ok(id) => id,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        };
                        // Pre-check handle ownership, read-only status, and write permission
                        // BEFORE allocating parameter rows so a read-only SELECT cannot be flooded.
                        let (entry_is_read_only, entry_param_count) = {
                            let Ok(mut guard) = flight_state.prepared.lock() else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INTERNAL,
                                    "prepared statement lock poisoned",
                                );
                            };
                            let now = Instant::now();
                            FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                            let Some(entry) = guard.get(&stmt_id) else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "prepared statement handle not found, closed, or expired",
                                );
                            };
                            if entry.owner_role != owner_role || entry.owner_tenant != owner_tenant {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_PERMISSION_DENIED,
                                    "permission denied: prepared statement owner mismatch",
                                );
                            }
                            if !entry.is_read_only && !principal.can_write {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_PERMISSION_DENIED,
                                    "role lacks write privileges for mutating prepared statement",
                                );
                            }
                            (entry.is_read_only, entry.param_count)
                        };
                        let (_schema, batches) = match decode_doput_flight_data_batches(&frames) {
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
                        let (max_param_rows, max_param_bytes) = if entry_is_read_only {
                            (1usize, MAX_PREPARED_QUERY_PARAM_BYTES)
                        } else {
                            (
                                MAX_FLIGHT_INGEST_ROWS,
                                MAX_PREPARED_STATEMENTS_PER_ROLE_BYTES,
                            )
                        };
                        let (param_rows, bound_param_bytes) =
                            match batches_to_positional_param_rows_bounded(
                                &batches,
                                max_param_rows,
                                max_param_bytes,
                            ) {
                                Ok(r) => r,
                                Err(e) => {
                                    return send_grpc_error(
                                        w,
                                        stream_id,
                                        grpc_error_code_for_db(&e),
                                        &e.to_string(),
                                    );
                                }
                            };
                        if entry_param_count > 0
                            && param_rows.iter().any(|r| r.len() < entry_param_count)
                        {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &format!(
                                    "bound parameter batch has fewer columns than required {entry_param_count}"
                                ),
                            );
                        }
                        {
                            let Ok(mut guard) = flight_state.prepared.lock() else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INTERNAL,
                                    "prepared statement lock poisoned",
                                );
                            };
                            let now = Instant::now();
                            FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                            let Some(existing) = guard.get(&stmt_id) else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "prepared statement handle not found, closed, or expired",
                                );
                            };
                            if existing.owner_role != owner_role
                                || existing.owner_tenant != owner_tenant
                            {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_PERMISSION_DENIED,
                                    "permission denied: prepared statement owner mismatch",
                                );
                            }
                            let new_entry_bytes = existing
                                .sql_template
                                .len()
                                .saturating_add(existing.dataset_schema_ipc.len())
                                .saturating_add(bound_param_bytes);
                            let old_entry_bytes = existing.approx_bytes;
                            let global_bytes: usize = guard
                                .values()
                                .map(|e| e.approx_bytes)
                                .sum::<usize>()
                                .saturating_sub(old_entry_bytes)
                                .saturating_add(new_entry_bytes);
                            let role_bytes: usize = guard
                                .values()
                                .filter(|e| {
                                    e.owner_role == owner_role && e.owner_tenant == owner_tenant
                                })
                                .map(|e| e.approx_bytes)
                                .sum::<usize>()
                                .saturating_sub(old_entry_bytes)
                                .saturating_add(new_entry_bytes);
                            if global_bytes > MAX_PREPARED_STATEMENTS_TOTAL_BYTES
                                || role_bytes > MAX_PREPARED_STATEMENTS_PER_ROLE_BYTES
                            {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_RESOURCE_EXHAUSTED,
                                    "prepared statement memory budget exceeded; close unused handles or reduce bound parameter size",
                                );
                            }
                            if let Some(entry) = guard.get_mut(&stmt_id) {
                                entry.bound_param_rows = param_rows;
                                entry.approx_bytes = new_entry_bytes;
                                entry.last_used_at = now;
                            }
                        }
                        let put_res = encode_do_put_prepared_result(&handle);
                        return send_grpc_response_messages(w, stream_id, &[put_res], GRPC_OK, None);
                    }

                    // All write/DML/DDL/Ingest commands strictly enforce `principal.can_write`!
                    "arrow.flight.protocol.sql.CommandStatementUpdate" => {
                        if !principal.can_write {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "role lacks write privileges for Arrow Flight CommandStatementUpdate",
                            );
                        }
                        let (raw_sql, tx_id) = match parse_string_and_tx_id(&val) {
                            Ok(v) => v,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    &e.to_string(),
                                );
                            }
                        };
                        let sql = raw_sql.trim();
                        if sql.is_empty() {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                "CommandStatementUpdate.query must not be empty",
                            );
                        }
                        let tx_session = match tx_id {
                            Some(raw_tx) => match flight_state.resolve_tx_session(
                                &raw_tx,
                                &owner_role,
                                &owner_tenant,
                            ) {
                                Ok(s) => Some(s),
                                Err(e) => {
                                    return send_grpc_error(
                                        w,
                                        stream_id,
                                        grpc_error_code_for_db(&e),
                                        &e.to_string(),
                                    );
                                }
                            },
                            None => None,
                        };
                        let res = match tx_session.as_deref() {
                            Some(sid) => db.query_in_session(sql, resolved_role.as_deref(), sid),
                            None => db.query_as_role(sql, resolved_role.as_deref()),
                        };
                        match res {
                            Ok(qr) => {
                                let count = extract_affected_record_count(&qr);
                                let put_res = encode_do_put_update_result(count);
                                return send_grpc_response_messages(
                                    w,
                                    stream_id,
                                    &[put_res],
                                    GRPC_OK,
                                    None,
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

                    "arrow.flight.protocol.sql.CommandPreparedStatementUpdate" => {
                        if !principal.can_write {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "role lacks write privileges for Arrow Flight CommandPreparedStatementUpdate",
                            );
                        }
                        let handle = match pb_find_bytes_field(&val, 1) {
                            Ok(h) if !h.is_empty() => h,
                            _ => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "CommandPreparedStatementUpdate missing prepared_statement_handle",
                                );
                            }
                        };
                        let stmt_id = match verify_flight_handle(
                            ticket_secret,
                            HANDLE_KIND_PREPARED,
                            &handle,
                            &owner_role,
                            &owner_tenant,
                        ) {
                            Ok(id) => id,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        };
                        let (sql_template, param_count, prebound_rows, tx_session) = {
                            let Ok(mut guard) = flight_state.prepared.lock() else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INTERNAL,
                                    "prepared statement lock poisoned",
                                );
                            };
                            let now = Instant::now();
                            FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                            let Some(entry) = guard.get_mut(&stmt_id) else {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "prepared statement handle not found, closed, or expired",
                                );
                            };
                            if entry.owner_role != owner_role || entry.owner_tenant != owner_tenant {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_PERMISSION_DENIED,
                                    "permission denied: prepared statement owner mismatch",
                                );
                            }
                            entry.last_used_at = now;
                            (
                                entry.sql_template.clone(),
                                entry.param_count,
                                entry.bound_param_rows.clone(),
                                entry.tx_session.clone(),
                            )
                        };
                        let (_schema, batches) = match decode_doput_flight_data_batches(&frames) {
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
                        let stream_rows = match batches_to_positional_param_rows(&batches) {
                            Ok(r) => r,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        };
                        let exec_rows = if !stream_rows.is_empty() {
                            stream_rows
                        } else if !prebound_rows.is_empty() {
                            prebound_rows
                        } else if param_count == 0 {
                            vec![Vec::new()]
                        } else {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &format!(
                                    "prepared update requires {param_count} parameter(s) in Arrow IPC RecordBatch"
                                ),
                            );
                        };
                        let mut total_affected = 0i64;
                        for row_params in &exec_rows {
                            let bound_sql = if param_count == 0 {
                                sql_template.clone()
                            } else {
                                match bind_arrow_params_to_sql(&sql_template, row_params) {
                                    Ok(s) => s,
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
                            let qr = match tx_session.as_deref() {
                                Some(sid) => {
                                    db.query_in_session(&bound_sql, resolved_role.as_deref(), sid)
                                }
                                None => db.query_as_role(&bound_sql, resolved_role.as_deref()),
                            };
                            match qr {
                                Ok(res) => {
                                    total_affected = total_affected
                                        .saturating_add(extract_affected_record_count(&res));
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
                        let put_res = encode_do_put_update_result(total_affected);
                        return send_grpc_response_messages(w, stream_id, &[put_res], GRPC_OK, None);
                    }

                    "arrow.flight.protocol.sql.CommandStatementIngest" => {
                        if !principal.can_write {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "role lacks write privileges for Arrow Flight CommandStatementIngest",
                            );
                        }
                        let (table_name, tx_id) = match parse_cmd_statement_ingest(&val) {
                            Ok(v) => v,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    &e.to_string(),
                                );
                            }
                        };
                        let tx_session = match tx_id {
                            Some(raw_tx) => match flight_state.resolve_tx_session(
                                &raw_tx,
                                &owner_role,
                                &owner_tenant,
                            ) {
                                Ok(s) => Some(s),
                                Err(e) => {
                                    return send_grpc_error(
                                        w,
                                        stream_id,
                                        grpc_error_code_for_db(&e),
                                        &e.to_string(),
                                    );
                                }
                            },
                            None => None,
                        };
                        let (schema_opt, batches) = match decode_doput_flight_data_batches(&frames) {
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
                        let Some(schema) = schema_opt else {
                            let put_res = encode_do_put_update_result(0);
                            return send_grpc_response_messages(
                                w,
                                stream_id,
                                &[put_res],
                                GRPC_OK,
                                None,
                            );
                        };
                        match ingest_arrow_batches_into_table(
                            db,
                            &table_name,
                            &schema,
                            &batches,
                            resolved_role.as_deref(),
                            tx_session.as_deref(),
                        ) {
                            Ok(n) => {
                                let put_res = encode_do_put_update_result(n as i64);
                                return send_grpc_response_messages(
                                    w,
                                    stream_id,
                                    &[put_res],
                                    GRPC_OK,
                                    None,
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

                    other => {
                        if !principal.can_write {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "role lacks write privileges for Arrow Flight DoPut",
                            );
                        }
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_INVALID_ARGUMENT,
                            &format!("unsupported Arrow Flight SQL DoPut command '{other}'"),
                        );
                    }
                }
            }

            // Direct High-Speed Arrow IPC Bulk Ingest via `FlightDescriptor::path` (e.g. `["spans"]` or `["table_name"]`)!
            if !principal.can_write {
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_PERMISSION_DENIED,
                    "role lacks write privileges for Arrow Flight DoPut bulk ingest",
                );
            }
            let Some(table_name) = desc.path.last() else {
                return send_grpc_error(
                    w,
                    stream_id,
                    GRPC_INVALID_ARGUMENT,
                    "DoPut FlightDescriptor must specify Flight SQL cmd or target table path",
                );
            };
            let (schema_opt, batches) = match decode_doput_flight_data_batches(&frames) {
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
            let Some(schema) = schema_opt else {
                let put_res = encode_do_put_update_result(0);
                return send_grpc_response_messages(w, stream_id, &[put_res], GRPC_OK, None);
            };
            match ingest_arrow_batches_into_table(
                db,
                table_name,
                &schema,
                &batches,
                resolved_role.as_deref(),
                None,
            ) {
                Ok(n) => {
                    let put_res = encode_do_put_update_result(n as i64);
                    send_grpc_response_messages(w, stream_id, &[put_res], GRPC_OK, None)
                }
                Err(e) => send_grpc_error(
                    w,
                    stream_id,
                    grpc_error_code_for_db(&e),
                    &e.to_string(),
                ),
            }
        }

        // 10. Apache Arrow Flight / Flight SQL: DoAction
        //     Supports:
        //     - `CreatePreparedStatement` (`ActionCreatePreparedStatementRequest` -> `ActionCreatePreparedStatementResult`)
        //     - `ClosePreparedStatement` (`ActionClosePreparedStatementRequest`)
        //     - `CancelFlightInfo` / `CancelQuery` (`CancelFlightInfoRequest` -> `CancelFlightInfoResult`)
        //     - `BeginTransaction` / `EndTransaction` (session ACID tx handles with strict RBAC)
        "/arrow.flight.protocol.FlightService/DoAction" => {
            let msg = match unpack_grpc_message(&st.data) {
                Ok(m) => m,
                Err(e) => {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight DoAction",
                        );
                    }
                    return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string());
                }
            };
            let (action_type, action_body) = match parse_action(msg) {
                Ok(v) => v,
                Err(e) => {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight DoAction",
                        );
                    }
                    return send_grpc_error(w, stream_id, GRPC_INVALID_ARGUMENT, &e.to_string());
                }
            };

            match action_type.as_str() {
                "CreatePreparedStatement" => {
                    let inner = match unwrap_any_or_raw(
                        &action_body,
                        "arrow.flight.protocol.sql.ActionCreatePreparedStatementRequest",
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    let (raw_sql, raw_tx) = match parse_string_and_tx_id(&inner) {
                        Ok(v) => v,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    let raw_sql = raw_sql.trim();
                    if raw_sql.is_empty() {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_INVALID_ARGUMENT,
                            "ActionCreatePreparedStatementRequest.query must not be empty",
                        );
                    }
                    let (normalized_sql, param_count) =
                        match normalize_flight_sql_placeholders(raw_sql) {
                            Ok(v) => v,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    &e.to_string(),
                                );
                            }
                        };
                    let parsed_stmt =
                        match parse_and_validate_prepared_sql(&normalized_sql, param_count) {
                            Ok(s) => s,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    &e.to_string(),
                                );
                            }
                        };
                    let is_read_only = is_readonly_statement(&parsed_stmt);
                    if !is_read_only && !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges to prepare DML/DDL statement",
                        );
                    }
                    let tx_session = match raw_tx {
                        Some(tx_bytes) => match flight_state.resolve_tx_session(
                            &tx_bytes,
                            &owner_role,
                            &owner_tenant,
                        ) {
                            Ok(s) => Some(s),
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    grpc_error_code_for_db(&e),
                                    &e.to_string(),
                                );
                            }
                        },
                        None => None,
                    };
                    let (dataset_schema_ipc, parameter_schema_ipc) = match infer_prepared_schemas(
                        db,
                        &parsed_stmt,
                        &normalized_sql,
                        param_count,
                        resolved_role.as_deref(),
                        is_admin,
                        caller_tenant.as_deref(),
                        tx_session.as_deref(),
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

                    let stmt_id = flight_state.alloc_id();
                    {
                        let Ok(mut guard) = flight_state.prepared.lock() else {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INTERNAL,
                                "prepared statement map poisoned",
                            );
                        };
                        let now = Instant::now();
                        FlightSqlSessionState::retain_prepared_locked(&mut guard, now);
                        let new_entry_bytes = normalized_sql
                            .len()
                            .saturating_add(dataset_schema_ipc.len());
                        let (role_count, role_bytes) = guard
                            .values()
                            .filter(|e| {
                                e.owner_role == owner_role && e.owner_tenant == owner_tenant
                            })
                            .fold((0usize, 0usize), |(c, b), e| {
                                (c + 1, b.saturating_add(e.approx_bytes))
                            });
                        let global_bytes: usize = guard.values().map(|e| e.approx_bytes).sum();
                        if guard.len() >= MAX_PREPARED_STATEMENTS_GLOBAL
                            || role_count >= MAX_PREPARED_STATEMENTS_PER_ROLE
                            || global_bytes.saturating_add(new_entry_bytes)
                                > MAX_PREPARED_STATEMENTS_TOTAL_BYTES
                            || role_bytes.saturating_add(new_entry_bytes)
                                > MAX_PREPARED_STATEMENTS_PER_ROLE_BYTES
                        {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_RESOURCE_EXHAUSTED,
                                "prepared statement handle or memory capacity exceeded; close unused handles",
                            );
                        }
                        guard.insert(
                            stmt_id,
                            PreparedStmtEntry {
                                sql_template: normalized_sql,
                                is_read_only,
                                param_count,
                                owner_role: owner_role.clone(),
                                owner_tenant: owner_tenant.clone(),
                                tx_session,
                                dataset_schema_ipc: dataset_schema_ipc.clone(),
                                bound_param_rows: Vec::new(),
                                approx_bytes: new_entry_bytes,
                                created_at: now,
                                last_used_at: now,
                            },
                        );
                    }

                    let handle = sign_flight_handle(
                        ticket_secret,
                        HANDLE_KIND_PREPARED,
                        &owner_role,
                        &owner_tenant,
                        stmt_id,
                    );
                    let mut res_pw = ProtoWriter::new();
                    res_pw.write_bytes(1, &handle);
                    if !dataset_schema_ipc.is_empty() {
                        res_pw.write_bytes(2, &dataset_schema_ipc);
                    }
                    if !parameter_schema_ipc.is_empty() {
                        res_pw.write_bytes(3, &parameter_schema_ipc);
                    }
                    let any_res = encode_pb_any(
                        FLIGHT_SQL_ACTION_CREATE_PREPARED_STATEMENT_RES,
                        &res_pw.into_bytes(),
                    );
                    let mut flight_res = ProtoWriter::new();
                    flight_res.write_bytes(1, &any_res);
                    send_grpc_response_messages(
                        w,
                        stream_id,
                        &[flight_res.into_bytes()],
                        GRPC_OK,
                        None,
                    )
                }

                "ClosePreparedStatement" => {
                    let inner = match unwrap_any_or_raw(
                        &action_body,
                        "arrow.flight.protocol.sql.ActionClosePreparedStatementRequest",
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    let handle = match pb_find_bytes_field(&inner, 1) {
                        Ok(h) if !h.is_empty() => h,
                        _ => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                "ActionClosePreparedStatementRequest missing prepared_statement_handle",
                            );
                        }
                    };
                    let stmt_id = match verify_flight_handle(
                        ticket_secret,
                        HANDLE_KIND_PREPARED,
                        &handle,
                        &owner_role,
                        &owner_tenant,
                    ) {
                        Ok(id) => id,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                grpc_error_code_for_db(&e),
                                &e.to_string(),
                            );
                        }
                    };
                    if let Ok(mut guard) = flight_state.prepared.lock() {
                        FlightSqlSessionState::retain_prepared_locked(&mut guard, Instant::now());
                        if let Some(existing) = guard.get(&stmt_id)
                            && (existing.owner_role != owner_role
                                || existing.owner_tenant != owner_tenant)
                        {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_PERMISSION_DENIED,
                                "permission denied: cannot close another owner's prepared statement",
                            );
                        }
                        guard.remove(&stmt_id);
                    }
                    send_grpc_response_messages(w, stream_id, &[], GRPC_OK, None)
                }

                "CancelFlightInfo" | "CancelQuery" => {
                    let is_legacy = action_type == "CancelQuery";
                    let info_bytes = if is_legacy {
                        let inner = match unwrap_any_or_raw(
                            &action_body,
                            "arrow.flight.protocol.sql.ActionCancelQueryRequest",
                        ) {
                            Ok(b) => b,
                            Err(e) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    &e.to_string(),
                                );
                            }
                        };
                        match pb_find_bytes_field(&inner, 1) {
                            Ok(b) if !b.is_empty() => b,
                            _ => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "CancelQuery request missing FlightInfo bytes",
                                );
                            }
                        }
                    } else {
                        match pb_find_bytes_field(&action_body, 1) {
                            Ok(b) if !b.is_empty() => b,
                            _ => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_INVALID_ARGUMENT,
                                    "CancelFlightInfoRequest missing FlightInfo field",
                                );
                            }
                        }
                    };
                    let tickets = match extract_tickets_from_flight_info(&info_bytes) {
                        Ok(t) if !t.is_empty() => t,
                        Ok(_) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                "CancelFlightInfo FlightInfo contains no endpoint tickets",
                            );
                        }
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    // Require server-signed TFS1 tickets AND verify (owner_role, owner_tenant)
                    // BEFORE cancelling or touching any partition snapshot!
                    let mut validated_cmds = Vec::with_capacity(tickets.len());
                    for tk in &tickets {
                        match decode_flight_ticket(
                            ticket_secret,
                            tk,
                            &owner_role,
                            &owner_tenant,
                            true,
                        ) {
                            Ok(cmd) => validated_cmds.push((tk, cmd)),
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
                    for (tk, cmd) in validated_cmds {
                        flight_state.mark_ticket_cancelled(&owner_role, &owner_tenant, tk);
                        if let FlightCommand::PartitionedQuery { snapshot_id, .. } = cmd
                            && snapshot_id != 0
                        {
                            flight_state.remove_partition_snapshot(
                                snapshot_id,
                                &owner_role,
                                &owner_tenant,
                            );
                        }
                    }
                    let mut cancel_res = ProtoWriter::new();
                    cancel_res.write_varint(1, 1); // CANCEL_STATUS_CANCELLED / CANCEL_RESULT_CANCELLED = 1
                    let body = if is_legacy {
                        encode_pb_any(FLIGHT_SQL_ACTION_CANCEL_QUERY_RES, &cancel_res.into_bytes())
                    } else {
                        cancel_res.into_bytes()
                    };
                    let mut flight_res = ProtoWriter::new();
                    flight_res.write_bytes(1, &body);
                    send_grpc_response_messages(
                        w,
                        stream_id,
                        &[flight_res.into_bytes()],
                        GRPC_OK,
                        None,
                    )
                }

                "BeginTransaction" => {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight BeginTransaction",
                        );
                    }
                    let tx_id = flight_state.alloc_id();
                    let session_id = format!("flight-tx-{tx_id}");
                    // Purge expired abandoned transactions cleanly before allocating!
                    let expired_sessions: Vec<(String, Option<String>)> = {
                        let Ok(mut guard) = flight_state.transactions.lock() else {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INTERNAL,
                                "Flight transaction lock poisoned",
                            );
                        };
                        let now = Instant::now();
                        let mut expired = Vec::new();
                        guard.retain(|_, e| {
                            if now.saturating_duration_since(e.created_at) > FLIGHT_TRANSACTION_TTL
                            {
                                let r = if e.owner_role.is_empty() {
                                    None
                                } else {
                                    Some(e.owner_role.clone())
                                };
                                expired.push((e.session_id.clone(), r));
                                false
                            } else {
                                true
                            }
                        });
                        let role_txs = guard
                            .values()
                            .filter(|e| {
                                e.owner_role == owner_role && e.owner_tenant == owner_tenant
                            })
                            .count();
                        if guard.len() >= MAX_FLIGHT_TRANSACTIONS_GLOBAL
                            || role_txs >= MAX_FLIGHT_TRANSACTIONS_PER_ROLE
                        {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_RESOURCE_EXHAUSTED,
                                "maximum active Arrow Flight SQL transactions exceeded",
                            );
                        }
                        expired
                    };
                    for (exp_sid, exp_role) in expired_sessions {
                        let _ = db.query_in_session("ROLLBACK", exp_role.as_deref(), &exp_sid);
                    }

                    if let Err(e) =
                        db.query_in_session("BEGIN", resolved_role.as_deref(), &session_id)
                    {
                        return send_grpc_error(
                            w,
                            stream_id,
                            grpc_error_code_for_db(&e),
                            &e.to_string(),
                        );
                    }
                    {
                        let Ok(mut guard) = flight_state.transactions.lock() else {
                            let _ = db.query_in_session(
                                "ROLLBACK",
                                resolved_role.as_deref(),
                                &session_id,
                            );
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INTERNAL,
                                "Flight transaction lock poisoned",
                            );
                        };
                        guard.insert(
                            tx_id,
                            FlightTxEntry {
                                session_id,
                                owner_role: owner_role.clone(),
                                owner_tenant: owner_tenant.clone(),
                                created_at: Instant::now(),
                            },
                        );
                    }
                    let tx_handle = sign_flight_handle(
                        ticket_secret,
                        HANDLE_KIND_TRANSACTION,
                        &owner_role,
                        &owner_tenant,
                        tx_id,
                    );
                    let mut res_pw = ProtoWriter::new();
                    res_pw.write_bytes(1, &tx_handle);
                    let any_res = encode_pb_any(
                        FLIGHT_SQL_ACTION_BEGIN_TRANSACTION_RES,
                        &res_pw.into_bytes(),
                    );
                    let mut flight_res = ProtoWriter::new();
                    flight_res.write_bytes(1, &any_res);
                    send_grpc_response_messages(
                        w,
                        stream_id,
                        &[flight_res.into_bytes()],
                        GRPC_OK,
                        None,
                    )
                }

                "EndTransaction" => {
                    if !principal.can_write {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_PERMISSION_DENIED,
                            "role lacks write privileges for Arrow Flight EndTransaction",
                        );
                    }
                    let inner = match unwrap_any_or_raw(
                        &action_body,
                        "arrow.flight.protocol.sql.ActionEndTransactionRequest",
                    ) {
                        Ok(b) => b,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    let (raw_tx, end_action) = match parse_end_transaction_req(&inner) {
                        Ok(v) => v,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                &e.to_string(),
                            );
                        }
                    };
                    let tx_id = match verify_flight_handle(
                        ticket_secret,
                        HANDLE_KIND_TRANSACTION,
                        &raw_tx,
                        &owner_role,
                        &owner_tenant,
                    ) {
                        Ok(id) => id,
                        Err(e) => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                grpc_error_code_for_db(&e),
                                &e.to_string(),
                            );
                        }
                    };
                    let sql_cmd = match end_action {
                        1 => "COMMIT",
                        2 => "ROLLBACK",
                        _ => {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INVALID_ARGUMENT,
                                "ActionEndTransactionRequest.action must be COMMIT (1) or ROLLBACK (2)",
                            );
                        }
                    };
                    let entry = {
                        let Ok(mut guard) = flight_state.transactions.lock() else {
                            return send_grpc_error(
                                w,
                                stream_id,
                                GRPC_INTERNAL,
                                "Flight transaction lock poisoned",
                            );
                        };
                        match guard.get(&tx_id) {
                            Some(e)
                                if e.owner_role == owner_role && e.owner_tenant == owner_tenant =>
                            {
                                guard.remove(&tx_id)
                            }
                            Some(_) => {
                                return send_grpc_error(
                                    w,
                                    stream_id,
                                    GRPC_PERMISSION_DENIED,
                                    "permission denied: Flight SQL transaction owner mismatch",
                                );
                            }
                            None => None,
                        }
                    };
                    let Some(tx) = entry else {
                        return send_grpc_error(
                            w,
                            stream_id,
                            GRPC_INVALID_ARGUMENT,
                            "Flight SQL transaction_id not found or already closed",
                        );
                    };
                    match db.query_in_session(sql_cmd, resolved_role.as_deref(), &tx.session_id) {
                        Ok(_) => send_grpc_response_messages(w, stream_id, &[], GRPC_OK, None),
                        Err(e) => send_grpc_error(
                            w,
                            stream_id,
                            grpc_error_code_for_db(&e),
                            &e.to_string(),
                        ),
                    }
                }

                other => {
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
                        &format!("unsupported Arrow Flight action '{other}'"),
                    )
                }
            }
        }

        // 11. Apache Arrow Flight: ListActions
        "/arrow.flight.protocol.FlightService/ListActions" => {
            let actions = [
                (
                    "CreatePreparedStatement",
                    "Create a prepared SQL statement and return opaque handle + Arrow schemas",
                ),
                (
                    "ClosePreparedStatement",
                    "Close and evict a prepared SQL statement handle",
                ),
                (
                    "CancelFlightInfo",
                    "Validate and cancel an in-flight Arrow Flight query",
                ),
                (
                    "BeginTransaction",
                    "Begin an isolated Arrow Flight SQL ACID transaction",
                ),
                (
                    "EndTransaction",
                    "Commit or rollback an Arrow Flight SQL ACID transaction",
                ),
            ];
            let mut msgs = Vec::with_capacity(actions.len());
            for (ty, desc) in actions {
                let mut pw = ProtoWriter::new();
                pw.write_string(1, ty);
                pw.write_string(2, desc);
                msgs.push(pw.into_bytes());
            }
            send_grpc_response_messages(w, stream_id, &msgs, GRPC_OK, None)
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
