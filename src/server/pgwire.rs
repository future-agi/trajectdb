//! Production PostgreSQL Wire Protocol v3.0 Server (`pgwire`).
//!
//! Enables zero-SDK connectivity from standard PostgreSQL drivers & BI/SQL ecosystems:
//! `psql`, `psycopg3`, `psycopg2`, `pgjdbc` (DataGrip/DBeaver), Go `pgx`, `asyncpg`,
//! SQLAlchemy, Grafana, Superset, and DuckDB `postgres_scanner`.
//!
//! Features:
//! - Full **Extended Query Protocol** (`Parse`/`Bind`/`Describe`/`Execute`/`Close`/`Flush`/`Sync`)
//!   with proper error-state message discarding until `Sync` (`'S'`) and cursor `PortalSuspended` (`'s'`).
//! - **RFC 5802 / RFC 7677 SASL `SCRAM-SHA-256`** authentication (default; never transmits cleartext passwords!).
//! - **Native TLS 1.3 / mTLS** (`SSLRequest -> 'S'`, mandatory whenever TLS is configured).
//! - **Live `CancelRequest` (`80877102`)** backed by per-session random `(pid, secret_key)` wired directly
//!   into `QueryExecutionContext` cooperative cancellation!
//! - **Typed PostgreSQL OIDs** (`INT8=20`, `FLOAT8=701`, `BOOL=16`, `JSONB=3802`, `TEXT=25`), both text & binary formats.
//! - **Accurate Command Tags** (`SELECT n`, `INSERT 0 n`, `UPDATE n`, `DELETE n`, `BEGIN`, `COMMIT`, `ROLLBACK`, `SET`).
//! - **`pg_catalog` & `information_schema` introspection**, `SELECT version()`, `SHOW`, and generic `SET`
//!   (never bypassing `SET ROLE` / `RESET ROLE`!).
//! - **Pool-friendly configurable concurrency** (`max_connections = 256`, `idle_timeout = 3600s`, no forced 300s kill),
//!   clean `57P01` idle/shutdown notice, streaming row flushes (every 256 rows), and resilient accept-error backoff!

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::codec::base64::{base64_decode, base64_encode};
use crate::codec::json::JsonValue;
use crate::crypto::tls::{MaybeTlsStream, TlsServerConfig};
use crate::engine::TrajectDb;
use crate::error::Result;
use crate::query::executor::QueryResult;
use crate::security::{ScramVerifier, SCRAM_DEFAULT_ITERATIONS};

const SSL_REQUEST_CODE: u32 = 80877103;
const CANCEL_REQUEST_CODE: u32 = 80877102;
const PROTOCOL_V3: u32 = 196608; // (3 << 16) | 0

const MAX_PG_PARAMS: usize = 1024;
const MAX_EXPANDED_SQL_BYTES: usize = 16 * 1024 * 1024;
const MAX_PG_PREPARED_STMTS: usize = 256;
const MAX_PG_PORTALS: usize = 256;
const MAX_PG_SESSION_SQL_BUFFER_BYTES: usize = 8 * 1024 * 1024;

// PostgreSQL Built-in Type OIDs
const OID_BOOL: u32 = 16;
const OID_INT8: u32 = 20;
const OID_INT2: u32 = 21;
const OID_INT4: u32 = 23;
const OID_TEXT: u32 = 25;
const OID_FLOAT4: u32 = 700;
const OID_FLOAT8: u32 = 701;
const OID_JSONB: u32 = 3802;

/// Authentication mode for PGwire connections.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PgAuthMode {
    /// RFC 5802 / RFC 7677 SASL `SCRAM-SHA-256` (recommended production default).
    ScramSha256,
    /// Legacy `AuthenticationCleartextPassword` (opt-in only; should only be used over TLS).
    Cleartext,
}

/// Configuration for the PostgreSQL Wire Protocol v3.0 server.
#[derive(Clone)]
pub struct PgWireConfig {
    pub bind_addr: String,
    pub max_connections: usize,
    pub idle_timeout: Duration,
    pub max_session_lifetime: Option<Duration>,
    pub tls: Option<TlsServerConfig>,
    pub require_tls: bool,
    pub auth_mode: PgAuthMode,
}

impl PgWireConfig {
    pub fn new(bind_addr: impl Into<String>) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            max_connections: 256,
            idle_timeout: Duration::from_secs(3600),
            max_session_lifetime: None,
            tls: None,
            require_tls: false,
            auth_mode: PgAuthMode::ScramSha256,
        }
    }
}

type CancelRegistry = Arc<Mutex<HashMap<(u32, u32), Arc<AtomicBool>>>>;

pub struct PgWireHandle {
    pub addr: String,
    shutdown: Arc<AtomicBool>,
    active_conns: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl PgWireHandle {
    pub fn active_connections(&self) -> usize {
        self.active_conns.load(Ordering::Acquire)
    }

    pub fn stop(mut self) {
        self.shutdown.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(&self.addr);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        // Gracefully wait up to 2s for active sessions to observe shutdown & close cleanly
        let deadline = Instant::now() + Duration::from_secs(2);
        while self.active_conns.load(Ordering::Acquire) > 0 && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(10));
        }
    }
}

/// Spawn a PostgreSQL Wire Protocol v3.0 TCP server with default production config (`SCRAM-SHA-256`, 256 conns).
pub fn spawn_pgwire_server(db: TrajectDb, bind_addr: &str) -> Result<PgWireHandle> {
    spawn_pgwire_server_with_config(db, PgWireConfig::new(bind_addr))
}

/// Spawn a PostgreSQL Wire Protocol v3.0 server with native TLS 1.3 / mTLS (`SSLRequest` -> `'S'`) and SCRAM-SHA-256.
pub fn spawn_pgwire_server_tls(
    db: TrajectDb,
    bind_addr: &str,
    tls: Option<TlsServerConfig>,
    require_tls: bool,
) -> Result<PgWireHandle> {
    let mut cfg = PgWireConfig::new(bind_addr);
    cfg.tls = tls;
    cfg.require_tls = require_tls;
    spawn_pgwire_server_with_config(db, cfg)
}

/// Spawn a PostgreSQL Wire Protocol v3.0 server with full `PgWireConfig` control.
pub fn spawn_pgwire_server_with_config(db: TrajectDb, mut cfg: PgWireConfig) -> Result<PgWireHandle> {
    // Whenever TLS is configured, strictly require TLS to eliminate downgrade attacks!
    cfg.require_tls = cfg.require_tls || cfg.tls.is_some();
    cfg.max_connections = cfg.max_connections.max(1);

    let listener = TcpListener::bind(&cfg.bind_addr)?;
    let local_addr = listener.local_addr()?.to_string();
    listener.set_nonblocking(true)?;

    let shutdown = Arc::new(AtomicBool::new(false));
    let sd = shutdown.clone();
    let active_conns = Arc::new(AtomicUsize::new(0));
    let active_for_loop = active_conns.clone();
    let cancel_registry: CancelRegistry = Arc::new(Mutex::new(HashMap::new()));

    let join = thread::spawn(move || {
        while !sd.load(Ordering::SeqCst) {
            match listener.accept() {
                Ok((stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let current = active_for_loop.fetch_add(1, Ordering::AcqRel);
                    if current >= cfg.max_connections {
                        active_for_loop.fetch_sub(1, Ordering::AcqRel);
                        let mut plain = MaybeTlsStream::Plain(stream);
                        let _ = send_error(&mut plain, "53300", "too many connections");
                        let _ = plain.flush();
                        continue;
                    }
                    let db_c = db.clone();
                    let cfg_c = cfg.clone();
                    let sd_c = sd.clone();
                    let active_c = active_for_loop.clone();
                    let cancel_c = cancel_registry.clone();
                    if thread::Builder::new()
                        .name("trajectdb-pgwire-sess".into())
                        .spawn(move || {
                            struct ConnSlotGuard(Arc<AtomicUsize>);
                            impl Drop for ConnSlotGuard {
                                fn drop(&mut self) {
                                    self.0.fetch_sub(1, Ordering::AcqRel);
                                }
                            }
                            let _slot = ConnSlotGuard(active_c);
                            let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                                let _ = handle_pg_session(stream, db_c, cfg_c, sd_c, cancel_c);
                            }));
                        })
                        .is_err()
                    {
                        active_for_loop.fetch_sub(1, Ordering::AcqRel);
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => {
                    // Resilient accept loop: NEVER exit permanently on transient OS errors (EMFILE/ECONNABORTED)!
                    thread::sleep(Duration::from_millis(20));
                }
            }
        }
    });

    Ok(PgWireHandle {
        addr: local_addr,
        shutdown,
        active_conns,
        join: Some(join),
    })
}

fn read_exact_deadline(
    stream: &mut MaybeTlsStream,
    buf: &mut [u8],
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::io::Result<()> {
    let mut read = 0usize;
    while read < buf.len() {
        if shutdown.load(Ordering::Relaxed) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Interrupted,
                "server shutting down",
            ));
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "pgwire message deadline exceeded",
            ));
        }
        // Poll every <= 500ms so graceful shutdown can interrupt idle sessions cleanly!
        let slice = deadline
            .duration_since(now)
            .min(Duration::from_millis(500))
            .max(Duration::from_millis(1));
        let _ = stream.set_read_timeout(Some(slice));
        match stream.read(&mut buf[read..]) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "pgwire peer closed connection",
                ));
            }
            Ok(n) => read += n,
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                continue;
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[derive(Clone)]
struct PreparedStmt {
    sql: String,
    param_oids: Vec<u32>,
}

struct Portal {
    bound_sql: String,
    result_formats: Vec<i16>,
    executed: bool,
    columns: Vec<String>,
    col_oids: Vec<u32>,
    rows: Vec<Vec<JsonValue>>,
    cursor_pos: usize,
    command_tag: String,
    returns_rows: bool,
}

fn handle_pg_session(
    raw_stream: TcpStream,
    db: TrajectDb,
    cfg: PgWireConfig,
    shutdown: Arc<AtomicBool>,
    cancel_registry: CancelRegistry,
) -> std::io::Result<()> {
    let _ = raw_stream.set_nodelay(true);
    let mut stream = MaybeTlsStream::Plain(raw_stream);
    let startup_deadline = Instant::now() + Duration::from_secs(15);
    stream.set_read_timeout(Some(Duration::from_secs(15)))?;
    stream.set_write_timeout(Some(Duration::from_secs(15)))?;

    // 1. Startup / SSLRequest / CancelRequest handshake
    let mut requested_user: Option<String> = None;
    let mut database_name = "trajectdb".to_string();
    let mut startup_app_name = String::new();
    let mut saw_ssl_request = false;
    loop {
        let mut len_buf = [0u8; 4];
        if read_exact_deadline(&mut stream, &mut len_buf, startup_deadline, &shutdown).is_err() {
            return Ok(());
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if !(8..=65_536).contains(&msg_len) {
            return Ok(());
        }
        let mut body = vec![0u8; msg_len - 4];
        read_exact_deadline(&mut stream, &mut body, startup_deadline, &shutdown)?;
        let code = u32::from_be_bytes(body[0..4].try_into().unwrap());

        if code == CANCEL_REQUEST_CODE {
            // Live Query Cancellation (CancelRequest: length=16, code=80877102, pid:u32, secret:u32)
            if body.len() >= 12 {
                let target_pid = u32::from_be_bytes(body[4..8].try_into().unwrap());
                let target_secret = u32::from_be_bytes(body[8..12].try_into().unwrap());
                if let Ok(reg) = cancel_registry.lock()
                    && let Some(flag) = reg.get(&(target_pid, target_secret))
                {
                    flag.store(true, Ordering::SeqCst);
                }
            }
            return Ok(());
        }

        if code == SSL_REQUEST_CODE {
            if saw_ssl_request || stream.is_tls() {
                send_error(&mut stream, "08P01", "duplicate SSLRequest rejected")?;
                let _ = stream.flush();
                return Ok(());
            }
            saw_ssl_request = true;
            if let Some(ref tls_cfg) = cfg.tls {
                stream.write_all(b"S")?;
                stream.flush()?;
                let Some(tcp) = stream.take_plain() else {
                    return Ok(());
                };
                stream = match tls_cfg.accept_with_deadline(tcp, startup_deadline) {
                    Ok(upgraded) => upgraded,
                    Err(_) => return Ok(()),
                };
            } else {
                stream.write_all(b"N")?;
                stream.flush()?;
            }
            continue;
        }

        if code != PROTOCOL_V3 {
            send_error(&mut stream, "0A000", "unsupported PostgreSQL protocol version")?;
            let _ = stream.flush();
            return Ok(());
        }
        if cfg.require_tls && !stream.is_tls() {
            send_error(&mut stream, "28000", "SSL/TLS connection is required")?;
            let _ = stream.flush();
            return Ok(());
        }

        let mut parts = body[4..].split(|&b| b == 0);
        while let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            if k.is_empty() {
                break;
            }
            if k == b"user" {
                let u = String::from_utf8_lossy(v).to_string();
                if !u.is_empty() {
                    requested_user = Some(u);
                }
            } else if k == b"database" {
                let d = String::from_utf8_lossy(v).to_string();
                if !d.is_empty() {
                    database_name = d;
                }
            } else if k == b"application_name" {
                startup_app_name = String::from_utf8_lossy(v).to_string();
            }
        }
        break;
    }

    // 2. Authentication (RFC 7677 SCRAM-SHA-256 default; optional Cleartext opt-in)
    let mut verified_role: Option<String> = None;
    let role_requires_pw = requested_user
        .as_deref()
        .is_some_and(|u| db.role_exists(u));
    if db.requires_auth() || role_requires_pw {
        match cfg.auth_mode {
            PgAuthMode::ScramSha256 => {
                match authenticate_scram_sha256(
                    &mut stream,
                    &db,
                    requested_user.as_deref(),
                    startup_deadline,
                    &shutdown,
                )? {
                    Some(role_opt) => verified_role = role_opt,
                    None => return Ok(()),
                }
            }
            PgAuthMode::Cleartext => {
                write_msg(&mut stream, b'R', &3u32.to_be_bytes())?; // AuthenticationCleartextPassword
                stream.flush()?;
                let mut ptag = [0u8; 1];
                if read_exact_deadline(&mut stream, &mut ptag, startup_deadline, &shutdown).is_err()
                    || ptag[0] != b'p'
                {
                    send_error(&mut stream, "28P01", "password authentication required")?;
                    let _ = stream.flush();
                    return Ok(());
                }
                let mut plen_buf = [0u8; 4];
                read_exact_deadline(&mut stream, &mut plen_buf, startup_deadline, &shutdown)?;
                let plen = u32::from_be_bytes(plen_buf) as usize;
                if !(4..=4096).contains(&plen) {
                    send_error(&mut stream, "28P01", "invalid password message")?;
                    let _ = stream.flush();
                    return Ok(());
                }
                let mut pbody = vec![0u8; plen - 4];
                read_exact_deadline(&mut stream, &mut pbody, startup_deadline, &shutdown)?;
                let pw =
                    String::from_utf8_lossy(pbody.strip_suffix(&[0]).unwrap_or(&pbody)).to_string();
                if !db.is_api_key_authorized(Some(&pw)) {
                    send_error(&mut stream, "28P01", "password authentication failed")?;
                    let _ = stream.flush();
                    return Ok(());
                }
                verified_role = db.resolve_api_key_role(Some(&pw));
            }
        }
    }

    stream.set_write_timeout(Some(Duration::from_secs(30)))?;

    // 3. Startup Completion: AuthenticationOk + full PostgreSQL ParameterStatus + random BackendKeyData
    write_msg(&mut stream, b'R', &0u32.to_be_bytes())?; // AuthenticationOk
    let role_name = verified_role;
    let session_user = role_name
        .as_deref()
        .or(requested_user.as_deref())
        .unwrap_or("trajectdb");
    let is_super = if role_name.is_none() { "on" } else { "off" };
    let pg_server_version = format!("15.0 (TrajectDB {})", env!("CARGO_PKG_VERSION"));
    send_param(&mut stream, "server_version", &pg_server_version)?;
    send_param(&mut stream, "server_encoding", "UTF8")?;
    send_param(&mut stream, "client_encoding", "UTF8")?;
    send_param(&mut stream, "standard_conforming_strings", "on")?;
    send_param(&mut stream, "integer_datetimes", "on")?;
    send_param(&mut stream, "DateStyle", "ISO, MDY")?;
    send_param(&mut stream, "TimeZone", "UTC")?;
    send_param(&mut stream, "is_superuser", is_super)?;
    send_param(&mut stream, "session_authorization", session_user)?;
    send_param(&mut stream, "application_name", &startup_app_name)?;

    // Unique per-session random (backend_pid, secret_key) registered for CancelRequest!
    let mut rnd = [0u8; 8];
    let _ = getrandom::getrandom(&mut rnd);
    let backend_pid = u32::from_be_bytes(rnd[0..4].try_into().unwrap()).max(1);
    let secret_key = u32::from_be_bytes(rnd[4..8].try_into().unwrap()).max(1);
    let cancel_flag = Arc::new(AtomicBool::new(false));
    if let Ok(mut reg) = cancel_registry.lock() {
        reg.insert((backend_pid, secret_key), cancel_flag.clone());
    }
    let mut bkd = Vec::with_capacity(8);
    bkd.extend_from_slice(&backend_pid.to_be_bytes());
    bkd.extend_from_slice(&secret_key.to_be_bytes());
    write_msg(&mut stream, b'K', &bkd)?;
    write_msg(&mut stream, b'Z', b"I")?; // ReadyForQuery (Idle)
    stream.flush()?;

    // RAII cleanup: rollback uncommitted tx + deregister CancelRequest token on disconnect/panic
    struct PgSessionGuard {
        db: TrajectDb,
        session_id: String,
        cancel_registry: CancelRegistry,
        pid: u32,
        secret: u32,
    }
    impl Drop for PgSessionGuard {
        fn drop(&mut self) {
            let _ = self.db.rollback_tx_in(&self.session_id);
            if let Ok(mut reg) = self.cancel_registry.lock() {
                reg.remove(&(self.pid, self.secret));
            }
        }
    }
    let session_guard = PgSessionGuard {
        db: db.clone(),
        session_id: format!("pg_{}", crate::model::ids::SpanId::new_random().to_hex()),
        cancel_registry,
        pid: backend_pid,
        secret: secret_key,
    };

    let mut prepared_stmts: HashMap<String, PreparedStmt> = HashMap::new();
    let mut portals: HashMap<String, Portal> = HashMap::new();
    let mut in_error_state = false;
    let mut session_params: HashMap<String, String> = HashMap::new();
    session_params.insert("timezone".into(), "UTC".into());
    session_params.insert("datestyle".into(), "ISO, MDY".into());
    session_params.insert("client_encoding".into(), "UTF8".into());
    session_params.insert("server_encoding".into(), "UTF8".into());
    session_params.insert("standard_conforming_strings".into(), "on".into());
    session_params.insert("server_version".into(), pg_server_version);
    session_params.insert("server_version_num".into(), "150000".into());
    session_params.insert("transaction_isolation".into(), "read committed".into());
    session_params.insert("transaction_read_only".into(), "off".into());
    session_params.insert("max_identifier_length".into(), "63".into());
    session_params.insert("search_path".into(), "public".into());
    session_params.insert("application_name".into(), startup_app_name);
    session_params.insert("extra_float_digits".into(), "1".into());
    session_params.insert("statement_timeout".into(), "0".into());
    session_params.insert("lock_timeout".into(), "0".into());
    session_params.insert("idle_in_transaction_session_timeout".into(), "0".into());
    session_params.insert("integer_datetimes".into(), "on".into());
    session_params.insert("is_superuser".into(), is_super.into());

    let session_start = Instant::now();
    loop {
        let now = Instant::now();
        if let Some(max_life) = cfg.max_session_lifetime
            && now.duration_since(session_start) >= max_life
        {
            let _ = send_error(
                &mut stream,
                "57P01",
                "terminating connection due to max_session_lifetime",
            );
            let _ = stream.flush();
            break;
        }
        let idle_deadline = now + cfg.idle_timeout;
        let msg_deadline = match cfg.max_session_lifetime {
            Some(ml) => idle_deadline.min(session_start + ml),
            None => idle_deadline,
        };

        let mut tag = [0u8; 1];
        match read_exact_deadline(&mut stream, &mut tag, msg_deadline, &shutdown) {
            Ok(()) => {}
            Err(ref e) if e.kind() == std::io::ErrorKind::TimedOut => {
                let _ = send_error(
                    &mut stream,
                    "57P01",
                    "terminating connection due to idle session timeout",
                );
                let _ = stream.flush();
                break;
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => {
                let _ = send_error(
                    &mut stream,
                    "57P01",
                    "terminating connection due to administrator shutdown",
                );
                let _ = stream.flush();
                break;
            }
            Err(_) => break,
        }

        let mut len_buf = [0u8; 4];
        if read_exact_deadline(&mut stream, &mut len_buf, msg_deadline, &shutdown).is_err() {
            break;
        }
        let msg_len = u32::from_be_bytes(len_buf) as usize;
        if !(4..=16 * 1024 * 1024).contains(&msg_len) {
            break;
        }
        let mut body = vec![0u8; msg_len - 4];
        if !body.is_empty()
            && read_exact_deadline(&mut stream, &mut body, msg_deadline, &shutdown).is_err()
        {
            break;
        }

        // PostgreSQL Extended Query Protocol error rule: after an error in an extended query cycle,
        // silently ignore all messages EXCEPT Terminate ('X') and Sync ('S')!
        if in_error_state && tag[0] != b'S' && tag[0] != b'X' {
            continue;
        }

        match tag[0] {
            b'X' => break, // Terminate
            b'H' => {
                // Flush
                stream.flush()?;
            }
            b'S' => {
                // Sync: exit error recovery state and emit ReadyForQuery
                in_error_state = false;
                let tx_status = if db.in_transaction_in(&session_guard.session_id) {
                    b"T"
                } else {
                    b"I"
                };
                write_msg(&mut stream, b'Z', tx_status)?;
                stream.flush()?;
            }
            b'Q' => {
                // Simple Query (null-terminated SQL; may contain `;`-separated statements)
                in_error_state = false;
                cancel_flag.store(false, Ordering::SeqCst);
                let raw_sql =
                    String::from_utf8_lossy(body.strip_suffix(&[0]).unwrap_or(&body))
                        .trim()
                        .to_string();
                if raw_sql.is_empty() {
                    write_msg(&mut stream, b'I', &[])?; // EmptyQueryResponse
                } else {
                    for stmt_sql in split_sql_statements(&raw_sql) {
                        let s = stmt_sql.trim();
                        if s.is_empty() {
                            continue;
                        }
                        match exec_pg_sql(
                            &db,
                            s,
                            PgSessionCtx {
                                role: role_name.as_deref(),
                                session_user,
                                backend_pid,
                                session_id: &session_guard.session_id,
                                database_name: &database_name,
                            },
                            &mut session_params,
                            &cancel_flag,
                        ) {
                            Ok(PgExecOutcome::Rows {
                                columns,
                                col_oids,
                                rows,
                                command_tag,
                            }) => {
                                send_row_description(&mut stream, &columns, &col_oids, &[])?;
                                for (i, row) in rows.iter().enumerate() {
                                    send_data_row(&mut stream, row, &col_oids, &[])?;
                                    if (i + 1) % 256 == 0 {
                                        stream.flush()?;
                                    }
                                }
                                send_command_complete(&mut stream, &command_tag)?;
                            }
                            Ok(PgExecOutcome::Command(tag_str)) => {
                                send_command_complete(&mut stream, &tag_str)?;
                            }
                            Err((sqlstate, msg)) => {
                                send_error(&mut stream, &sqlstate, &msg)?;
                                break;
                            }
                        }
                    }
                }
                let tx_status = if db.in_transaction_in(&session_guard.session_id) {
                    b"T"
                } else {
                    b"I"
                };
                write_msg(&mut stream, b'Z', tx_status)?;
                stream.flush()?;
            }
            b'P' => {
                // Parse: stmt_name\0, sql\0, u16 num_oids, [u32 oid]...
                match parse_ext_parse(&body) {
                    Ok((stmt_name, sql, param_oids)) => {
                        if !prepared_stmts.contains_key(&stmt_name)
                            && prepared_stmts.len() >= MAX_PG_PREPARED_STMTS
                        {
                            send_error(
                                &mut stream,
                                "54000",
                                &format!(
                                    "prepared statement limit exceeded (max {MAX_PG_PREPARED_STMTS})"
                                ),
                            )?;
                            in_error_state = true;
                            continue;
                        }
                        let prev_bytes = prepared_stmts
                            .get(&stmt_name)
                            .map(|p| p.sql.len().saturating_add(stmt_name.len()))
                            .unwrap_or(0);
                        let new_total = pg_session_sql_buffer_bytes(&prepared_stmts, &portals)
                            .saturating_sub(prev_bytes)
                            .saturating_add(sql.len())
                            .saturating_add(stmt_name.len());
                        if new_total > MAX_PG_SESSION_SQL_BUFFER_BYTES {
                            send_error(
                                &mut stream,
                                "54000",
                                "session prepared SQL buffer exceeds 8 MiB limit",
                            )?;
                            in_error_state = true;
                            continue;
                        }
                        prepared_stmts.insert(stmt_name, PreparedStmt { sql, param_oids });
                        write_msg(&mut stream, b'1', &[])?; // ParseComplete
                    }
                    Err((code, msg)) => {
                        send_error(&mut stream, &code, &msg)?;
                        in_error_state = true;
                    }
                }
            }
            b'B' => {
                // Bind: portal_name\0, stmt_name\0, param_formats, params, result_formats
                match parse_ext_bind(&body, &prepared_stmts) {
                    Ok((portal_name, bound_sql, result_formats)) => {
                        if !portals.contains_key(&portal_name) && portals.len() >= MAX_PG_PORTALS {
                            send_error(
                                &mut stream,
                                "54000",
                                &format!("portal limit exceeded (max {MAX_PG_PORTALS})"),
                            )?;
                            in_error_state = true;
                            continue;
                        }
                        let prev_bytes = portals
                            .get(&portal_name)
                            .map(|p| p.bound_sql.len().saturating_add(portal_name.len()))
                            .unwrap_or(0);
                        let new_total = pg_session_sql_buffer_bytes(&prepared_stmts, &portals)
                            .saturating_sub(prev_bytes)
                            .saturating_add(bound_sql.len())
                            .saturating_add(portal_name.len());
                        if new_total > MAX_PG_SESSION_SQL_BUFFER_BYTES {
                            send_error(
                                &mut stream,
                                "54000",
                                "session portal SQL buffer exceeds 8 MiB limit",
                            )?;
                            in_error_state = true;
                            continue;
                        }
                        portals.insert(
                            portal_name,
                            Portal {
                                bound_sql,
                                result_formats,
                                executed: false,
                                columns: Vec::new(),
                                col_oids: Vec::new(),
                                rows: Vec::new(),
                                cursor_pos: 0,
                                command_tag: String::new(),
                                returns_rows: false,
                            },
                        );
                        write_msg(&mut stream, b'2', &[])?; // BindComplete
                    }
                    Err((code, msg)) => {
                        send_error(&mut stream, &code, &msg)?;
                        in_error_state = true;
                    }
                }
            }
            b'D' => {
                // Describe: 'S' (statement) or 'P' (portal) + name\0
                if body.len() < 2 {
                    send_error(&mut stream, "08P01", "malformed Describe message")?;
                    in_error_state = true;
                    continue;
                }
                let kind = body[0];
                let name = read_cstr(&body[1..]).unwrap_or_default();
                match kind {
                    b'S' => {
                        if let Some(ps) = prepared_stmts.get(&name).cloned() {
                            // 1) ParameterDescription ('t')
                            let placeholder_count = match count_sql_placeholders(&ps.sql) {
                                Ok(n) => n,
                                Err((code, msg)) => {
                                    send_error(&mut stream, &code, &msg)?;
                                    in_error_state = true;
                                    continue;
                                }
                            };
                            let param_count = placeholder_count.max(ps.param_oids.len());
                            if param_count > MAX_PG_PARAMS {
                                send_error(
                                    &mut stream,
                                    "54000",
                                    &format!(
                                        "parameter count {param_count} exceeds limit {MAX_PG_PARAMS}"
                                    ),
                                )?;
                                in_error_state = true;
                                continue;
                            }
                            let Some(tbuf_cap) =
                                param_count.checked_mul(4).and_then(|n| n.checked_add(2))
                            else {
                                send_error(&mut stream, "54000", "parameter count overflow")?;
                                in_error_state = true;
                                continue;
                            };
                            let mut tbuf = Vec::with_capacity(tbuf_cap);
                            tbuf.extend_from_slice(&(param_count as u16).to_be_bytes());
                            for i in 0..param_count {
                                let oid = ps
                                    .param_oids
                                    .get(i)
                                    .copied()
                                    .filter(|&o| o != 0)
                                    .unwrap_or(OID_TEXT);
                                tbuf.extend_from_slice(&oid.to_be_bytes());
                            }
                            write_msg(&mut stream, b't', &tbuf)?;
                            // 2) RowDescription ('T') or NoData ('n') — pure AST metadata inference (NEVER double-executes the query!)
                            if stmt_returns_rows(&ps.sql) {
                                let cols = infer_select_col_names(&ps.sql);
                                let oids: Vec<u32> = cols.iter().map(|c| infer_col_oid_by_name(c)).collect();
                                send_row_description(&mut stream, &cols, &oids, &[])?;
                            } else {
                                write_msg(&mut stream, b'n', &[])?; // NoData
                            }
                        } else {
                            send_error(
                                &mut stream,
                                "26000",
                                &format!("prepared statement \"{name}\" does not exist"),
                            )?;
                            in_error_state = true;
                        }
                    }
                    b'P' => {
                        if let Some(portal) = portals.get_mut(&name) {
                            if !portal.executed {
                                cancel_flag.store(false, Ordering::SeqCst);
                                match exec_pg_sql(
                                    &db,
                                    &portal.bound_sql,
                                    PgSessionCtx {
                                        role: role_name.as_deref(),
                                        session_user,
                                        backend_pid,
                                        session_id: &session_guard.session_id,
                                        database_name: &database_name,
                                    },
                                    &mut session_params,
                                    &cancel_flag,
                                ) {
                                    Ok(PgExecOutcome::Rows {
                                        columns,
                                        col_oids,
                                        rows,
                                        command_tag,
                                    }) => {
                                        portal.executed = true;
                                        portal.returns_rows = true;
                                        portal.columns = columns;
                                        portal.col_oids = col_oids;
                                        portal.rows = rows;
                                        portal.command_tag = command_tag;
                                    }
                                    Ok(PgExecOutcome::Command(tag_str)) => {
                                        portal.executed = true;
                                        portal.returns_rows = false;
                                        portal.command_tag = tag_str;
                                    }
                                    Err((code, msg)) => {
                                        send_error(&mut stream, &code, &msg)?;
                                        in_error_state = true;
                                        continue;
                                    }
                                }
                            }
                            if portal.returns_rows {
                                send_row_description(
                                    &mut stream,
                                    &portal.columns,
                                    &portal.col_oids,
                                    &portal.result_formats,
                                )?;
                            } else {
                                write_msg(&mut stream, b'n', &[])?; // NoData
                            }
                        } else {
                            send_error(
                                &mut stream,
                                "34000",
                                &format!("portal \"{name}\" does not exist"),
                            )?;
                            in_error_state = true;
                        }
                    }
                    _ => {
                        send_error(&mut stream, "08P01", "invalid Describe target type")?;
                        in_error_state = true;
                    }
                }
            }
            b'E' => {
                // Execute: portal_name\0, u32 max_rows (0 = unlimited)
                let Some(zpos) = body.iter().position(|&b| b == 0) else {
                    send_error(&mut stream, "08P01", "malformed Execute message")?;
                    in_error_state = true;
                    continue;
                };
                if zpos + 5 > body.len() {
                    send_error(&mut stream, "08P01", "truncated Execute max_rows")?;
                    in_error_state = true;
                    continue;
                }
                let portal_name = String::from_utf8_lossy(&body[..zpos]).to_string();
                let max_rows =
                    u32::from_be_bytes(body[zpos + 1..zpos + 5].try_into().unwrap()) as usize;
                let Some(portal) = portals.get_mut(&portal_name) else {
                    send_error(
                        &mut stream,
                        "34000",
                        &format!("portal \"{portal_name}\" does not exist"),
                    )?;
                    in_error_state = true;
                    continue;
                };
                if !portal.executed {
                    cancel_flag.store(false, Ordering::SeqCst);
                    if portal.bound_sql.trim().is_empty() {
                        portal.executed = true;
                        write_msg(&mut stream, b'I', &[])?; // EmptyQueryResponse
                        continue;
                    }
                    match exec_pg_sql(
                        &db,
                        &portal.bound_sql,
                        PgSessionCtx {
                            role: role_name.as_deref(),
                            session_user,
                            backend_pid,
                            session_id: &session_guard.session_id,
                            database_name: &database_name,
                        },
                        &mut session_params,
                        &cancel_flag,
                    ) {
                        Ok(PgExecOutcome::Rows {
                            columns,
                            col_oids,
                            rows,
                            command_tag,
                        }) => {
                            portal.executed = true;
                            portal.returns_rows = true;
                            portal.columns = columns;
                            portal.col_oids = col_oids;
                            portal.rows = rows;
                            portal.command_tag = command_tag;
                        }
                        Ok(PgExecOutcome::Command(tag_str)) => {
                            portal.executed = true;
                            portal.returns_rows = false;
                            portal.command_tag = tag_str;
                        }
                        Err((code, msg)) => {
                            send_error(&mut stream, &code, &msg)?;
                            in_error_state = true;
                            continue;
                        }
                    }
                }
                if portal.returns_rows {
                    let end = if max_rows == 0 {
                        portal.rows.len()
                    } else {
                        portal.cursor_pos.saturating_add(max_rows).min(portal.rows.len())
                    };
                    let mut sent_in_batch = 0usize;
                    for row in &portal.rows[portal.cursor_pos..end] {
                        send_data_row(&mut stream, row, &portal.col_oids, &portal.result_formats)?;
                        sent_in_batch += 1;
                        if sent_in_batch.is_multiple_of(256) {
                            stream.flush()?;
                        }
                    }
                    portal.cursor_pos = end;
                    if max_rows > 0 && portal.cursor_pos < portal.rows.len() {
                        write_msg(&mut stream, b's', &[])?; // PortalSuspended
                    } else {
                        send_command_complete(&mut stream, &portal.command_tag)?;
                    }
                } else {
                    send_command_complete(&mut stream, &portal.command_tag)?;
                }
            }
            b'C' => {
                // Close: 'S' or 'P' + name\0
                if body.len() < 2 {
                    send_error(&mut stream, "08P01", "malformed Close message")?;
                    in_error_state = true;
                    continue;
                }
                let kind = body[0];
                let name = read_cstr(&body[1..]).unwrap_or_default();
                match kind {
                    b'S' => {
                        prepared_stmts.remove(&name);
                        write_msg(&mut stream, b'3', &[])?; // CloseComplete
                    }
                    b'P' => {
                        portals.remove(&name);
                        write_msg(&mut stream, b'3', &[])?; // CloseComplete
                    }
                    _ => {
                        send_error(&mut stream, "08P01", "invalid Close target type")?;
                        in_error_state = true;
                    }
                }
            }
            other => {
                send_error(
                    &mut stream,
                    "0A000",
                    &format!("unsupported PostgreSQL frontend message type '{}'", other as char),
                )?;
                in_error_state = true;
            }
        }
    }
    Ok(())
}

// ============================================================================
// RFC 5802 / RFC 7677 SASL SCRAM-SHA-256 Authentication
// ============================================================================

/// Returns `Ok(Some(verified_role))` on success, `Ok(None)` after sending `28P01` ErrorResponse on failure.
fn authenticate_scram_sha256(
    stream: &mut MaybeTlsStream,
    db: &TrajectDb,
    username: Option<&str>,
    deadline: Instant,
    shutdown: &AtomicBool,
) -> std::io::Result<Option<Option<String>>> {
    // 1. Send AuthenticationSASL (10) advertising SCRAM-SHA-256\0\0
    let mut mech_buf = Vec::new();
    mech_buf.extend_from_slice(&10u32.to_be_bytes());
    mech_buf.extend_from_slice(b"SCRAM-SHA-256\0\0");
    write_msg(stream, b'R', &mech_buf)?;
    stream.flush()?;

    // 2. Read SASLInitialResponse ('p')
    let mut tag = [0u8; 1];
    if read_exact_deadline(stream, &mut tag, deadline, shutdown).is_err() || tag[0] != b'p' {
        send_error(stream, "28P01", "SCRAM-SHA-256 SASLInitialResponse required")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let mut len_buf = [0u8; 4];
    read_exact_deadline(stream, &mut len_buf, deadline, shutdown)?;
    let plen = u32::from_be_bytes(len_buf) as usize;
    if !(8..=8192).contains(&plen) {
        send_error(stream, "28P01", "invalid SASLInitialResponse length")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let mut body = vec![0u8; plen - 4];
    read_exact_deadline(stream, &mut body, deadline, shutdown)?;
    let Some(zpos) = body.iter().position(|&b| b == 0) else {
        send_error(stream, "28P01", "malformed SASL mechanism")?;
        let _ = stream.flush();
        return Ok(None);
    };
    let mech = String::from_utf8_lossy(&body[..zpos]);
    if mech != "SCRAM-SHA-256" || zpos + 5 > body.len() {
        send_error(stream, "28P01", "unsupported SASL mechanism; use SCRAM-SHA-256")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let init_len = i32::from_be_bytes(body[zpos + 1..zpos + 5].try_into().unwrap());
    if init_len <= 0 || zpos + 5 + (init_len as usize) > body.len() {
        send_error(stream, "28P01", "missing SCRAM client-first-message")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let client_first = String::from_utf8_lossy(&body[zpos + 5..zpos + 5 + init_len as usize]).to_string();
    // Split GS2 header (`n,,` or `y,,`) from client-first-message-bare
    let parts: Vec<&str> = client_first.splitn(3, ',').collect();
    if parts.len() != 3 {
        send_error(stream, "28P01", "malformed SCRAM client-first-message")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let gs2_header = format!("{},{},", parts[0], parts[1]);
    let client_first_bare = parts[2];
    let mut client_nonce = String::new();
    for attr in client_first_bare.split(',') {
        if let Some(r) = attr.strip_prefix("r=") {
            client_nonce = r.to_string();
        }
    }
    if client_nonce.is_empty() {
        send_error(stream, "28P01", "missing SCRAM client nonce")?;
        let _ = stream.flush();
        return Ok(None);
    }

    // Resolve persisted role SCRAM verifier + in-memory admin API keys
    let (role_ver, admin_keys) = db.pg_scram_credentials(username);
    let (salt, iterations) = if let Some((ref v, _)) = role_ver {
        (v.salt.clone(), v.iterations)
    } else {
        let mut s = [0u8; 16];
        let _ = getrandom::getrandom(&mut s);
        (s.to_vec(), SCRAM_DEFAULT_ITERATIONS)
    };
    let mut snonce_raw = [0u8; 18];
    let _ = getrandom::getrandom(&mut snonce_raw);
    let combined_nonce = format!("{client_nonce}{}", base64_encode(&snonce_raw));
    let server_first = format!("r={combined_nonce},s={},i={iterations}", base64_encode(&salt));

    // 3. Send AuthenticationSASLContinue (11)
    let mut cont = Vec::with_capacity(4 + server_first.len());
    cont.extend_from_slice(&11u32.to_be_bytes());
    cont.extend_from_slice(server_first.as_bytes());
    write_msg(stream, b'R', &cont)?;
    stream.flush()?;

    // 4. Read SASLResponse ('p') containing client-final-message
    let mut tag2 = [0u8; 1];
    if read_exact_deadline(stream, &mut tag2, deadline, shutdown).is_err() || tag2[0] != b'p' {
        send_error(stream, "28P01", "SCRAM-SHA-256 SASLResponse required")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let mut len2_buf = [0u8; 4];
    read_exact_deadline(stream, &mut len2_buf, deadline, shutdown)?;
    let plen2 = u32::from_be_bytes(len2_buf) as usize;
    if !(4..=8192).contains(&plen2) {
        send_error(stream, "28P01", "invalid SCRAM SASLResponse length")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let mut body2 = vec![0u8; plen2 - 4];
    read_exact_deadline(stream, &mut body2, deadline, shutdown)?;
    let client_final = String::from_utf8_lossy(&body2).to_string();
    let Some((client_final_wo_proof, proof_b64)) = client_final.rsplit_once(",p=") else {
        send_error(stream, "28P01", "malformed SCRAM client-final-message")?;
        let _ = stream.flush();
        return Ok(None);
    };
    // Verify channel binding header and combined nonce match
    let expected_c = format!("c={}", base64_encode(gs2_header.as_bytes()));
    let expected_r = format!("r={combined_nonce}");
    let has_c = client_final_wo_proof.split(',').any(|p| p == expected_c);
    let has_r = client_final_wo_proof.split(',').any(|p| p == expected_r);
    if !has_c || !has_r {
        send_error(stream, "28P01", "SCRAM channel binding or nonce mismatch")?;
        let _ = stream.flush();
        return Ok(None);
    }
    let Ok(client_proof) = base64_decode(proof_b64) else {
        send_error(stream, "28P01", "invalid base64 SCRAM proof")?;
        let _ = stream.flush();
        return Ok(None);
    };
    let auth_message = format!("{client_first_bare},{server_first},{client_final_wo_proof}");

    // 5. Verify proof against matching role verifier OR any configured admin API key!
    let mut verified: Option<([u8; 32], Option<String>)> = None;
    if let Some((ref ver, ref rname)) = role_ver
        && let Some(server_sig) = ver.verify_client_proof(&auth_message, &client_proof)
    {
        verified = Some((server_sig, Some(rname.clone())));
    }
    // Only fall back to admin API keys for recognized superuser aliases (prevents unknown-user PBKDF2 flood amplification!)
    let is_admin_alias = matches!(
        username.unwrap_or("").to_ascii_lowercase().as_str(),
        "admin" | "postgres" | "trajectdb" | "root" | ""
    );
    if verified.is_none() && is_admin_alias {
        for ak in admin_keys.iter().take(4) {
            let v = ScramVerifier::from_password_with_salt(ak, &salt, iterations);
            if let Some(server_sig) = v.verify_client_proof(&auth_message, &client_proof) {
                verified = Some((server_sig, None));
                break;
            }
        }
    }

    let Some((server_sig, resolved_role)) = verified else {
        send_error(stream, "28P01", "password authentication failed")?;
        let _ = stream.flush();
        return Ok(None);
    };

    // 6. Send AuthenticationSASLFinal (12) with server verification signature `v=<base64>`
    let server_final = format!("v={}", base64_encode(&server_sig));
    let mut fin = Vec::with_capacity(4 + server_final.len());
    fin.extend_from_slice(&12u32.to_be_bytes());
    fin.extend_from_slice(server_final.as_bytes());
    write_msg(stream, b'R', &fin)?;
    Ok(Some(resolved_role))
}

// ============================================================================
// Extended Query Protocol Parsing & Safe Parameter Binding
// ============================================================================

fn read_cstr(buf: &[u8]) -> Option<String> {
    let z = buf.iter().position(|&b| b == 0)?;
    Some(String::from_utf8_lossy(&buf[..z]).to_string())
}

fn pg_session_sql_buffer_bytes(
    prepared_stmts: &HashMap<String, PreparedStmt>,
    portals: &HashMap<String, Portal>,
) -> usize {
    let stmt_bytes: usize = prepared_stmts
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.sql.len()))
        .fold(0usize, |acc, n| acc.saturating_add(n));
    let portal_bytes: usize = portals
        .iter()
        .map(|(k, v)| k.len().saturating_add(v.bound_sql.len()))
        .fold(0usize, |acc, n| acc.saturating_add(n));
    stmt_bytes.saturating_add(portal_bytes)
}

fn parse_ext_parse(
    body: &[u8],
) -> std::result::Result<(String, String, Vec<u32>), (String, String)> {
    let z1 = body
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| ("08P01".into(), "missing statement name in Parse".to_string()))?;
    let stmt_name = String::from_utf8_lossy(&body[..z1]).to_string();
    let rest = &body[z1 + 1..];
    let z2 = rest
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| ("08P01".into(), "missing SQL query in Parse".to_string()))?;
    let sql = String::from_utf8_lossy(&rest[..z2]).to_string();
    if sql.len() > MAX_PG_SESSION_SQL_BUFFER_BYTES {
        return Err((
            "54000".into(),
            "SQL query in Parse exceeds 8 MiB limit".into(),
        ));
    }
    let rest2 = &rest[z2 + 1..];
    if rest2.len() < 2 {
        return Err(("08P01".into(), "truncated param count in Parse".into()));
    }
    let n_params = u16::from_be_bytes(rest2[0..2].try_into().unwrap()) as usize;
    if n_params > MAX_PG_PARAMS {
        return Err((
            "54000".into(),
            format!("parameter count {n_params} exceeds limit {MAX_PG_PARAMS}"),
        ));
    }
    let Some(oids_bytes) = n_params.checked_mul(4).and_then(|n| n.checked_add(2)) else {
        return Err(("54000".into(), "parameter count overflow in Parse".into()));
    };
    if rest2.len() < oids_bytes {
        return Err(("08P01".into(), "truncated param OIDs in Parse".into()));
    }
    let _ = count_sql_placeholders(&sql)?;
    let mut oids = Vec::with_capacity(n_params);
    for i in 0..n_params {
        let off = 2 + i * 4;
        oids.push(u32::from_be_bytes(rest2[off..off + 4].try_into().unwrap()));
    }
    Ok((stmt_name, sql, oids))
}

fn parse_ext_bind(
    body: &[u8],
    prepared_stmts: &HashMap<String, PreparedStmt>,
) -> std::result::Result<(String, String, Vec<i16>), (String, String)> {
    let z1 = body
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| ("08P01".into(), "missing portal name in Bind".into()))?;
    let portal_name = String::from_utf8_lossy(&body[..z1]).to_string();
    let rest1 = &body[z1 + 1..];
    let z2 = rest1
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| ("08P01".into(), "missing statement name in Bind".into()))?;
    let stmt_name = String::from_utf8_lossy(&rest1[..z2]).to_string();
    let ps = prepared_stmts.get(&stmt_name).ok_or_else(|| {
        (
            "26000".into(),
            format!("prepared statement \"{stmt_name}\" does not exist"),
        )
    })?;
    let mut pos = z1 + 1 + z2 + 1;

    // Parameter format codes
    if pos + 2 > body.len() {
        return Err(("08P01".into(), "truncated param format count in Bind".into()));
    }
    let n_pfmt = u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap()) as usize;
    if n_pfmt > MAX_PG_PARAMS {
        return Err((
            "54000".into(),
            format!("parameter format count {n_pfmt} exceeds limit {MAX_PG_PARAMS}"),
        ));
    }
    pos += 2;
    if pos + n_pfmt * 2 > body.len() {
        return Err(("08P01".into(), "truncated param formats in Bind".into()));
    }
    let mut param_fmts = Vec::with_capacity(n_pfmt);
    for _ in 0..n_pfmt {
        param_fmts.push(i16::from_be_bytes(body[pos..pos + 2].try_into().unwrap()));
        pos += 2;
    }

    // Parameter values
    if pos + 2 > body.len() {
        return Err(("08P01".into(), "truncated param count in Bind".into()));
    }
    let n_params = u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap()) as usize;
    if n_params > MAX_PG_PARAMS {
        return Err((
            "54000".into(),
            format!("parameter count {n_params} exceeds limit {MAX_PG_PARAMS}"),
        ));
    }
    pos += 2;
    let mut bound_literals: Vec<String> = Vec::with_capacity(n_params);
    for idx in 0..n_params {
        if pos + 4 > body.len() {
            return Err(("08P01".into(), "truncated param len in Bind".into()));
        }
        let vlen = i32::from_be_bytes(body[pos..pos + 4].try_into().unwrap());
        pos += 4;
        if vlen < 0 {
            bound_literals.push("NULL".into());
            continue;
        }
        let ulen = vlen as usize;
        if pos + ulen > body.len() {
            return Err(("08P01".into(), "truncated param value in Bind".into()));
        }
        let raw = &body[pos..pos + ulen];
        pos += ulen;
        let fmt = if param_fmts.len() == 1 {
            param_fmts[0]
        } else {
            param_fmts.get(idx).copied().unwrap_or(0)
        };
        let oid = ps.param_oids.get(idx).copied().unwrap_or(0);
        bound_literals.push(decode_pg_param_to_sql_literal(raw, fmt, oid));
    }

    // Result column format codes
    if pos + 2 > body.len() {
        return Err(("08P01".into(), "truncated result format count in Bind".into()));
    }
    let n_rfmt = u16::from_be_bytes(body[pos..pos + 2].try_into().unwrap()) as usize;
    if n_rfmt > MAX_PG_PARAMS {
        return Err((
            "54000".into(),
            format!("result format count {n_rfmt} exceeds limit {MAX_PG_PARAMS}"),
        ));
    }
    pos += 2;
    if pos + n_rfmt * 2 > body.len() {
        return Err(("08P01".into(), "truncated result formats in Bind".into()));
    }
    let mut res_fmts = Vec::with_capacity(n_rfmt);
    for _ in 0..n_rfmt {
        res_fmts.push(i16::from_be_bytes(body[pos..pos + 2].try_into().unwrap()));
        pos += 2;
    }

    let bound_sql = substitute_pg_params(&ps.sql, &bound_literals)?;
    Ok((portal_name, bound_sql, res_fmts))
}

fn decode_pg_param_to_sql_literal(raw: &[u8], fmt: i16, oid: u32) -> String {
    if fmt == 1 {
        // Binary parameter decoding
        match oid {
            OID_BOOL if raw.len() == 1 => {
                return if raw[0] != 0 { "TRUE".into() } else { "FALSE".into() };
            }
            OID_INT2 if raw.len() == 2 => {
                return i16::from_be_bytes(raw.try_into().unwrap()).to_string();
            }
            OID_INT4 if raw.len() == 4 => {
                return i32::from_be_bytes(raw.try_into().unwrap()).to_string();
            }
            OID_INT8 if raw.len() == 8 => {
                return i64::from_be_bytes(raw.try_into().unwrap()).to_string();
            }
            OID_FLOAT4 if raw.len() == 4 => {
                let f = f32::from_be_bytes(raw.try_into().unwrap());
                return if f.is_finite() { format!("{f}") } else { "NULL".into() };
            }
            OID_FLOAT8 if raw.len() == 8 => {
                let f = f64::from_be_bytes(raw.try_into().unwrap());
                return if f.is_finite() { format!("{f}") } else { "NULL".into() };
            }
            _ => {}
        }
    }
    let s = String::from_utf8_lossy(raw);
    match oid {
        OID_INT2 | OID_INT4 | OID_INT8 => {
            if s.trim().parse::<i64>().is_ok() {
                return s.trim().to_string();
            }
        }
        OID_FLOAT4 | OID_FLOAT8 => {
            if s.trim().parse::<f64>().is_ok() {
                return s.trim().to_string();
            }
        }
        OID_BOOL => {
            let low = s.trim().to_ascii_lowercase();
            if matches!(low.as_str(), "t" | "true" | "1" | "on") {
                return "TRUE".into();
            }
            if matches!(low.as_str(), "f" | "false" | "0" | "off") {
                return "FALSE".into();
            }
        }
        _ => {}
    }
    format!("'{}'", s.replace('\0', "").replace('\'', "''"))
}

/// Detect a PostgreSQL dollar-quote delimiter `$tag$` at byte offset `i`, returning the full tag bytes.
fn match_dollar_quote_tag(bytes: &[u8], i: usize) -> Option<&[u8]> {
    if bytes.get(i) != Some(&b'$') {
        return None;
    }
    let mut j = i + 1;
    if j < bytes.len() && bytes[j] == b'$' {
        return Some(&bytes[i..=j]); // `$$`
    }
    if j >= bytes.len() || !(bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
        return None;
    }
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'$' {
        Some(&bytes[i..=j])
    } else {
        None
    }
}

fn push_pg_sql_bounded(
    out: &mut String,
    piece: &str,
) -> std::result::Result<(), (String, String)> {
    if out
        .len()
        .checked_add(piece.len())
        .is_none_or(|n| n > MAX_EXPANDED_SQL_BYTES)
    {
        return Err((
            "54000".into(),
            format!("expanded SQL query exceeds {MAX_EXPANDED_SQL_BYTES} byte limit"),
        ));
    }
    out.push_str(piece);
    Ok(())
}

/// Safely replace `$1`, `$2`, ... placeholders outside single/double/dollar-quoted strings & SQL comments!
/// UTF-8 safe, consistent with `standard_conforming_strings = on`, and bounded by `MAX_EXPANDED_SQL_BYTES`.
fn substitute_pg_params(
    sql: &str,
    params: &[String],
) -> std::result::Result<String, (String, String)> {
    if sql.len() > MAX_EXPANDED_SQL_BYTES {
        return Err((
            "54000".into(),
            format!("SQL query exceeds {MAX_EXPANDED_SQL_BYTES} byte limit"),
        ));
    }
    if params.is_empty() {
        let _ = count_sql_placeholders(sql)?;
        return Ok(sql.to_string());
    }
    let bytes = sql.as_bytes();
    let mut out = String::with_capacity(
        sql.len()
            .saturating_add(params.len().saturating_mul(8))
            .min(MAX_EXPANDED_SQL_BYTES),
    );
    let mut i = 0usize;
    while i < bytes.len() {
        // Line comment `-- ... \n`
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_pg_sql_bounded(&mut out, &sql[start..i])?;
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
            push_pg_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // PostgreSQL explicit escape string `E'...'` / `e'...'` (backslash escapes inside)
        if matches!(bytes[i], b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let start = i;
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        i += sql[i..].chars().next().unwrap().len_utf8();
                    }
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            push_pg_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // Single-quoted, double-quoted, or backtick-quoted literal (standard SQL: only doubled quote escapes!)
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
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            push_pg_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // Dollar-quoted literal `$tag$ ... $tag$`
        if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            let start = i;
            i += tag.len();
            let mut closed = false;
            while i + tag.len() <= bytes.len() {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = bytes.len();
            }
            push_pg_sql_bounded(&mut out, &sql[start..i])?;
            continue;
        }
        // Parameter placeholder `$N`
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let idx = sql[i + 1..j].parse::<usize>().map_err(|_| {
                (
                    "54000".into(),
                    format!(
                        "parameter index ${} exceeds limit {MAX_PG_PARAMS}",
                        &sql[i + 1..j]
                    ),
                )
            })?;
            if idx == 0 || idx > MAX_PG_PARAMS {
                return Err((
                    "54000".into(),
                    format!("parameter index ${idx} out of range (allowed: $1..=${MAX_PG_PARAMS})"),
                ));
            }
            if idx <= params.len() {
                push_pg_sql_bounded(&mut out, &params[idx - 1])?;
                i = j;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        push_pg_sql_bounded(&mut out, &sql[i..i + ch_len])?;
        i += ch_len;
    }
    Ok(out)
}

fn count_sql_placeholders(sql: &str) -> std::result::Result<usize, (String, String)> {
    let bytes = sql.as_bytes();
    let mut i = 0usize;
    let mut max_idx = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if matches!(bytes[i], b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        i += sql[i..].chars().next().unwrap().len_utf8();
                    }
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            continue;
        }
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let q = bytes[i];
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
                    i += sql[i..].chars().next().unwrap().len_utf8();
                }
            }
            continue;
        }
        if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            i += tag.len();
            let mut closed = false;
            while i + tag.len() <= bytes.len() {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = bytes.len();
            }
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            let mut j = i + 1;
            while j < bytes.len() && bytes[j].is_ascii_digit() {
                j += 1;
            }
            let idx = sql[i + 1..j].parse::<usize>().map_err(|_| {
                (
                    "54000".into(),
                    format!(
                        "parameter index ${} exceeds limit {MAX_PG_PARAMS}",
                        &sql[i + 1..j]
                    ),
                )
            })?;
            if idx == 0 || idx > MAX_PG_PARAMS {
                return Err((
                    "54000".into(),
                    format!("parameter index ${idx} out of range (allowed: $1..=${MAX_PG_PARAMS})"),
                ));
            }
            max_idx = max_idx.max(idx);
            i = j;
            continue;
        }
        i += sql[i..].chars().next().unwrap().len_utf8();
    }
    Ok(max_idx)
}

// ============================================================================
// SQL Execution, `pg_catalog`/`information_schema` Compatibility, & Command Tags
// ============================================================================

enum PgExecOutcome {
    Rows {
        columns: Vec<String>,
        col_oids: Vec<u32>,
        rows: Vec<Vec<JsonValue>>,
        command_tag: String,
    },
    Command(String),
}

struct PgSessionCtx<'a> {
    role: Option<&'a str>,
    session_user: &'a str,
    backend_pid: u32,
    session_id: &'a str,
    database_name: &'a str,
}

fn exec_pg_sql(
    db: &TrajectDb,
    sql: &str,
    ctx: PgSessionCtx<'_>,
    session_params: &mut HashMap<String, String>,
    cancel_flag: &Arc<AtomicBool>,
) -> std::result::Result<PgExecOutcome, (String, String)> {
    let trimmed = sql.trim().trim_end_matches(';').trim();
    if trimmed.is_empty() {
        return Ok(PgExecOutcome::Command("EMPTY".into()));
    }
    let upper = trimmed.to_ascii_uppercase();

    // 1. Generic `SET <param> = <val>` / `SET <param> TO <val>` / `SET TIME ZONE <val>` / `SET NAMES <val>`
    //    (NEVER bypass `SET ROLE` / `RESET ROLE` / `SET SESSION AUTHORIZATION`!)
    if upper.starts_with("SET ")
        && !upper.starts_with("SET ROLE")
        && !upper.starts_with("SET LOCAL ROLE")
        && !upper.starts_with("SET SESSION AUTHORIZATION")
    {
        let rest = trimmed[4..].trim();
        let rest = rest
            .strip_prefix("SESSION ")
            .or_else(|| rest.strip_prefix("session "))
            .or_else(|| rest.strip_prefix("LOCAL "))
            .or_else(|| rest.strip_prefix("local "))
            .unwrap_or(rest)
            .trim();
        let rest_up = rest.to_ascii_uppercase();
        if rest_up.starts_with("TIME ZONE ") {
            let v = rest["TIME ZONE ".len()..].trim().trim_matches('\'');
            let normalized = if v.eq_ignore_ascii_case("DEFAULT") || v.eq_ignore_ascii_case("LOCAL") {
                "UTC".to_string()
            } else {
                v.to_string()
            };
            session_params.insert("timezone".into(), normalized);
        } else if rest_up.starts_with("NAMES ") {
            let v = rest["NAMES ".len()..].trim().trim_matches('\'');
            session_params.insert("client_encoding".into(), v.to_string());
        } else if let Some((k, v)) = rest
            .split_once('=')
            .or_else(|| rest.split_once(" TO "))
            .or_else(|| rest.split_once(" to "))
            .or_else(|| rest.split_once(" To "))
        {
            let key = k.trim().trim_matches('"').to_ascii_lowercase();
            let raw_val = v.trim().trim_matches('\'');
            let val = if raw_val.eq_ignore_ascii_case("DEFAULT") {
                match key.as_str() {
                    "timezone" => "UTC".into(),
                    "extra_float_digits" => "1".into(),
                    "statement_timeout" | "lock_timeout" | "idle_in_transaction_session_timeout" => {
                        "0".into()
                    }
                    "search_path" => "public".into(),
                    "standard_conforming_strings" => "on".into(),
                    _ => String::new(),
                }
            } else {
                raw_val.to_string()
            };
            session_params.insert(key, val);
        }
        return Ok(PgExecOutcome::Command("SET".into()));
    }
    if upper == "DISCARD ALL" || upper == "RESET ALL" {
        return Ok(PgExecOutcome::Command("RESET".into()));
    }
    if upper.starts_with("DEALLOCATE") {
        return Ok(PgExecOutcome::Command("DEALLOCATE".into()));
    }

    // 2. `SHOW <param>` (used by Grafana, Superset, SQLAlchemy, DataGrip, JDBC, psycopg3, pgx)
    if let Some(param_raw) = upper.strip_prefix("SHOW ") {
        let p = param_raw.trim().trim_matches('"').to_ascii_lowercase();
        if p == "all" {
            let mut entries: Vec<(String, String)> = session_params
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            let rows: Vec<Vec<JsonValue>> = entries
                .into_iter()
                .map(|(k, v)| vec![JsonValue::String(k), JsonValue::String(v)])
                .collect();
            return Ok(PgExecOutcome::Rows {
                columns: vec!["name".into(), "setting".into()],
                col_oids: vec![OID_TEXT, OID_TEXT],
                rows,
                command_tag: "SHOW".into(),
            });
        }
        let is_traject_show = matches!(
            p.as_str(),
            "tables"
                | "lineage"
                | "views"
                | "materialized views"
                | "tiers"
                | "roles"
                | "policies"
                | "triggers"
                | "indexes"
                | "query_log"
        );
        if !is_traject_show {
            let val = session_params
                .get(&p)
                .cloned()
                .unwrap_or_else(|| match p.as_str() {
                    "server_version_num" => "150000".into(),
                    "server_version" => format!("15.0 (TrajectDB {})", env!("CARGO_PKG_VERSION")),
                    "standard_conforming_strings" => "on".into(),
                    "transaction_read_only" => "off".into(),
                    "extra_float_digits" => "1".into(),
                    "statement_timeout" => "0".into(),
                    _ => String::new(),
                });
            return Ok(PgExecOutcome::Rows {
                columns: vec![p],
                col_oids: vec![OID_TEXT],
                rows: vec![vec![JsonValue::String(val)]],
                command_tag: "SHOW".into(),
            });
        }
    }

    // 3. `pg_catalog`, `information_schema`, `SELECT version()`, `current_database()`, `current_user`, `current_setting(...)`
    if let Some(compat) = try_handle_pg_catalog_query(
        db,
        trimmed,
        &upper,
        &ctx,
        session_params,
    ) {
        return Ok(compat);
    }

    // 4. Execute against TrajectDB core engine with cooperative cancellation!
    let qr = db
        .query_with_cancel(trimmed, ctx.role, ctx.session_id, Some(cancel_flag.clone()))
        .map_err(|e| {
            let msg = e.to_string();
            let code = if msg.contains("cancelled") {
                "57014".to_string() // query_canceled
            } else if msg.contains("permission denied") {
                "42501".to_string() // insufficient_privilege
            } else if msg.contains("memory budget") || msg.contains("deadline") {
                "53200".to_string() // out_of_memory / timeout
            } else {
                "42000".to_string()
            };
            (code, msg)
        })?;

    let returns_rows = stmt_returns_rows(trimmed) && !qr.columns.is_empty();
    let tag = compute_command_tag(trimmed, &qr);
    if returns_rows {
        let col_oids = infer_result_column_oids(&qr.columns, &qr.rows);
        Ok(PgExecOutcome::Rows {
            columns: qr.columns,
            col_oids,
            rows: qr.rows,
            command_tag: tag,
        })
    } else {
        Ok(PgExecOutcome::Command(tag))
    }
}

type BuiltInCatalogTable = (&'static str, Vec<(&'static str, &'static str, u32)>);

fn built_in_catalog_tables() -> Vec<BuiltInCatalogTable> {
    vec![
        (
            "spans",
            vec![
                ("trace_id", "text", OID_TEXT),
                ("span_id", "text", OID_TEXT),
                ("parent_span_id", "text", OID_TEXT),
                ("kind", "text", OID_TEXT),
                ("name", "text", OID_TEXT),
                ("user_id", "text", OID_TEXT),
                ("conversation_id", "text", OID_TEXT),
                ("session_id", "text", OID_TEXT),
                ("project_id", "text", OID_TEXT),
                ("org_id", "text", OID_TEXT),
                ("workspace_id", "text", OID_TEXT),
                ("environment", "text", OID_TEXT),
                ("model", "text", OID_TEXT),
                ("provider", "text", OID_TEXT),
                ("agent_name", "text", OID_TEXT),
                ("tool_name", "text", OID_TEXT),
                ("experiment_id", "text", OID_TEXT),
                ("status", "text", OID_TEXT),
                ("start_ns", "bigint", OID_INT8),
                ("end_ns", "bigint", OID_INT8),
                ("duration_ns", "bigint", OID_INT8),
                ("duration_ms", "double precision", OID_FLOAT8),
                ("ttft_ms", "double precision", OID_FLOAT8),
                ("input_tokens", "bigint", OID_INT8),
                ("output_tokens", "bigint", OID_INT8),
                ("total_tokens", "bigint", OID_INT8),
                ("cost_usd", "double precision", OID_FLOAT8),
                ("output_text", "text", OID_TEXT),
                ("attributes", "jsonb", OID_JSONB),
            ],
        ),
        (
            "traces",
            vec![
                ("trace_id", "text", OID_TEXT),
                ("user_id", "text", OID_TEXT),
                ("conversation_id", "text", OID_TEXT),
                ("agent_name", "text", OID_TEXT),
                ("experiment_id", "text", OID_TEXT),
                ("span_count", "bigint", OID_INT8),
                ("duration_ms", "double precision", OID_FLOAT8),
                ("total_tokens", "bigint", OID_INT8),
                ("cost_usd", "double precision", OID_FLOAT8),
                ("error_count", "bigint", OID_INT8),
                ("status", "text", OID_TEXT),
            ],
        ),
        (
            "conversations",
            vec![
                ("conversation_id", "text", OID_TEXT),
                ("user_id", "text", OID_TEXT),
                ("trace_count", "bigint", OID_INT8),
                ("span_count", "bigint", OID_INT8),
                ("duration_ms", "double precision", OID_FLOAT8),
                ("total_tokens", "bigint", OID_INT8),
                ("cost_usd", "double precision", OID_FLOAT8),
                ("avg_score", "double precision", OID_FLOAT8),
            ],
        ),
        (
            "users",
            vec![
                ("user_id", "text", OID_TEXT),
                ("conversation_count", "bigint", OID_INT8),
                ("trace_count", "bigint", OID_INT8),
                ("span_count", "bigint", OID_INT8),
                ("total_tokens", "bigint", OID_INT8),
                ("total_cost_usd", "double precision", OID_FLOAT8),
                ("pass_rate", "double precision", OID_FLOAT8),
                ("avg_score", "double precision", OID_FLOAT8),
            ],
        ),
        (
            "scores",
            vec![
                ("score_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("span_id", "text", OID_TEXT),
                ("name", "text", OID_TEXT),
                ("value_num", "double precision", OID_FLOAT8),
                ("value_bool", "boolean", OID_BOOL),
                ("pass", "boolean", OID_BOOL),
                ("source", "text", OID_TEXT),
                ("experiment_id", "text", OID_TEXT),
                ("rationale", "text", OID_TEXT),
            ],
        ),
        (
            "sensor_frames",
            vec![
                ("frame_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("embodiment_id", "text", OID_TEXT),
                ("timestamp_ns", "bigint", OID_INT8),
                ("joint_positions", "jsonb", OID_JSONB),
                ("pose_se3", "jsonb", OID_JSONB),
            ],
        ),
        (
            "memories",
            vec![
                ("memory_id", "text", OID_TEXT),
                ("tier", "text", OID_TEXT),
                ("user_id", "text", OID_TEXT),
                ("agent_name", "text", OID_TEXT),
                ("confidence", "double precision", OID_FLOAT8),
                ("content", "text", OID_TEXT),
                ("created_ns", "bigint", OID_INT8),
            ],
        ),
        (
            "experiments",
            vec![
                ("experiment_id", "text", OID_TEXT),
                ("name", "text", OID_TEXT),
                ("model", "text", OID_TEXT),
                ("dataset_name", "text", OID_TEXT),
                ("created_ns", "bigint", OID_INT8),
            ],
        ),
        (
            "voice_sessions",
            vec![
                ("session_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("user_id", "text", OID_TEXT),
                ("turn_count", "bigint", OID_INT8),
                ("avg_e2e_ms", "double precision", OID_FLOAT8),
                ("barge_in_count", "bigint", OID_INT8),
            ],
        ),
        (
            "voice_turns",
            vec![
                ("turn_id", "text", OID_TEXT),
                ("session_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("speaker", "text", OID_TEXT),
                ("transcript", "text", OID_TEXT),
                ("e2e_latency_ms", "double precision", OID_FLOAT8),
            ],
        ),
        (
            "media_tracks",
            vec![
                ("track_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("modality", "text", OID_TEXT),
                ("codec", "text", OID_TEXT),
                ("sample_rate_hz", "bigint", OID_INT8),
            ],
        ),
        (
            "datasets",
            vec![
                ("name", "text", OID_TEXT),
                ("version", "bigint", OID_INT8),
                ("item_count", "bigint", OID_INT8),
            ],
        ),
        (
            "rl_signals",
            vec![
                ("signal_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("policy_version", "bigint", OID_INT8),
                ("reward", "double precision", OID_FLOAT8),
                ("kl_divergence", "double precision", OID_FLOAT8),
            ],
        ),
        (
            "generations",
            vec![
                ("generation_id", "text", OID_TEXT),
                ("policy_version", "bigint", OID_INT8),
                ("mean_reward", "double precision", OID_FLOAT8),
                ("pass_at_1", "double precision", OID_FLOAT8),
            ],
        ),
        (
            "plans",
            vec![
                ("plan_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("goal", "text", OID_TEXT),
                ("status", "text", OID_TEXT),
            ],
        ),
        (
            "media_assets",
            vec![
                ("asset_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("modality", "text", OID_TEXT),
                ("mime_type", "text", OID_TEXT),
                ("byte_len", "bigint", OID_INT8),
            ],
        ),
        (
            "computer_actions",
            vec![
                ("action_id", "text", OID_TEXT),
                ("trace_id", "text", OID_TEXT),
                ("action_type", "text", OID_TEXT),
                ("timestamp_ns", "bigint", OID_INT8),
            ],
        ),
    ]
}

fn pg_udt_name(dtype: &str) -> &'static str {
    match dtype.to_ascii_lowercase().as_str() {
        "bigint" | "int8" | "integer" | "int" => "int8",
        "double precision" | "float8" | "float" | "real" => "float8",
        "boolean" | "bool" => "bool",
        "jsonb" | "json" => "jsonb",
        _ => "text",
    }
}

const MAX_PG_LIKE_PATTERN_CHARS: usize = 1024;
const MAX_PG_LIKE_VALUE_CHARS: usize = 4096;

enum PgRoleTableFilter {
    All,
    None,
    Restricted(std::collections::HashSet<String>),
}

impl PgRoleTableFilter {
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
            // Fail-closed if role is missing or role store errors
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

struct PgCatalogAccess {
    role_filter: PgRoleTableFilter,
    role_name: Option<String>,
    is_admin: bool,
    tenant_values: Vec<String>,
    deny_all: bool,
}

impl PgCatalogAccess {
    fn resolve(db: &TrajectDb, role: Option<&str>) -> Self {
        let role_filter = PgRoleTableFilter::resolve(db, role);
        let Some(rn) = role else {
            return Self {
                role_filter,
                role_name: None,
                is_admin: true,
                tenant_values: Vec::new(),
                deny_all: false,
            };
        };
        let Ok(guard) = db.inner.read() else {
            return Self {
                role_filter: PgRoleTableFilter::None,
                role_name: Some(rn.to_string()),
                is_admin: false,
                tenant_values: Vec::new(),
                deny_all: true,
            };
        };
        let Ok(Some(rdef)) = guard.eval_lsm.get_role(rn) else {
            return Self {
                role_filter: PgRoleTableFilter::None,
                role_name: Some(rn.to_string()),
                is_admin: false,
                tenant_values: Vec::new(),
                deny_all: true,
            };
        };
        let is_admin = rdef.is_superuser || rdef.can_admin;
        let mut tenant_values = Vec::new();
        if !is_admin
            && let Ok(policies) = guard.eval_lsm.all_policies()
        {
            for p in policies {
                if p.role_name.eq_ignore_ascii_case(rn) {
                    let col = p.filter_column.trim().to_ascii_lowercase();
                    if matches!(
                        col.as_str(),
                        "project_id" | "tenant_id" | "org_id" | "workspace_id"
                    ) && !p.filter_value.trim().is_empty()
                        && !tenant_values
                            .iter()
                            .any(|v: &String| v.eq_ignore_ascii_case(p.filter_value.trim()))
                    {
                        tenant_values.push(p.filter_value.trim().to_string());
                    }
                }
            }
        }
        Self {
            role_filter,
            role_name: Some(rdef.role_name),
            is_admin,
            tenant_values,
            deny_all: false,
        }
    }

    fn allows_table(&self, table_name: &str) -> bool {
        !self.deny_all && self.role_filter.allows(table_name)
    }

    fn pick_tenant<'a>(&'a self, owner_tenant: Option<&str>) -> Option<&'a str> {
        if let Some(ot) = owner_tenant
            && let Some(hit) = self
                .tenant_values
                .iter()
                .find(|v| v.eq_ignore_ascii_case(ot))
        {
            return Some(hit.as_str());
        }
        self.tenant_values.first().map(String::as_str)
    }

    fn can_see_custom_table(
        &self,
        schema: &crate::storage::custom_tables::CustomTableSchema,
    ) -> bool {
        if !self.allows_table(&schema.name) {
            return false;
        }
        if self.is_admin {
            return true;
        }
        if schema.owner_role.is_some() || schema.tenant_scope.is_some() {
            let caller_tenant = self.pick_tenant(schema.tenant_scope.as_deref());
            schema
                .check_owner_access(self.role_name.as_deref(), self.is_admin, caller_tenant)
                .is_ok()
        } else {
            true
        }
    }

    fn can_see_mv(&self, mv: &crate::storage::materialized_views::MaterializedViewDef) -> bool {
        if !self.allows_table(&mv.name) {
            return false;
        }
        if self.is_admin {
            return true;
        }
        if mv.owner_role.is_some() || mv.tenant_scope.is_some() {
            let caller_tenant = self.pick_tenant(mv.tenant_scope.as_deref());
            mv.check_owner_access(self.role_name.as_deref(), self.is_admin, caller_tenant)
                .is_ok()
        } else {
            true
        }
    }
}

/// Bounded 1D rolling DP SQL `LIKE`/`ILIKE` matcher (O(|pat|) memory, <= 2 KiB; zero OOM DoS).
fn pg_like_match(val: &str, pat: &str, case_insensitive: bool) -> bool {
    if pat.chars().count() > MAX_PG_LIKE_PATTERN_CHARS
        || val.chars().count() > MAX_PG_LIKE_VALUE_CHARS
    {
        return false;
    }
    let v: Vec<char> = if case_insensitive {
        val.to_ascii_lowercase().chars().collect()
    } else {
        val.chars().collect()
    };
    let p: Vec<char> = if case_insensitive {
        pat.to_ascii_lowercase().chars().collect()
    } else {
        pat.chars().collect()
    };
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

/// Extract table identifiers referenced specifically in `FROM` / `JOIN` clauses (ignoring
/// single-quoted literals, dollar-quoted strings, and SQL comments so queries like
/// `WHERE output_text = 'pg_class'` are NEVER hijacked by catalog handlers).
fn extract_from_join_tables(sql: &str) -> Vec<String> {
    let bytes = sql.as_bytes();
    let mut tokens: Vec<(String, bool)> = Vec::new(); // (token_text, is_quoted_or_ident)
    let mut i = 0usize;
    while i < bytes.len() {
        // Whitespace
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        // Line comment `-- ...`
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        // Block comment `/* ... */`
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        // Escape string `E'...'`
        if matches!(bytes[i], b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 2;
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            tokens.push(("__LIT__".into(), false));
            continue;
        }
        // Single-quoted string literal
        if bytes[i] == b'\'' {
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += 1;
                }
            }
            tokens.push(("__LIT__".into(), false));
            continue;
        }
        // Dollar-quoted literal
        if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            i += tag.len();
            let mut closed = false;
            while i + tag.len() <= bytes.len() {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = bytes.len();
            }
            tokens.push(("__LIT__".into(), false));
            continue;
        }
        // Double-quoted identifier `"foo"` (possibly followed by `."bar"`)
        if bytes[i] == b'"' {
            let mut ident = String::new();
            i += 1;
            while i < bytes.len() {
                if bytes[i] == b'"' {
                    if bytes.get(i + 1) == Some(&b'"') {
                        ident.push('"');
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    let ch = sql[i..].chars().next().unwrap();
                    ident.push(ch);
                    i += ch.len_utf8();
                }
            }
            tokens.push((ident, true));
            continue;
        }
        // Punctuation tokens
        if matches!(bytes[i], b',' | b'(' | b')' | b';' | b'.') {
            tokens.push(((bytes[i] as char).to_string(), false));
            i += 1;
            continue;
        }
        // Unquoted word / identifier
        if bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            tokens.push((sql[start..i].to_string(), false));
            continue;
        }
        let ch = sql[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }

    // Recombine `schema . table` triples into `schema.table`
    let mut merged: Vec<(String, bool)> = Vec::with_capacity(tokens.len());
    let mut idx = 0usize;
    while idx < tokens.len() {
        if idx + 2 < tokens.len() && tokens[idx + 1].0 == "." {
            let mut combined = tokens[idx].0.clone();
            let mut is_q = tokens[idx].1;
            while idx + 2 < tokens.len() && tokens[idx + 1].0 == "." {
                combined.push('.');
                combined.push_str(&tokens[idx + 2].0);
                is_q |= tokens[idx + 2].1;
                idx += 2;
            }
            merged.push((combined, is_q));
            idx += 1;
        } else {
            merged.push(tokens[idx].clone());
            idx += 1;
        }
    }

    let is_clause_stop = |tok: &str| -> bool {
        matches!(
            tok.to_ascii_uppercase().as_str(),
            "WHERE"
                | "GROUP"
                | "ORDER"
                | "HAVING"
                | "LIMIT"
                | "OFFSET"
                | "UNION"
                | "INTERSECT"
                | "EXCEPT"
                | "JOIN"
                | "INNER"
                | "LEFT"
                | "RIGHT"
                | "FULL"
                | "CROSS"
                | "NATURAL"
                | "ON"
                | "USING"
                | "FETCH"
                | "FOR"
                | "WINDOW"
                | ";"
                | ")"
        )
    };

    let mut tables = Vec::new();
    let mut k = 0usize;
    while k < merged.len() {
        let up = merged[k].0.to_ascii_uppercase();
        if !merged[k].1 && (up == "FROM" || up == "JOIN") {
            k += 1;
            loop {
                // Skip optional `ONLY`
                if k < merged.len() && !merged[k].1 && merged[k].0.eq_ignore_ascii_case("ONLY") {
                    k += 1;
                }
                if k >= merged.len() {
                    break;
                }
                let tok = &merged[k].0;
                if tok == "(" || tok == "__LIT__" || is_clause_stop(tok) {
                    break;
                }
                tables.push(tok.to_ascii_lowercase());
                k += 1;
                // Skip optional `[AS] alias`
                if k < merged.len() && !merged[k].1 && merged[k].0.eq_ignore_ascii_case("AS") {
                    k += 2;
                } else if k < merged.len()
                    && merged[k].0 != ","
                    && merged[k].0 != "("
                    && !is_clause_stop(&merged[k].0)
                {
                    k += 1;
                }
                // Comma-separated FROM list (`FROM pg_class c, pg_namespace n`)
                if up == "FROM" && k < merged.len() && merged[k].0 == "," {
                    k += 1;
                    continue;
                }
                break;
            }
        } else {
            k += 1;
        }
    }
    tables
}

/// Find the byte offset of the first top-level (unquoted, depth-0) SQL keyword (e.g. `FROM`, `WHERE`).
fn find_top_level_sql_keyword(sql: &str, keyword: &str) -> Option<usize> {
    let bytes = sql.as_bytes();
    let kw_len = keyword.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        if bytes[i] == b'\'' || bytes[i] == b'"' {
            let q = bytes[i];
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
                    i += 1;
                }
            }
            continue;
        }
        if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            i += tag.len();
            let mut closed = false;
            while i + tag.len() <= bytes.len() {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = bytes.len();
            }
            continue;
        }
        if bytes[i] == b'(' {
            depth += 1;
            i += 1;
            continue;
        }
        if bytes[i] == b')' {
            depth = depth.saturating_sub(1);
            i += 1;
            continue;
        }
        if depth == 0 && i + kw_len <= bytes.len() {
            let prev_ok =
                i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_');
            let next_ok = i + kw_len == bytes.len()
                || !(bytes[i + kw_len].is_ascii_alphanumeric() || bytes[i + kw_len] == b'_');
            if prev_ok
                && next_ok
                && sql
                    .get(i..i + kw_len)
                    .is_some_and(|s| s.eq_ignore_ascii_case(keyword))
            {
                return Some(i);
            }
        }
        let ch = sql[i..].chars().next().unwrap();
        i += ch.len_utf8();
    }
    None
}

fn split_top_level_commas(s: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut depth = 0usize;
    let mut in_sq = false;
    let mut in_dq = false;
    for ch in s.chars() {
        match ch {
            '\'' if !in_dq => {
                in_sq = !in_sq;
                cur.push(ch);
            }
            '"' if !in_sq => {
                in_dq = !in_dq;
                cur.push(ch);
            }
            '(' if !in_sq && !in_dq => {
                depth += 1;
                cur.push(ch);
            }
            ')' if !in_sq && !in_dq => {
                depth = depth.saturating_sub(1);
                cur.push(ch);
            }
            ',' if depth == 0 && !in_sq && !in_dq => {
                out.push(std::mem::take(&mut cur).trim().to_string());
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur.trim().to_string());
    }
    out
}

fn strip_outer_parens(mut s: &str) -> &str {
    loop {
        let t = s.trim();
        if t.starts_with('(') && t.ends_with(')') {
            let mut depth = 0i32;
            let mut wraps_all = true;
            for (idx, ch) in t.char_indices() {
                if ch == '(' {
                    depth += 1;
                } else if ch == ')' {
                    depth -= 1;
                    if depth == 0 && idx < t.len() - 1 {
                        wraps_all = false;
                        break;
                    }
                }
            }
            if wraps_all {
                s = &t[1..t.len() - 1];
                continue;
            }
        }
        return t;
    }
}

fn normalize_catalog_ident(raw: &str) -> String {
    let t = raw.trim().trim_matches('"');
    let last = t.rsplit('.').next().unwrap_or(t);
    last.trim().trim_matches('"').to_ascii_lowercase()
}

fn parse_sql_string_list(raw: &str) -> Vec<String> {
    let inner = strip_outer_parens(raw);
    split_top_level_commas(inner)
        .into_iter()
        .map(|s| s.trim().trim_matches('\'').to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn split_where_and_clauses(where_str: &str) -> Vec<String> {
    let bytes = where_str.as_bytes();
    let up = where_str.to_ascii_uppercase();
    let up_b = up.as_bytes();
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut depth = 0usize;
    let mut in_sq = false;
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\'' {
            in_sq = !in_sq;
            i += 1;
            continue;
        }
        if !in_sq {
            if bytes[i] == b'(' {
                depth += 1;
            } else if bytes[i] == b')' {
                depth = depth.saturating_sub(1);
            } else if depth == 0
                && i + 5 <= up_b.len()
                && &up_b[i..i + 5] == b" AND "
            {
                parts.push(where_str[start..i].trim().to_string());
                start = i + 5;
                i += 5;
                continue;
            }
        }
        i += 1;
    }
    if start < where_str.len() {
        parts.push(where_str[start..].trim().to_string());
    }
    parts
}

fn catalog_row_matches_predicate(
    columns: &[String],
    row: &[JsonValue],
    clause_raw: &str,
) -> bool {
    let clause = strip_outer_parens(clause_raw);
    let up = clause.to_ascii_uppercase();

    // `col NOT IN (...)`
    if let Some(pos) = up.find(" NOT IN ") {
        let col = normalize_catalog_ident(&clause[..pos]);
        let vals = parse_sql_string_list(&clause[pos + 8..]);
        if let Some(ci) = columns.iter().position(|c| c.eq_ignore_ascii_case(&col)) {
            let cell = format_text_cell(&row[ci]);
            return !vals.iter().any(|v| v == &cell);
        }
        return true;
    }
    // `col IN (...)`
    if let Some(pos) = up.find(" IN ") {
        let col = normalize_catalog_ident(&clause[..pos]);
        let vals = parse_sql_string_list(&clause[pos + 4..]);
        if let Some(ci) = columns.iter().position(|c| c.eq_ignore_ascii_case(&col)) {
            let cell = format_text_cell(&row[ci]);
            return vals.iter().any(|v| v == &cell);
        }
        return true;
    }
    // `col ILIKE '...'`
    if let Some(pos) = up.find(" ILIKE ") {
        let col = normalize_catalog_ident(&clause[..pos]);
        let pat = clause[pos + 7..].trim().trim_matches('\'');
        if let Some(ci) = columns.iter().position(|c| c.eq_ignore_ascii_case(&col)) {
            let cell = format_text_cell(&row[ci]);
            return pg_like_match(&cell, pat, true);
        }
        return true;
    }
    // `col LIKE '...'`
    if let Some(pos) = up.find(" LIKE ") {
        let col = normalize_catalog_ident(&clause[..pos]);
        let pat = clause[pos + 6..].trim().trim_matches('\'');
        if let Some(ci) = columns.iter().position(|c| c.eq_ignore_ascii_case(&col)) {
            let cell = format_text_cell(&row[ci]);
            return pg_like_match(&cell, pat, false);
        }
        return true;
    }
    // `col != '...'` or `col <> '...'`
    if let Some((lhs, rhs)) = clause.split_once("!=").or_else(|| clause.split_once("<>")) {
        let col = normalize_catalog_ident(lhs);
        let target = rhs.trim().trim_matches('\'');
        if let Some(ci) = columns.iter().position(|c| c.eq_ignore_ascii_case(&col)) {
            let cell = format_text_cell(&row[ci]);
            return cell != target;
        }
        return true;
    }
    // `col = '...'`
    if let Some((lhs, rhs)) = clause.split_once('=') {
        let col = normalize_catalog_ident(lhs);
        let rhs_trim = rhs.trim();
        // Skip join predicates like `c.relnamespace = n.oid` (non-literal RHS)
        if !rhs_trim.starts_with('\'') && rhs_trim.parse::<i64>().is_err() && !rhs_trim.eq_ignore_ascii_case("true") && !rhs_trim.eq_ignore_ascii_case("false") {
            return true;
        }
        let target = rhs_trim.trim_matches('\'');
        if let Some(ci) = columns.iter().position(|c| c.eq_ignore_ascii_case(&col)) {
            let cell = format_text_cell(&row[ci]);
            return cell == target
                || (target.eq_ignore_ascii_case("true") && cell == "t")
                || (target.eq_ignore_ascii_case("false") && cell == "f");
        }
        return true;
    }
    true
}

fn filter_and_project_catalog(
    trimmed: &str,
    _upper: &str,
    columns: Vec<String>,
    col_oids: Vec<u32>,
    mut rows: Vec<Vec<JsonValue>>,
) -> PgExecOutcome {
    // 1. Apply simple `WHERE` filters using top-level unquoted keyword search (critical for
    //    `WHERE table_name = 'spans'`, `WHERE table_schema = 'public'`, etc.!)
    if let Some(wpos) = find_top_level_sql_keyword(trimmed, "WHERE")
        && let Some(after_where) = trimmed.get(wpos + 5..)
    {
        let after_where = after_where.trim_start();
        let end = ["ORDER", "GROUP", "LIMIT"]
            .iter()
            .filter_map(|kw| find_top_level_sql_keyword(after_where, kw))
            .min()
            .unwrap_or(after_where.len());
        let where_clause = after_where.get(..end).unwrap_or(after_where).trim();
        let clauses = split_where_and_clauses(where_clause);
        rows.retain(|r| {
            clauses
                .iter()
                .all(|cl| catalog_row_matches_predicate(&columns, r, cl))
        });
    }

    // 2. Apply explicit `SELECT col1, col2` projection when requested and all columns match
    //    (strictly guards `from_pos >= 7` and UTF-8 char boundaries — zero slice panics!)
    if let Some(from_pos) = find_top_level_sql_keyword(trimmed, "FROM")
        && from_pos >= 7
        && let Some(sel_raw) = trimmed.get(7..from_pos)
    {
        let sel_part = sel_raw.trim();
        let sel_clean = if sel_part
            .get(..9)
            .is_some_and(|p| p.eq_ignore_ascii_case("DISTINCT "))
        {
            sel_part.get(9..).unwrap_or("").trim()
        } else {
            sel_part
        };
        if sel_clean != "*" && !sel_clean.ends_with(".*") {
            let items = split_top_level_commas(sel_clean);
            let mut proj_indices: Vec<(usize, String)> = Vec::new();
            let mut all_matched = !items.is_empty();
            for item in &items {
                let (expr_raw, alias_opt) = if let Some(ap) = item.to_ascii_uppercase().rfind(" AS ")
                    && item.is_char_boundary(ap)
                    && item.is_char_boundary(ap + 4)
                {
                    (
                        item[..ap].trim(),
                        Some(item[ap + 4..].trim().trim_matches('"').to_string()),
                    )
                } else {
                    (item.as_str(), None)
                };
                let cname = normalize_catalog_ident(expr_raw);
                if let Some(idx) = columns.iter().position(|c| c.eq_ignore_ascii_case(&cname)) {
                    let out_name = alias_opt.unwrap_or_else(|| columns[idx].clone());
                    proj_indices.push((idx, out_name));
                } else {
                    all_matched = false;
                    break;
                }
            }
            if all_matched {
                let out_cols: Vec<String> = proj_indices.iter().map(|(_, n)| n.clone()).collect();
                let out_oids: Vec<u32> = proj_indices.iter().map(|(i, _)| col_oids[*i]).collect();
                let out_rows: Vec<Vec<JsonValue>> = rows
                    .into_iter()
                    .map(|r| proj_indices.iter().map(|(i, _)| r[*i].clone()).collect())
                    .collect();
                let n = out_rows.len();
                return PgExecOutcome::Rows {
                    columns: out_cols,
                    col_oids: out_oids,
                    rows: out_rows,
                    command_tag: format!("SELECT {n}"),
                };
            }
        }
    }

    let n = rows.len();
    PgExecOutcome::Rows {
        columns,
        col_oids,
        rows,
        command_tag: format!("SELECT {n}"),
    }
}

fn eval_pg_scalar_probe_expr(
    raw_expr: &str,
    database_name: &str,
    session_user: &str,
    backend_pid: u32,
    session_params: &HashMap<String, String>,
) -> Option<(String, u32, JsonValue)> {
    let (expr_part, alias_opt) = if let Some(ap) = raw_expr.to_ascii_uppercase().rfind(" AS ") {
        (
            raw_expr[..ap].trim(),
            Some(raw_expr[ap + 4..].trim().trim_matches('"').to_string()),
        )
    } else {
        (raw_expr.trim(), None)
    };
    let expr_up = expr_part.to_ascii_uppercase();

    if expr_up == "VERSION()" || expr_up == "PG_CATALOG.VERSION()" {
        return Some((
            alias_opt.unwrap_or_else(|| "version".into()),
            OID_TEXT,
            JsonValue::String(format!(
                "PostgreSQL 15.0 (TrajectDB {} AI Telemetry & RL Engine)",
                env!("CARGO_PKG_VERSION")
            )),
        ));
    }
    if expr_up == "CURRENT_DATABASE()" || expr_up == "PG_CATALOG.CURRENT_DATABASE()" {
        return Some((
            alias_opt.unwrap_or_else(|| "current_database".into()),
            OID_TEXT,
            JsonValue::String(database_name.to_string()),
        ));
    }
    if expr_up == "CURRENT_SCHEMA()"
        || expr_up == "CURRENT_SCHEMA"
        || expr_up == "PG_CATALOG.CURRENT_SCHEMA()"
    {
        return Some((
            alias_opt.unwrap_or_else(|| "current_schema".into()),
            OID_TEXT,
            JsonValue::String("public".into()),
        ));
    }
    if expr_up.starts_with("CURRENT_SCHEMAS(") || expr_up.starts_with("PG_CATALOG.CURRENT_SCHEMAS(") {
        return Some((
            alias_opt.unwrap_or_else(|| "current_schemas".into()),
            OID_TEXT,
            JsonValue::String("{public}".into()),
        ));
    }
    if matches!(
        expr_up.as_str(),
        "CURRENT_USER" | "CURRENT_USER()" | "USER" | "SESSION_USER"
    ) {
        let default_col = if expr_up == "SESSION_USER" {
            "session_user"
        } else {
            "current_user"
        };
        return Some((
            alias_opt.unwrap_or_else(|| default_col.into()),
            OID_TEXT,
            JsonValue::String(session_user.to_string()),
        ));
    }
    if expr_up == "PG_BACKEND_PID()" {
        return Some((
            alias_opt.unwrap_or_else(|| "pg_backend_pid".into()),
            OID_INT4,
            JsonValue::Int(backend_pid as i64),
        ));
    }
    if let Some(pos) = expr_up.find("CURRENT_SETTING(") {
        let tail = &expr_part[pos + "CURRENT_SETTING(".len()..];
        let arg_section = tail.split(')').next().unwrap_or("");
        let first_arg = arg_section.split(',').next().unwrap_or(arg_section);
        let key = first_arg
            .trim()
            .trim_matches('\'')
            .to_ascii_lowercase();
        let val = session_params
            .get(&key)
            .cloned()
            .unwrap_or_else(|| match key.as_str() {
                "server_version_num" => "150000".into(),
                "server_version" => format!("15.0 (TrajectDB {})", env!("CARGO_PKG_VERSION")),
                "standard_conforming_strings" => "on".into(),
                "timezone" => "UTC".into(),
                "extra_float_digits" => "1".into(),
                "statement_timeout" => "0".into(),
                _ => String::new(),
            });
        let cast_to_int = expr_up.contains("::INT")
            || expr_up.contains("::INTEGER")
            || expr_up.contains("AS INT")
            || expr_up.contains("AS INTEGER");
        if cast_to_int && let Ok(n) = val.parse::<i64>() {
            return Some((
                alias_opt.unwrap_or_else(|| "current_setting".into()),
                OID_INT8,
                JsonValue::Int(n),
            ));
        }
        return Some((
            alias_opt.unwrap_or_else(|| "current_setting".into()),
            OID_TEXT,
            JsonValue::String(val),
        ));
    }
    if let Ok(int_lit) = expr_part.parse::<i64>() {
        return Some((
            alias_opt.unwrap_or_else(|| "?column?".into()),
            OID_INT8,
            JsonValue::Int(int_lit),
        ));
    }
    if expr_up == "TRUE" {
        return Some((
            alias_opt.unwrap_or_else(|| "bool".into()),
            OID_BOOL,
            JsonValue::Bool(true),
        ));
    }
    if expr_up == "FALSE" {
        return Some((
            alias_opt.unwrap_or_else(|| "bool".into()),
            OID_BOOL,
            JsonValue::Bool(false),
        ));
    }
    None
}

fn try_handle_pg_catalog_query(
    db: &TrajectDb,
    trimmed: &str,
    upper: &str,
    ctx: &PgSessionCtx<'_>,
    session_params: &HashMap<String, String>,
) -> Option<PgExecOutcome> {
    if !upper.starts_with("SELECT ") {
        return None;
    }

    let database_name = ctx.database_name;
    let session_user = ctx.session_user;
    let backend_pid = ctx.backend_pid;

    // 1. Scalar driver probe functions (supports single & multi-expression SELECT without top-level FROM:
    //    `SELECT 1`, `SELECT current_setting('server_version_num')`, `SELECT current_database()`,
    //    `SELECT current_schema()`, `SELECT current_user`, `SELECT version()`, etc.!)
    let from_pos = find_top_level_sql_keyword(trimmed, "FROM");
    if from_pos.is_none() {
        let items = split_top_level_commas(trimmed.get(7..)?.trim());
        if !items.is_empty() {
            let mut cols = Vec::with_capacity(items.len());
            let mut oids = Vec::with_capacity(items.len());
            let mut row = Vec::with_capacity(items.len());
            let mut all_ok = true;
            for it in &items {
                if let Some((cname, oid, val)) = eval_pg_scalar_probe_expr(
                    it,
                    database_name,
                    session_user,
                    backend_pid,
                    session_params,
                ) {
                    cols.push(cname);
                    oids.push(oid);
                    row.push(val);
                } else {
                    all_ok = false;
                    break;
                }
            }
            if all_ok {
                return Some(PgExecOutcome::Rows {
                    columns: cols,
                    col_oids: oids,
                    rows: vec![row],
                    command_tag: "SELECT 1".into(),
                });
            }
        }
        return None;
    }

    // Reject malformed empty-projection `SELECT FROM ...` so it falls through to the SQL parser error!
    let fp = from_pos?;
    if fp < 7 || trimmed.get(7..fp).is_none_or(|s| s.trim().is_empty()) {
        return None;
    }

    // Parse actual `FROM`/`JOIN` target tables (NEVER naive `.contains(...)`, so queries like
    // `SELECT * FROM spans WHERE output_text = 'pg_class'` are never hijacked!).
    let from_tables = extract_from_join_tables(trimmed);
    if from_tables.is_empty() {
        return None;
    }
    let has_info = |short: &str| {
        let full = format!("information_schema.{short}");
        from_tables.iter().any(|t| t == &full)
    };
    let has_pg = |short: &str| {
        let full = format!("pg_catalog.{short}");
        from_tables.iter().any(|t| t == short || t == &full)
    };

    let catalog_access = PgCatalogAccess::resolve(db, ctx.role);

    // 2. `information_schema.tables`
    if has_info("tables") {
        let mut rows = Vec::new();
        let mut seen_names = std::collections::HashSet::new();
        for (tname, _) in built_in_catalog_tables() {
            if !catalog_access.allows_table(tname) {
                continue;
            }
            seen_names.insert(tname.to_ascii_lowercase());
            rows.push(vec![
                JsonValue::String(database_name.to_string()),
                JsonValue::String("public".into()),
                JsonValue::String(tname.into()),
                JsonValue::String("BASE TABLE".into()),
            ]);
        }
        for (tname, _) in db.list_user_table_schemas() {
            if !catalog_access.allows_table(&tname) {
                continue;
            }
            seen_names.insert(tname.to_ascii_lowercase());
            rows.push(vec![
                JsonValue::String(database_name.to_string()),
                JsonValue::String("public".into()),
                JsonValue::String(tname),
                JsonValue::String("BASE TABLE".into()),
            ]);
        }
        if let Ok(custom_schemas) = db.custom_tables().list_tables() {
            for schema in custom_schemas {
                if !catalog_access.can_see_custom_table(&schema) {
                    continue;
                }
                seen_names.insert(schema.name.to_ascii_lowercase());
                rows.push(vec![
                    JsonValue::String(database_name.to_string()),
                    JsonValue::String("public".into()),
                    JsonValue::String(schema.name),
                    JsonValue::String("BASE TABLE".into()),
                ]);
            }
        }
        if let Ok(mvs) = db.mv_catalog().list_mvs() {
            for mv in mvs {
                if !catalog_access.can_see_mv(&mv) {
                    continue;
                }
                if seen_names.insert(mv.name.to_ascii_lowercase()) {
                    rows.push(vec![
                        JsonValue::String(database_name.to_string()),
                        JsonValue::String("public".into()),
                        JsonValue::String(mv.name),
                        JsonValue::String("MATERIALIZED VIEW".into()),
                    ]);
                }
            }
        }
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "table_catalog".into(),
                "table_schema".into(),
                "table_name".into(),
                "table_type".into(),
            ],
            vec![OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT],
            rows,
        ));
    }

    // 3. `information_schema.columns`
    if has_info("columns") {
        let mut rows = Vec::new();
        let mut seen_tables = std::collections::HashSet::new();
        for (tname, cols) in built_in_catalog_tables() {
            if !catalog_access.allows_table(tname) {
                continue;
            }
            seen_tables.insert(tname.to_ascii_lowercase());
            for (i, (cname, dtype, _)) in cols.into_iter().enumerate() {
                rows.push(vec![
                    JsonValue::String(database_name.to_string()),
                    JsonValue::String("public".into()),
                    JsonValue::String(tname.into()),
                    JsonValue::String(cname.into()),
                    JsonValue::Int((i + 1) as i64),
                    JsonValue::String(dtype.into()),
                    JsonValue::String(pg_udt_name(dtype).into()),
                    JsonValue::String("YES".into()),
                ]);
            }
        }
        for (tname, cols) in db.list_user_table_schemas() {
            if !catalog_access.allows_table(&tname) {
                continue;
            }
            seen_tables.insert(tname.to_ascii_lowercase());
            for (i, (cname, dtype)) in cols.into_iter().enumerate() {
                let udt = pg_udt_name(&dtype);
                rows.push(vec![
                    JsonValue::String(database_name.to_string()),
                    JsonValue::String("public".into()),
                    JsonValue::String(tname.clone()),
                    JsonValue::String(cname),
                    JsonValue::Int((i + 1) as i64),
                    JsonValue::String(dtype),
                    JsonValue::String(udt.into()),
                    JsonValue::String("YES".into()),
                ]);
            }
        }
        if let Ok(custom_schemas) = db.custom_tables().list_tables() {
            for schema in custom_schemas {
                if !catalog_access.can_see_custom_table(&schema) {
                    continue;
                }
                seen_tables.insert(schema.name.to_ascii_lowercase());
                for (i, col) in schema.columns.into_iter().enumerate() {
                    let dtype = col.col_type.to_ch_type_str();
                    let udt = pg_udt_name(&dtype);
                    rows.push(vec![
                        JsonValue::String(database_name.to_string()),
                        JsonValue::String("public".into()),
                        JsonValue::String(schema.name.clone()),
                        JsonValue::String(col.name),
                        JsonValue::Int((i + 1) as i64),
                        JsonValue::String(dtype),
                        JsonValue::String(udt.into()),
                        JsonValue::String("YES".into()),
                    ]);
                }
            }
        }
        if let Ok(mvs) = db.mv_catalog().list_mvs() {
            for mv in mvs {
                if !catalog_access.can_see_mv(&mv)
                    || !seen_tables.insert(mv.name.to_ascii_lowercase())
                {
                    continue;
                }
                let mut ord = 1i64;
                for gk in &mv.group_by_keys {
                    rows.push(vec![
                        JsonValue::String(database_name.to_string()),
                        JsonValue::String("public".into()),
                        JsonValue::String(mv.name.clone()),
                        JsonValue::String(gk.output_name().to_string()),
                        JsonValue::Int(ord),
                        JsonValue::String("text".into()),
                        JsonValue::String("text".into()),
                        JsonValue::String("YES".into()),
                    ]);
                    ord += 1;
                }
                for agg in &mv.aggregates {
                    rows.push(vec![
                        JsonValue::String(database_name.to_string()),
                        JsonValue::String("public".into()),
                        JsonValue::String(mv.name.clone()),
                        JsonValue::String(agg.alias.clone()),
                        JsonValue::Int(ord),
                        JsonValue::String("double precision".into()),
                        JsonValue::String("float8".into()),
                        JsonValue::String("YES".into()),
                    ]);
                    ord += 1;
                }
            }
        }
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "table_catalog".into(),
                "table_schema".into(),
                "table_name".into(),
                "column_name".into(),
                "ordinal_position".into(),
                "data_type".into(),
                "udt_name".into(),
                "is_nullable".into(),
            ],
            vec![
                OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_INT8, OID_TEXT, OID_TEXT, OID_TEXT,
            ],
            rows,
        ));
    }

    // 4. `information_schema.schemata`
    if has_info("schemata") {
        let rows = vec![
            vec![
                JsonValue::String(database_name.to_string()),
                JsonValue::String("public".into()),
                JsonValue::String(session_user.to_string()),
            ],
            vec![
                JsonValue::String(database_name.to_string()),
                JsonValue::String("pg_catalog".into()),
                JsonValue::String("trajectdb".into()),
            ],
            vec![
                JsonValue::String(database_name.to_string()),
                JsonValue::String("information_schema".into()),
                JsonValue::String("trajectdb".into()),
            ],
        ];
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "catalog_name".into(),
                "schema_name".into(),
                "schema_owner".into(),
            ],
            vec![OID_TEXT, OID_TEXT, OID_TEXT],
            rows,
        ));
    }

    // 5. `pg_catalog.pg_tables` / `pg_tables`
    if has_pg("pg_tables") {
        let mut rows = Vec::new();
        let mut seen_names = std::collections::HashSet::new();
        for (tname, _) in built_in_catalog_tables() {
            if !catalog_access.allows_table(tname) {
                continue;
            }
            seen_names.insert(tname.to_ascii_lowercase());
            rows.push(vec![
                JsonValue::String("public".into()),
                JsonValue::String(tname.into()),
                JsonValue::String(session_user.to_string()),
                JsonValue::Null,
                JsonValue::Bool(true),
                JsonValue::Bool(false),
                JsonValue::Bool(false),
                JsonValue::Bool(true),
            ]);
        }
        for (tname, _) in db.list_user_table_schemas() {
            if !catalog_access.allows_table(&tname) {
                continue;
            }
            seen_names.insert(tname.to_ascii_lowercase());
            rows.push(vec![
                JsonValue::String("public".into()),
                JsonValue::String(tname),
                JsonValue::String(session_user.to_string()),
                JsonValue::Null,
                JsonValue::Bool(true),
                JsonValue::Bool(false),
                JsonValue::Bool(false),
                JsonValue::Bool(true),
            ]);
        }
        if let Ok(custom_schemas) = db.custom_tables().list_tables() {
            for schema in custom_schemas {
                if !catalog_access.can_see_custom_table(&schema) {
                    continue;
                }
                seen_names.insert(schema.name.to_ascii_lowercase());
                rows.push(vec![
                    JsonValue::String("public".into()),
                    JsonValue::String(schema.name),
                    JsonValue::String(session_user.to_string()),
                    JsonValue::Null,
                    JsonValue::Bool(true),
                    JsonValue::Bool(false),
                    JsonValue::Bool(false),
                    JsonValue::Bool(true),
                ]);
            }
        }
        if let Ok(mvs) = db.mv_catalog().list_mvs() {
            for mv in mvs {
                if !catalog_access.can_see_mv(&mv) {
                    continue;
                }
                if seen_names.insert(mv.name.to_ascii_lowercase()) {
                    rows.push(vec![
                        JsonValue::String("public".into()),
                        JsonValue::String(mv.name),
                        JsonValue::String(session_user.to_string()),
                        JsonValue::Null,
                        JsonValue::Bool(true),
                        JsonValue::Bool(false),
                        JsonValue::Bool(false),
                        JsonValue::Bool(true),
                    ]);
                }
            }
        }
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "schemaname".into(),
                "tablename".into(),
                "tableowner".into(),
                "tablespace".into(),
                "hasindexes".into(),
                "hasrules".into(),
                "hastriggers".into(),
                "rowsecurity".into(),
            ],
            vec![
                OID_TEXT, OID_TEXT, OID_TEXT, OID_TEXT, OID_BOOL, OID_BOOL, OID_BOOL, OID_BOOL,
            ],
            rows,
        ));
    }

    // 6. `pg_catalog.pg_settings` / `pg_settings`
    if has_pg("pg_settings") {
        let mut entries: Vec<(String, String)> = session_params
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        entries.sort_by(|a, b| a.0.cmp(&b.0));
        let rows: Vec<Vec<JsonValue>> = entries
            .into_iter()
            .map(|(k, v)| vec![JsonValue::String(k), JsonValue::String(v)])
            .collect();
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec!["name".into(), "setting".into()],
            vec![OID_TEXT, OID_TEXT],
            rows,
        ));
    }

    // 7. `pg_catalog.pg_database` / `pg_database`
    if has_pg("pg_database") {
        let rows = vec![vec![
            JsonValue::Int(16384),
            JsonValue::String(database_name.to_string()),
            JsonValue::Int(6), // UTF8
            JsonValue::String("en_US.UTF-8".into()),
            JsonValue::String("en_US.UTF-8".into()),
        ]];
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "datname".into(),
                "encoding".into(),
                "datcollate".into(),
                "datctype".into(),
            ],
            vec![OID_INT8, OID_TEXT, OID_INT8, OID_TEXT, OID_TEXT],
            rows,
        ));
    }

    // 8. `pg_catalog.pg_namespace` / `pg_namespace`
    if has_pg("pg_namespace") && !has_pg("pg_class") && !has_pg("pg_type") {
        let rows = vec![
            vec![JsonValue::Int(11), JsonValue::String("pg_catalog".into())],
            vec![JsonValue::Int(2200), JsonValue::String("public".into())],
            vec![
                JsonValue::Int(13200),
                JsonValue::String("information_schema".into()),
            ],
        ];
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec!["oid".into(), "nspname".into()],
            vec![OID_INT8, OID_TEXT],
            rows,
        ));
    }

    // 9. `pg_catalog.pg_type` / `pg_type`
    if has_pg("pg_type") && !has_pg("pg_class") {
        let rows = vec![
            vec![
                JsonValue::Int(OID_BOOL as i64),
                JsonValue::String("bool".into()),
                JsonValue::Int(11),
                JsonValue::String("b".into()),
            ],
            vec![
                JsonValue::Int(OID_INT8 as i64),
                JsonValue::String("int8".into()),
                JsonValue::Int(11),
                JsonValue::String("b".into()),
            ],
            vec![
                JsonValue::Int(OID_INT2 as i64),
                JsonValue::String("int2".into()),
                JsonValue::Int(11),
                JsonValue::String("b".into()),
            ],
            vec![
                JsonValue::Int(OID_INT4 as i64),
                JsonValue::String("int4".into()),
                JsonValue::Int(11),
                JsonValue::String("b".into()),
            ],
            vec![
                JsonValue::Int(OID_TEXT as i64),
                JsonValue::String("text".into()),
                JsonValue::Int(11),
                JsonValue::String("b".into()),
            ],
            vec![
                JsonValue::Int(OID_FLOAT4 as i64),
                JsonValue::String("float4".into()),
                JsonValue::Int(11),
                JsonValue::String("b".into()),
            ],
            vec![
                JsonValue::Int(OID_FLOAT8 as i64),
                JsonValue::String("float8".into()),
                JsonValue::Int(11),
                JsonValue::String("b".into()),
            ],
            vec![
                JsonValue::Int(OID_JSONB as i64),
                JsonValue::String("jsonb".into()),
                JsonValue::Int(11),
                JsonValue::String("b".into()),
            ],
        ];
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "typname".into(),
                "typnamespace".into(),
                "typtype".into(),
            ],
            vec![OID_INT8, OID_TEXT, OID_INT8, OID_TEXT],
            rows,
        ));
    }

    // 10. `pg_catalog.pg_attribute` / `pg_attribute` (RBAC + owner-filtered!)
    if has_pg("pg_attribute") {
        let mut rows = Vec::new();
        let mut rel_oid = 16384i64;
        for (tname, cols) in built_in_catalog_tables() {
            if catalog_access.allows_table(tname) {
                for (idx, (cname, _, oid)) in cols.into_iter().enumerate() {
                    rows.push(vec![
                        JsonValue::Int(rel_oid),
                        JsonValue::String(cname.into()),
                        JsonValue::Int(oid as i64),
                        JsonValue::Int((idx + 1) as i64),
                        JsonValue::Bool(false),
                    ]);
                }
            }
            rel_oid += 1;
        }
        for (tname, cols) in db.list_user_table_schemas() {
            if catalog_access.allows_table(&tname) {
                for (idx, (cname, dtype)) in cols.into_iter().enumerate() {
                    let oid = match pg_udt_name(&dtype) {
                        "int8" => OID_INT8,
                        "float8" => OID_FLOAT8,
                        "bool" => OID_BOOL,
                        "jsonb" => OID_JSONB,
                        _ => OID_TEXT,
                    };
                    rows.push(vec![
                        JsonValue::Int(rel_oid),
                        JsonValue::String(cname),
                        JsonValue::Int(oid as i64),
                        JsonValue::Int((idx + 1) as i64),
                        JsonValue::Bool(false),
                    ]);
                }
            }
            rel_oid += 1;
        }
        if let Ok(custom_schemas) = db.custom_tables().list_tables() {
            for schema in custom_schemas {
                if catalog_access.can_see_custom_table(&schema) {
                    for (idx, col) in schema.columns.into_iter().enumerate() {
                        let dtype = col.col_type.to_ch_type_str();
                        let oid = match pg_udt_name(&dtype) {
                            "int8" => OID_INT8,
                            "float8" => OID_FLOAT8,
                            "bool" => OID_BOOL,
                            "jsonb" => OID_JSONB,
                            _ => OID_TEXT,
                        };
                        rows.push(vec![
                            JsonValue::Int(rel_oid),
                            JsonValue::String(col.name),
                            JsonValue::Int(oid as i64),
                            JsonValue::Int((idx + 1) as i64),
                            JsonValue::Bool(false),
                        ]);
                    }
                }
                rel_oid += 1;
            }
        }
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "attrelid".into(),
                "attname".into(),
                "atttypid".into(),
                "attnum".into(),
                "attisdropped".into(),
            ],
            vec![OID_INT8, OID_TEXT, OID_INT8, OID_INT8, OID_BOOL],
            rows,
        ));
    }

    // 11. `pg_catalog.pg_class` / `pg_class` (RBAC + owner-filtered; supports `JOIN pg_namespace` with `nspname`!)
    if has_pg("pg_class") {
        let mut rows = Vec::new();
        let mut rel_oid = 16384i64;
        for (tname, _) in built_in_catalog_tables() {
            if catalog_access.allows_table(tname) {
                rows.push(vec![
                    JsonValue::Int(rel_oid),
                    JsonValue::String(tname.into()),
                    JsonValue::Int(2200),
                    JsonValue::String("r".into()),
                    JsonValue::String("public".into()),
                ]);
            }
            rel_oid += 1;
        }
        for (tname, _) in db.list_user_table_schemas() {
            if catalog_access.allows_table(&tname) {
                rows.push(vec![
                    JsonValue::Int(rel_oid),
                    JsonValue::String(tname),
                    JsonValue::Int(2200),
                    JsonValue::String("r".into()),
                    JsonValue::String("public".into()),
                ]);
            }
            rel_oid += 1;
        }
        if let Ok(custom_schemas) = db.custom_tables().list_tables() {
            for schema in custom_schemas {
                if catalog_access.can_see_custom_table(&schema) {
                    rows.push(vec![
                        JsonValue::Int(rel_oid),
                        JsonValue::String(schema.name),
                        JsonValue::Int(2200),
                        JsonValue::String("r".into()),
                        JsonValue::String("public".into()),
                    ]);
                }
                rel_oid += 1;
            }
        }
        if let Ok(mvs) = db.mv_catalog().list_mvs() {
            for mv in mvs {
                if catalog_access.can_see_mv(&mv) {
                    rows.push(vec![
                        JsonValue::Int(rel_oid),
                        JsonValue::String(mv.name),
                        JsonValue::Int(2200),
                        JsonValue::String("m".into()),
                        JsonValue::String("public".into()),
                    ]);
                }
                rel_oid += 1;
            }
        }
        return Some(filter_and_project_catalog(
            trimmed,
            upper,
            vec![
                "oid".into(),
                "relname".into(),
                "relnamespace".into(),
                "relkind".into(),
                "nspname".into(),
            ],
            vec![OID_INT8, OID_TEXT, OID_INT8, OID_TEXT, OID_TEXT],
            rows,
        ));
    }

    None
}

fn stmt_returns_rows(sql: &str) -> bool {
    let up = sql.trim_start().to_ascii_uppercase();
    up.starts_with("SELECT ")
        || up.starts_with("WITH ")
        || up.starts_with("SHOW ")
        || up.starts_with("EXPLAIN ")
        || up.starts_with("DESCRIBE ")
        || up.starts_with("MINE ")
        || up.starts_with("RECALL ")
        || up.starts_with("DIFF ")
        || up.starts_with("FIND ")
        || up.starts_with("VERIFY ")
        || up.starts_with("EXECUTE ")
}

fn compute_command_tag(sql: &str, qr: &QueryResult) -> String {
    let up = sql.trim_start().to_ascii_uppercase();
    let count = qr.rows.len();
    let affected = qr
        .rows
        .first()
        .and_then(|r| r.first())
        .and_then(|v| v.as_u64())
        .unwrap_or(count as u64);
    if up.starts_with("INSERT ") {
        format!("INSERT 0 {affected}")
    } else if up.starts_with("UPDATE ") {
        format!("UPDATE {affected}")
    } else if up.starts_with("DELETE ") {
        format!("DELETE {affected}")
    } else if up.starts_with("BEGIN") || up.starts_with("START TRANSACTION") {
        "BEGIN".into()
    } else if up.starts_with("COMMIT") {
        "COMMIT".into()
    } else if up.starts_with("ROLLBACK") {
        "ROLLBACK".into()
    } else if up.starts_with("SAVEPOINT") {
        "SAVEPOINT".into()
    } else if up.starts_with("SET ") {
        "SET".into()
    } else if up.starts_with("RESET ") {
        "RESET".into()
    } else if up.starts_with("CREATE TABLE") {
        "CREATE TABLE".into()
    } else if up.starts_with("DROP TABLE") {
        "DROP TABLE".into()
    } else if up.starts_with("CREATE ROLE") {
        "CREATE ROLE".into()
    } else if up.starts_with("CREATE POLICY") {
        "CREATE POLICY".into()
    } else if up.starts_with("CREATE INDEX") {
        "CREATE INDEX".into()
    } else if up.starts_with("COPY ") {
        format!("COPY {affected}")
    } else {
        format!("SELECT {count}")
    }
}

fn infer_col_oid_by_name(name: &str) -> u32 {
    let low = name.to_ascii_lowercase();
    if low == "attributes" || low.ends_with("_json") {
        OID_JSONB
    } else if low.ends_with("_ns")
        || low.ends_with("_tokens")
        || low.ends_with("_count")
        || low == "count"
        || low == "cnt"
        || low == "oid"
        || low == "step_index"
        || low == "version"
    {
        OID_INT8
    } else if low.ends_with("_usd")
        || low.ends_with("_ms")
        || low.ends_with("_rate")
        || low.ends_with("_pct")
        || low.starts_with("avg_")
        || low == "value_num"
        || low == "confidence"
    {
        OID_FLOAT8
    } else if low.starts_with("is_") || low == "active" || low == "value_bool" {
        OID_BOOL
    } else {
        OID_TEXT
    }
}

fn infer_result_column_oids(cols: &[String], rows: &[Vec<JsonValue>]) -> Vec<u32> {
    cols.iter()
        .enumerate()
        .map(|(ci, cname)| {
            for row in rows {
                if let Some(v) = row.get(ci) {
                    match v {
                        JsonValue::Null => continue,
                        JsonValue::Bool(_) => return OID_BOOL,
                        JsonValue::Int(_) => return OID_INT8,
                        JsonValue::Float(_) => return OID_FLOAT8,
                        JsonValue::Object(_) | JsonValue::Array(_) => return OID_JSONB,
                        JsonValue::String(_) => return OID_TEXT,
                    }
                }
            }
            infer_col_oid_by_name(cname)
        })
        .collect()
}

fn infer_select_col_names(sql: &str) -> Vec<String> {
    let up = sql.to_ascii_uppercase();
    let Some(sel_pos) = up.find("SELECT ") else {
        return vec!["result".into()];
    };
    let rest = &sql[sel_pos + 7..];
    let end = rest
        .to_ascii_uppercase()
        .find(" FROM ")
        .unwrap_or(rest.len());
    let proj = rest[..end].trim();
    if proj == "*" {
        return vec![
            "trace_id".into(),
            "span_id".into(),
            "kind".into(),
            "name".into(),
            "user_id".into(),
            "model".into(),
            "tool_name".into(),
            "status".into(),
            "duration_ms".into(),
            "input_tokens".into(),
            "output_tokens".into(),
            "cost_usd".into(),
        ];
    }
    proj.split(',')
        .map(|p| {
            let p = p.trim();
            if let Some(idx) = p.to_ascii_uppercase().rfind(" AS ") {
                p[idx + 4..].trim().trim_matches('"').to_string()
            } else {
                p.trim_matches('"').to_string()
            }
        })
        .filter(|s| !s.is_empty())
        .collect()
}

// ============================================================================
// Wire Framing Helpers
// ============================================================================

fn write_msg(stream: &mut MaybeTlsStream, tag: u8, payload: &[u8]) -> std::io::Result<()> {
    let total_len = (payload.len() + 4) as u32;
    stream.write_all(&[tag])?;
    stream.write_all(&total_len.to_be_bytes())?;
    if !payload.is_empty() {
        stream.write_all(payload)?;
    }
    Ok(())
}

fn send_param(stream: &mut MaybeTlsStream, k: &str, v: &str) -> std::io::Result<()> {
    let mut b = Vec::with_capacity(k.len() + v.len() + 2);
    b.extend_from_slice(k.as_bytes());
    b.push(0);
    b.extend_from_slice(v.as_bytes());
    b.push(0);
    write_msg(stream, b'S', &b)
}

fn col_format_at(formats: &[i16], col_idx: usize) -> i16 {
    if formats.is_empty() {
        0
    } else if formats.len() == 1 {
        formats[0]
    } else {
        formats.get(col_idx).copied().unwrap_or(0)
    }
}

fn oid_type_size(oid: u32) -> i16 {
    match oid {
        OID_BOOL => 1,
        OID_INT2 => 2,
        OID_INT4 | OID_FLOAT4 => 4,
        OID_INT8 | OID_FLOAT8 => 8,
        _ => -1,
    }
}

fn send_row_description(
    stream: &mut MaybeTlsStream,
    cols: &[String],
    col_oids: &[u32],
    result_formats: &[i16],
) -> std::io::Result<()> {
    if cols.len() > u16::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "pgwire column count exceeds 65535 protocol limit",
        ));
    }
    let mut b = Vec::new();
    b.extend_from_slice(&(cols.len() as u16).to_be_bytes());
    for (ci, c) in cols.iter().enumerate() {
        let oid = col_oids.get(ci).copied().unwrap_or(OID_TEXT);
        let fmt = col_format_at(result_formats, ci);
        b.extend_from_slice(c.as_bytes());
        b.push(0);
        b.extend_from_slice(&0u32.to_be_bytes()); // table OID
        b.extend_from_slice(&((ci + 1) as u16).to_be_bytes()); // attr num
        b.extend_from_slice(&oid.to_be_bytes()); // typed PostgreSQL OID
        b.extend_from_slice(&oid_type_size(oid).to_be_bytes()); // type size
        b.extend_from_slice(&(-1i32).to_be_bytes()); // type modifier
        b.extend_from_slice(&(fmt as u16).to_be_bytes()); // text (0) or binary (1)
    }
    write_msg(stream, b'T', &b)
}

fn send_data_row(
    stream: &mut MaybeTlsStream,
    row: &[JsonValue],
    col_oids: &[u32],
    result_formats: &[i16],
) -> std::io::Result<()> {
    if row.len() > u16::MAX as usize {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "pgwire row width exceeds 65535 protocol limit",
        ));
    }
    let mut b = Vec::new();
    b.extend_from_slice(&(row.len() as u16).to_be_bytes());
    for (ci, v) in row.iter().enumerate() {
        let oid = col_oids.get(ci).copied().unwrap_or(OID_TEXT);
        let fmt = col_format_at(result_formats, ci);
        match v {
            JsonValue::Null => b.extend_from_slice(&(-1i32).to_be_bytes()),
            other if fmt == 1 => match (oid, other) {
                (OID_BOOL, JsonValue::Bool(bl)) => {
                    b.extend_from_slice(&1i32.to_be_bytes());
                    b.push(u8::from(*bl));
                }
                (OID_INT8, JsonValue::Int(i)) => {
                    b.extend_from_slice(&8i32.to_be_bytes());
                    b.extend_from_slice(&i.to_be_bytes());
                }
                (OID_FLOAT8, JsonValue::Float(f)) => {
                    b.extend_from_slice(&8i32.to_be_bytes());
                    b.extend_from_slice(&f.to_be_bytes());
                }
                (OID_FLOAT8, JsonValue::Int(i)) => {
                    b.extend_from_slice(&8i32.to_be_bytes());
                    b.extend_from_slice(&(*i as f64).to_be_bytes());
                }
                (OID_JSONB, o) => {
                    let s = sanitize_public_json(o).to_canonical_string();
                    b.extend_from_slice(&((s.len() + 1) as i32).to_be_bytes());
                    b.push(1); // PostgreSQL jsonb binary version 1
                    b.extend_from_slice(s.as_bytes());
                }
                (_, o) => {
                    let s = format_text_cell(o);
                    b.extend_from_slice(&(s.len() as i32).to_be_bytes());
                    b.extend_from_slice(s.as_bytes());
                }
            },
            other => {
                let s = format_text_cell(other);
                b.extend_from_slice(&(s.len() as i32).to_be_bytes());
                b.extend_from_slice(s.as_bytes());
            }
        }
    }
    write_msg(stream, b'D', &b)
}

fn sanitize_public_json(v: &JsonValue) -> std::borrow::Cow<'_, JsonValue> {
    if let JsonValue::Object(map) = v
        && map
            .keys()
            .any(|k| crate::model::ids::is_internal_raw_id_attr(k))
    {
        let cleaned: std::collections::BTreeMap<String, JsonValue> = map
            .iter()
            .filter(|(k, _)| !crate::model::ids::is_internal_raw_id_attr(k))
            .map(|(k, val)| (k.clone(), val.clone()))
            .collect();
        return std::borrow::Cow::Owned(JsonValue::Object(cleaned));
    }
    std::borrow::Cow::Borrowed(v)
}

fn format_text_cell(v: &JsonValue) -> String {
    match v {
        JsonValue::String(st) => st.clone(),
        JsonValue::Bool(bl) => {
            if *bl {
                "t".into()
            } else {
                "f".into()
            }
        }
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format!("{f}"),
        o => sanitize_public_json(o).to_canonical_string(),
    }
}

fn send_command_complete(stream: &mut MaybeTlsStream, tag: &str) -> std::io::Result<()> {
    let mut b = Vec::with_capacity(tag.len() + 1);
    b.extend_from_slice(tag.as_bytes());
    b.push(0);
    write_msg(stream, b'C', &b)
}

fn send_error(stream: &mut MaybeTlsStream, sqlstate: &str, msg: &str) -> std::io::Result<()> {
    let mut b = Vec::new();
    b.push(b'S');
    b.extend_from_slice(b"ERROR\0");
    b.push(b'C');
    b.extend_from_slice(sqlstate.as_bytes());
    b.push(0);
    b.push(b'M');
    b.extend_from_slice(msg.as_bytes());
    b.push(0);
    b.push(0);
    write_msg(stream, b'E', &b)
}

fn split_sql_statements(raw: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut cur = String::new();
    let mut in_single = false;
    let mut in_double = false;
    for ch in raw.chars() {
        match ch {
            '\'' if !in_double => {
                in_single = !in_single;
                cur.push(ch);
            }
            '"' if !in_single => {
                in_double = !in_double;
                cur.push(ch);
            }
            ';' if !in_single && !in_double => {
                out.push(std::mem::take(&mut cur));
            }
            _ => cur.push(ch),
        }
    }
    if !cur.trim().is_empty() {
        out.push(cur);
    }
    out
}
