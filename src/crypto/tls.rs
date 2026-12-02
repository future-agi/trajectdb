//! Production Native TLS 1.3 & Mutual TLS (mTLS) Transport powered by `rustls` + `ring`.
//!
//! Wraps `std::net::TcpStream` cleanly via `MaybeTlsStream` so HTTP/OTLP, PostgreSQL Wire Protocol
//! (`SSLRequest` -> `'S'` upgrade), S3 HTTPS egress, Coordinator forwarding, and inter-node Raft RPCs
//! all share audited TLS 1.3 & optional mandatory client-certificate authentication (mTLS)!

use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::sync::{Arc, Once};
use std::time::{Duration, Instant};

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use rustls::server::WebPkiClientVerifier;
use rustls::version::TLS13;
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection};

use crate::error::{DbError, Result};

static CRYPTO_INIT: Once = Once::new();

/// Install `rustls`'s audited `ring` CryptoProvider once per process.
pub fn ensure_tls_provider() {
    CRYPTO_INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn parse_certs_pem(pem: &[u8]) -> Result<Vec<CertificateDer<'static>>> {
    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(pem)
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|e| DbError::InvalidArgument(format!("invalid PEM certificate: {e}")))?;
    if certs.is_empty() {
        return Err(DbError::InvalidArgument(
            "PEM certificate file contains no certificates".into(),
        ));
    }
    Ok(certs)
}

fn parse_private_key_pem(pem: &[u8]) -> Result<PrivateKeyDer<'static>> {
    PrivateKeyDer::from_pem_slice(pem)
        .map_err(|e| DbError::InvalidArgument(format!("invalid PEM private key: {e}")))
}

/// Server-side TLS 1.3 / mTLS configuration shared across HTTP, PGwire, Coordinator, and Raft servers.
#[derive(Clone)]
pub struct TlsServerConfig {
    pub inner: Arc<ServerConfig>,
    pub require_client_auth: bool,
}

impl std::fmt::Debug for TlsServerConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsServerConfig")
            .field("require_client_auth", &self.require_client_auth)
            .finish()
    }
}

impl TlsServerConfig {
    /// Build a TLS 1.3 server config from PEM certificate chain + private key, with optional
    /// mandatory mTLS client CA verification (`client_ca_pem`).
    pub fn from_pem_bytes(
        cert_pem: &[u8],
        key_pem: &[u8],
        client_ca_pem: Option<&[u8]>,
    ) -> Result<Self> {
        ensure_tls_provider();
        let certs = parse_certs_pem(cert_pem)?;
        let key = parse_private_key_pem(key_pem)?;

        let (cfg, require_client_auth) = if let Some(ca_bytes) = client_ca_pem {
            let mut roots = RootCertStore::empty();
            for c in parse_certs_pem(ca_bytes)? {
                roots
                    .add(c)
                    .map_err(|e| DbError::InvalidArgument(format!("invalid client CA cert: {e}")))?;
            }
            let verifier = WebPkiClientVerifier::builder(Arc::new(roots))
                .build()
                .map_err(|e| DbError::InvalidArgument(format!("mTLS verifier build error: {e}")))?;
            let cfg = ServerConfig::builder_with_protocol_versions(&[&TLS13])
                .with_client_cert_verifier(verifier)
                .with_single_cert(certs, key)
                .map_err(|e| DbError::InvalidArgument(format!("TLS server config error: {e}")))?;
            (cfg, true)
        } else {
            let cfg = ServerConfig::builder_with_protocol_versions(&[&TLS13])
                .with_no_client_auth()
                .with_single_cert(certs, key)
                .map_err(|e| DbError::InvalidArgument(format!("TLS server config error: {e}")))?;
            (cfg, false)
        };

        Ok(Self {
            inner: Arc::new(cfg),
            require_client_auth,
        })
    }

    /// Return a cloned server config advertising ALPN `["h2", "http/1.1"]` for HTTP/2 + gRPC listeners
    /// (kept separate from PGwire/Raft TLS so libpq `postgresql` ALPN handshakes succeed cleanly!).
    pub fn with_h2_alpn(&self) -> Self {
        let mut cfg = (*self.inner).clone();
        cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
        Self {
            inner: Arc::new(cfg),
            require_client_auth: self.require_client_auth,
        }
    }

    pub fn from_pem_files(
        cert_path: impl AsRef<Path>,
        key_path: impl AsRef<Path>,
        client_ca_path: Option<&Path>,
    ) -> Result<Self> {
        let cert = std::fs::read(cert_path)?;
        let key = std::fs::read(key_path)?;
        let ca = match client_ca_path {
            Some(p) => Some(std::fs::read(p)?),
            None => None,
        };
        Self::from_pem_bytes(&cert, &key, ca.as_deref())
    }

    /// Upgrade an accepted TCP connection to TLS 1.3 / mTLS with a strict default 10s overall deadline.
    pub fn accept(&self, stream: TcpStream) -> Result<MaybeTlsStream> {
        self.accept_with_deadline(stream, Instant::now() + Duration::from_secs(10))
    }

    /// Upgrade an accepted TCP connection to TLS 1.3 / mTLS enforcing ONE overall deadline across
    /// every handshake read/write step (prevents slow-drip pre-auth TLS Slowloris exhaustion!).
    pub fn accept_with_deadline(
        &self,
        mut stream: TcpStream,
        deadline: Instant,
    ) -> Result<MaybeTlsStream> {
        let mut conn = ServerConnection::new(self.inner.clone())
            .map_err(|e| DbError::Http(format!("TLS server connection init failed: {e}")))?;
        while conn.is_handshaking() {
            let now = Instant::now();
            if now >= deadline {
                return Err(DbError::Http("TLS server handshake deadline exceeded".into()));
            }
            let rem = (deadline - now).max(Duration::from_millis(1));
            let _ = stream.set_read_timeout(Some(rem));
            let _ = stream.set_write_timeout(Some(rem));
            if conn.wants_write() {
                conn.write_tls(&mut stream)
                    .map_err(|e| DbError::Http(format!("TLS handshake write failed: {e}")))?;
            }
            if conn.wants_read() {
                let n = conn
                    .read_tls(&mut stream)
                    .map_err(|e| DbError::Http(format!("TLS handshake read failed: {e}")))?;
                if n == 0 {
                    return Err(DbError::Http("TLS handshake unexpected EOF".into()));
                }
                conn.process_new_packets()
                    .map_err(|e| DbError::Http(format!("TLS handshake alert/error: {e}")))?;
            }
        }
        // Flush any trailing server Finished / session tickets before returning
        while conn.wants_write() {
            let now = Instant::now();
            if now >= deadline {
                return Err(DbError::Http("TLS server handshake flush deadline exceeded".into()));
            }
            let _ = stream.set_write_timeout(Some((deadline - now).max(Duration::from_millis(1))));
            conn.write_tls(&mut stream)
                .map_err(|e| DbError::Http(format!("TLS handshake final flush failed: {e}")))?;
        }
        Ok(MaybeTlsStream::TlsServer(TlsServerGuard(Box::new(
            rustls::StreamOwned::new(conn, stream),
        ))))
    }
}

/// Client-side TLS 1.3 / mTLS configuration for S3 HTTPS, Coordinator->Shard RPCs, and Raft peer RPCs.
#[derive(Clone)]
pub struct TlsClientConfig {
    pub inner: Arc<ClientConfig>,
    pub has_client_auth: bool,
}

impl std::fmt::Debug for TlsClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TlsClientConfig")
            .field("has_client_auth", &self.has_client_auth)
            .finish()
    }
}

impl TlsClientConfig {
    /// Build a TLS 1.3-only client config trusting `root_ca_pem` with optional client cert + key for mTLS.
    pub fn from_pem_bytes(
        root_ca_pem: &[u8],
        client_auth: Option<(&[u8], &[u8])>,
    ) -> Result<Self> {
        ensure_tls_provider();
        let mut roots = RootCertStore::empty();
        for c in parse_certs_pem(root_ca_pem)? {
            roots
                .add(c)
                .map_err(|e| DbError::InvalidArgument(format!("invalid root CA cert: {e}")))?;
        }
        let builder = ClientConfig::builder_with_protocol_versions(&[&TLS13])
            .with_root_certificates(roots);
        let (cfg, has_client_auth) = if let Some((cert_pem, key_pem)) = client_auth {
            let certs = parse_certs_pem(cert_pem)?;
            let key = parse_private_key_pem(key_pem)?;
            let c = builder
                .with_client_auth_cert(certs, key)
                .map_err(|e| DbError::InvalidArgument(format!("mTLS client cert error: {e}")))?;
            (c, true)
        } else {
            (builder.with_no_client_auth(), false)
        };
        Ok(Self {
            inner: Arc::new(cfg),
            has_client_auth,
        })
    }

    /// Build a strict mutual-TLS (mTLS) client config for inter-shard (Coordinator <-> Shard)
    /// and Raft peer-to-peer links, requiring root CA + client certificate + private key.
    pub fn from_mtls_pem_bytes(
        root_ca_pem: &[u8],
        client_cert_pem: &[u8],
        client_key_pem: &[u8],
    ) -> Result<Self> {
        Self::from_pem_bytes(root_ca_pem, Some((client_cert_pem, client_key_pem)))
    }

    /// Build a strict mutual-TLS (mTLS) client config from PEM files on disk.
    pub fn from_mtls_pem_files(
        root_ca_path: impl AsRef<Path>,
        client_cert_path: impl AsRef<Path>,
        client_key_path: impl AsRef<Path>,
    ) -> Result<Self> {
        Self::from_pem_files(
            Some(root_ca_path.as_ref()),
            Some(client_cert_path.as_ref()),
            Some(client_key_path.as_ref()),
        )
    }

    /// Returns true if this client config presents a client certificate for mutual TLS (mTLS).
    pub fn is_mtls(&self) -> bool {
        self.has_client_auth
    }

    /// Build a TLS 1.3-only client config from PEM files on disk.
    /// If `root_ca_path` is `None`, loads the host OS CA bundle (`/etc/ssl/certs/ca-certificates.crt`,
    /// `/etc/ssl/cert.pem`, or `/etc/pki/tls/certs/ca-bundle.crt`).
    pub fn from_pem_files(
        root_ca_path: Option<&Path>,
        client_cert_path: Option<&Path>,
        client_key_path: Option<&Path>,
    ) -> Result<Self> {
        let ca_bytes = if let Some(p) = root_ca_path {
            std::fs::read(p)?
        } else {
            let mut found = None;
            for candidate in [
                "/etc/ssl/certs/ca-certificates.crt",
                "/etc/ssl/cert.pem",
                "/etc/pki/tls/certs/ca-bundle.crt",
                "/opt/homebrew/etc/ca-certificates/cert.pem",
            ] {
                if let Ok(b) = std::fs::read(candidate)
                    && !b.is_empty()
                {
                    found = Some(b);
                    break;
                }
            }
            found.ok_or_else(|| {
                DbError::InvalidArgument(
                    "no system root CA bundle found; pass --ca-cert / --s3-ca-cert explicitly"
                        .into(),
                )
            })?
        };
        let cli_pair = match (client_cert_path, client_key_path) {
            (Some(cp), Some(kp)) => Some((std::fs::read(cp)?, std::fs::read(kp)?)),
            (None, None) => None,
            _ => {
                return Err(DbError::InvalidArgument(
                    "both client cert and client key paths must be provided for mTLS".into(),
                ));
            }
        };
        let cli_ref = cli_pair
            .as_ref()
            .map(|(c, k)| (c.as_slice(), k.as_slice()));
        Self::from_pem_bytes(&ca_bytes, cli_ref)
    }

    /// Upgrade an outbound `TcpStream` to TLS 1.3 / mTLS verifying `server_name` with a strict 10s deadline.
    pub fn connect(&self, server_name: &str, stream: TcpStream) -> Result<MaybeTlsStream> {
        self.connect_with_deadline(server_name, stream, Instant::now() + Duration::from_secs(10))
    }

    /// Upgrade an outbound `TcpStream` to TLS 1.3 / mTLS enforcing one overall handshake deadline.
    pub fn connect_with_deadline(
        &self,
        server_name: &str,
        mut stream: TcpStream,
        deadline: Instant,
    ) -> Result<MaybeTlsStream> {
        let sn = ServerName::try_from(server_name.to_string()).map_err(|e| {
            DbError::InvalidArgument(format!("invalid TLS server name '{server_name}': {e}"))
        })?;
        let mut conn = ClientConnection::new(self.inner.clone(), sn)
            .map_err(|e| DbError::Http(format!("TLS client init failed: {e}")))?;
        while conn.is_handshaking() {
            let now = Instant::now();
            if now >= deadline {
                return Err(DbError::Http("TLS client handshake deadline exceeded".into()));
            }
            let rem = (deadline - now).max(Duration::from_millis(1));
            let _ = stream.set_read_timeout(Some(rem));
            let _ = stream.set_write_timeout(Some(rem));
            if conn.wants_write() {
                conn.write_tls(&mut stream)
                    .map_err(|e| DbError::Http(format!("TLS client handshake write failed: {e}")))?;
            }
            if conn.wants_read() {
                let n = conn
                    .read_tls(&mut stream)
                    .map_err(|e| DbError::Http(format!("TLS client handshake read failed: {e}")))?;
                if n == 0 {
                    return Err(DbError::Http("TLS client handshake unexpected EOF".into()));
                }
                conn.process_new_packets()
                    .map_err(|e| DbError::Http(format!("TLS client handshake alert/error: {e}")))?;
            }
        }
        while conn.wants_write() {
            let now = Instant::now();
            if now >= deadline {
                return Err(DbError::Http("TLS client handshake flush deadline exceeded".into()));
            }
            let _ = stream.set_write_timeout(Some((deadline - now).max(Duration::from_millis(1))));
            conn.write_tls(&mut stream)
                .map_err(|e| DbError::Http(format!("TLS client handshake final flush failed: {e}")))?;
        }
        Ok(MaybeTlsStream::TlsClient(TlsClientGuard(Box::new(
            rustls::StreamOwned::new(conn, stream),
        ))))
    }

    /// Connect TCP to `addr` and upgrade to TLS 1.3 / mTLS verifying `server_name` within `timeout`.
    pub fn connect_addr(
        &self,
        addr: &str,
        server_name: &str,
        timeout: Duration,
    ) -> Result<MaybeTlsStream> {
        use std::net::ToSocketAddrs;
        let deadline = Instant::now() + timeout.max(Duration::from_millis(100));
        let sock_addr = addr
            .to_socket_addrs()
            .map_err(|e| DbError::Http(format!("resolve TLS peer '{addr}' failed: {e}")))?
            .next()
            .ok_or_else(|| DbError::Http(format!("no socket addresses resolved for '{addr}'")))?;
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        let stream = TcpStream::connect_timeout(&sock_addr, rem)
            .map_err(|e| DbError::Http(format!("TCP connect to '{addr}' failed: {e}")))?;
        self.connect_with_deadline(server_name, stream, deadline)
    }
}

/// Convenience helper for inter-shard / Raft mTLS client connections: connects TCP to `addr`
/// and completes a strict TLS 1.3 / mTLS handshake verifying `server_name` within `timeout`.
pub fn connect_tls_client(
    tls: &TlsClientConfig,
    addr: &str,
    server_name: &str,
    timeout: Duration,
) -> Result<MaybeTlsStream> {
    tls.connect_addr(addr, server_name, timeout)
}

/// RAII wrapper that flushes & sends an RFC 8446 TLS `close_notify` alert on drop.
pub struct TlsServerGuard(pub Box<rustls::StreamOwned<ServerConnection, TcpStream>>);

impl Drop for TlsServerGuard {
    fn drop(&mut self) {
        let _ = self.0.flush();
        self.0.conn.send_close_notify();
        while self.0.conn.wants_write() {
            if self.0.conn.write_tls(&mut self.0.sock).is_err() {
                break;
            }
        }
        let _ = self.0.sock.flush();
    }
}

/// RAII wrapper that flushes & sends an RFC 8446 TLS `close_notify` alert on drop.
pub struct TlsClientGuard(pub Box<rustls::StreamOwned<ClientConnection, TcpStream>>);

impl Drop for TlsClientGuard {
    fn drop(&mut self) {
        let _ = self.0.flush();
        self.0.conn.send_close_notify();
        while self.0.conn.wants_write() {
            if self.0.conn.write_tls(&mut self.0.sock).is_err() {
                break;
            }
        }
        let _ = self.0.sock.flush();
    }
}

/// Unified stream abstraction supporting plaintext TCP or live TLS 1.3 / mTLS transparently.
pub enum MaybeTlsStream {
    Plain(TcpStream),
    TlsServer(TlsServerGuard),
    TlsClient(TlsClientGuard),
    Closed,
}

impl MaybeTlsStream {
    pub fn set_read_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_read_timeout(dur),
            Self::TlsServer(g) => g.0.sock.set_read_timeout(dur),
            Self::TlsClient(g) => g.0.sock.set_read_timeout(dur),
            Self::Closed => Ok(()),
        }
    }

    pub fn set_write_timeout(&self, dur: Option<Duration>) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.set_write_timeout(dur),
            Self::TlsServer(g) => g.0.sock.set_write_timeout(dur),
            Self::TlsClient(g) => g.0.sock.set_write_timeout(dur),
            Self::Closed => Ok(()),
        }
    }

    pub fn is_tls(&self) -> bool {
        matches!(self, Self::TlsServer(_) | Self::TlsClient(_))
    }

    /// Probe whether an idle Keep-Alive connection is still alive and clean before sending
    /// a new request. Evicts sockets whose peer already sent FIN/RST (e.g. after a shard
    /// SIGKILL/restart) or unsolicited unread bytes (e.g. TLS `close_notify` alert) BEFORE
    /// writing a single request byte.
    pub fn is_idle_alive(&self) -> bool {
        let tcp = match self {
            Self::Plain(s) => s,
            Self::TlsServer(g) => &g.0.sock,
            Self::TlsClient(g) => &g.0.sock,
            Self::Closed => return false,
        };
        if tcp.set_nonblocking(true).is_err() {
            return false;
        }
        let mut buf = [0u8; 1];
        let alive = matches!(
            tcp.peek(&mut buf),
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock
        );
        if tcp.set_nonblocking(false).is_err() {
            return false;
        }
        alive
    }

    /// Extract verified client-certificate X.509 v3 SubjectAltName entries (`(tag, value)`)
    /// where `tag == 0x82` is `dNSName` and `tag == 0x86` is `uniformResourceIdentifier`.
    pub fn peer_dns_sans(&self) -> Option<Vec<String>> {
        let Self::TlsServer(g) = self else {
            return None;
        };
        let certs = g.0.conn.peer_certificates()?;
        let leaf = certs.first()?;
        Some(
            extract_der_san_entries(leaf.as_ref())
                .into_iter()
                .filter_map(|(tag, val)| if tag == 0x82 { Some(val) } else { None })
                .collect(),
        )
    }

    /// Cryptographically verify that the mTLS peer's leaf certificate carries an EXACT (non-wildcard)
    /// SubjectAltName matching `expected` (`0x86` URI SAN if `expected` contains `://`, otherwise
    /// strictly `0x82` `dNSName` SAN — preventing URI SANs from spoofing DNS SANs!).
    pub fn peer_has_exact_identity(&self, expected: &str) -> bool {
        let target = expected.trim();
        if target.is_empty() || target.contains('*') {
            return false;
        }
        let Self::TlsServer(g) = self else {
            return false;
        };
        let Some(certs) = g.0.conn.peer_certificates() else {
            return false;
        };
        let Some(leaf) = certs.first() else {
            return false;
        };
        let want_tag: u8 = if target.contains("://") { 0x86 } else { 0x82 };
        extract_der_san_entries(leaf.as_ref())
            .into_iter()
            .any(|(tag, san)| tag == want_tag && !san.contains('*') && san.eq_ignore_ascii_case(target))
    }

    /// Take the underlying plaintext `TcpStream` (for in-place STARTTLS / PGwire `SSLRequest` upgrade).
    pub fn take_plain(&mut self) -> Option<TcpStream> {
        if matches!(self, Self::Plain(_)) {
            match std::mem::replace(self, Self::Closed) {
                Self::Plain(s) => Some(s),
                _ => None,
            }
        } else {
            None
        }
    }
}

impl Read for MaybeTlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.read(buf),
            Self::TlsServer(g) => g.0.read(buf),
            Self::TlsClient(g) => g.0.read(buf),
            Self::Closed => Ok(0),
        }
    }
}

impl Write for MaybeTlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Plain(s) => s.write(buf),
            Self::TlsServer(g) => g.0.write(buf),
            Self::TlsClient(g) => g.0.write(buf),
            Self::Closed => Err(io::Error::new(io::ErrorKind::BrokenPipe, "stream closed")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Plain(s) => s.flush(),
            Self::TlsServer(g) => g.0.flush(),
            Self::TlsClient(g) => g.0.flush(),
            Self::Closed => Ok(()),
        }
    }
}

/// Parse ASN.1 DER tag + length header safely, returning `(tag, value_slice, next_offset)`.
fn read_der_tlv(data: &[u8], offset: usize) -> Option<(u8, &[u8], usize)> {
    let tag = *data.get(offset)?;
    let l0 = *data.get(offset + 1)? as usize;
    let (len, hdr_len) = if l0 < 0x80 {
        (l0, 2usize)
    } else {
        let nbytes = l0 & 0x7f;
        if nbytes == 0 || nbytes > 4 || offset + 2 + nbytes > data.len() {
            return None;
        }
        let mut v = 0usize;
        for i in 0..nbytes {
            v = (v << 8) | (*data.get(offset + 2 + i)? as usize);
        }
        (v, 2 + nbytes)
    };
    let start = offset.checked_add(hdr_len)?;
    let end = start.checked_add(len)?;
    if end > data.len() {
        return None;
    }
    Some((tag, &data[start..end], end))
}

/// Extract X.509 v3 SubjectAltName `(tag, value)` pairs (`0x82` `dNSName`, `0x86` `URI`) from a
/// `rustls`-verified DER leaf certificate. Walks the exact ASN.1 X.509 certificate structure:
/// Certificate -> TBSCertificate -> [3] Extensions -> SEQUENCE OF Extension -> OID 2.5.29.17.
fn extract_der_san_entries(cert_der: &[u8]) -> Vec<(u8, String)> {
    const OID_SAN: &[u8] = &[0x55, 0x1d, 0x11]; // 2.5.29.17
    let mut out = Vec::new();
    let Some((0x30, cert_seq, _)) = read_der_tlv(cert_der, 0) else {
        return out;
    };
    let Some((0x30, tbs, _)) = read_der_tlv(cert_seq, 0) else {
        return out;
    };
    // Walk TBSCertificate children looking for context-specific [3] explicit extensions (tag 0xA3)
    let mut pos = 0usize;
    while pos < tbs.len() {
        let Some((tag, val, next)) = read_der_tlv(tbs, pos) else {
            break;
        };
        pos = next;
        if tag != 0xA3 {
            continue;
        }
        let Some((0x30, exts_seq, _)) = read_der_tlv(val, 0) else {
            continue;
        };
        let mut epos = 0usize;
        while epos < exts_seq.len() {
            let Some((0x30, ext, enext)) = read_der_tlv(exts_seq, epos) else {
                break;
            };
            epos = enext;
            let Some((0x06, oid, mut xpos)) = read_der_tlv(ext, 0) else {
                continue;
            };
            if oid != OID_SAN {
                continue;
            }
            // Optional BOOLEAN critical flag (tag 0x01)
            if let Some((0x01, _, after_crit)) = read_der_tlv(ext, xpos) {
                xpos = after_crit;
            }
            // extnValue OCTET STRING (tag 0x04) containing GeneralNames SEQUENCE (tag 0x30)
            let Some((0x04, octets, _)) = read_der_tlv(ext, xpos) else {
                continue;
            };
            let Some((0x30, gn_seq, _)) = read_der_tlv(octets, 0) else {
                continue;
            };
            let mut gpos = 0usize;
            while gpos < gn_seq.len() {
                let Some((gtag, gval, gnext)) = read_der_tlv(gn_seq, gpos) else {
                    break;
                };
                gpos = gnext;
                if (gtag == 0x82 || gtag == 0x86)
                    && let Ok(s) = std::str::from_utf8(gval)
                {
                    out.push((gtag, s.to_string()));
                }
            }
        }
    }
    out
}
