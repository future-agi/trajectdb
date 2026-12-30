//! Real-Time Streaming, Change Data Capture (CDC), Postgres `LISTEN`/`NOTIFY` Event Bus,
//! Declarative Alert Triggers, Native Pure-Rust Kafka/NATS JetStream Ingest,
//! True Incremental O(1) Rollup Materialized Views, and Outbound CDC Sinks.

pub mod cdc_sink;
pub mod incremental_mv;
pub mod kafka_nats;
pub mod pg_cdc;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{zeroize_bytes, KeyRing};
use crate::crypto::crc32c::{crc32c, crc32c_append};
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig};
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;

/// Maximum persisted state file size read into memory (64 MiB).
pub const MAX_STREAMING_STATE_FILE_BYTES: usize = 64 * 1024 * 1024;

static STREAMING_TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// Sensitive secret string wrapper that:
/// - NEVER prints its contents in `Debug` or `Display` (`[REDACTED]`),
/// - Zeroizes its backing buffer via volatile writes on `Drop`.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(String);

impl SecretString {
    pub fn new(s: impl Into<String>) -> Self {
        Self(s.into())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Expose the raw secret strictly for wire authentication, HMAC signing, or KMS-encrypted
    /// disk serialization. Never expose in logs, error messages, `Debug`, or public JSON.
    pub(crate) fn expose(&self) -> &str {
        &self.0
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        // SAFETY: Writing `0x00` bytes preserves valid UTF-8 before `String` frees its allocation.
        unsafe {
            zeroize_bytes(self.0.as_bytes_mut());
        }
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("\"[REDACTED]\"")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Network security policy controlling SSRF egress filtering for streaming sources and CDC sinks.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NetworkEndpointPolicy {
    /// Private, loopback, link-local, cloud metadata, multicast, and reserved IPs are blocked by
    /// default. Set `true` ONLY for local loopback / integration tests.
    pub allow_private_endpoints_for_test: bool,
}

/// Returns `true` if `ip` is a private, loopback, link-local (including cloud IMDS
/// `169.254.169.254`), CGNAT, multicast, broadcast, unspecified, documentation, ULA,
/// or IPv4-mapped/NAT64-embedded private address forbidden for default outbound connections.
pub fn is_forbidden_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_broadcast()
                || v4.is_documentation()
                || v4.is_unspecified()
                || v4.is_multicast()
                || o[0] == 0 // 0.0.0.0/8 "this network"
                || (o[0] == 100 && (o[1] & 0xC0) == 64) // 100.64.0.0/10 CGNAT / Alibaba IMDS
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // 192.0.0.0/24 IETF protocol assignments
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // 198.18.0.0/15 benchmarking
                || o[0] >= 240 // 240.0.0.0/4 reserved
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_ssrf_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            // Deprecated IPv4-compatible ::a.b.c.d (excluding :: and ::1 handled below)
            if seg[0..6] == [0, 0, 0, 0, 0, 0] && !(seg[6] == 0 && seg[7] <= 1) {
                let v4 = std::net::Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xFF) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xFF) as u8,
                );
                return is_forbidden_ssrf_ip(IpAddr::V4(v4));
            }
            // RFC 6052 well-known NAT64 prefix 64:ff9b::/96 -> inspect embedded IPv4
            if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
                let v4 = std::net::Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xFF) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xFF) as u8,
                );
                return is_forbidden_ssrf_ip(IpAddr::V4(v4));
            }
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2] == 0x0001) // RFC 8215 Local-Use NAT64 64:ff9b:1::/48
                || (seg[0..4] == [0, 0, 0, 0] && seg[4] == 0xffff && seg[5] == 0) // RFC 2765 SIIT ::ffff:0:0:0/96
                || seg[0] == 0x2002 // RFC 3056 6to4 2002::/16
                || (seg[0] == 0x2001 && seg[1] == 0x0000) // RFC 4380 Teredo 2001:0000::/32
                || (seg[0] == 0x2001 && seg[1] == 0x0002 && seg[2] == 0x0000) // RFC 5180 Benchmarking 2001:2::/48
                || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 Unique Local Address (ULA)
                || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
                || (seg[0] & 0xffc0) == 0xfec0 // fec0::/10 Site-Local (deprecated)
                || (seg[0] == 0x2001 && seg[1] == 0x0db8) // 2001:db8::/32 Documentation
                || (seg[0] == 0x0100 && seg[1] == 0 && seg[2] == 0 && seg[3] == 0) // 100::/64 Discard
        }
    }
}

/// Returns `true` if `ip` is a link-local or cloud-metadata address (`169.254.0.0/16`,
/// `100.100.100.200`, `fe80::/10`, `fd00:ec2::/32`, or IPv4-mapped/IPv4-compatible/NAT64
/// embeddings thereof) that MUST remain permanently blocked even when
/// `--allow-private-stream-brokers` / `allow_private_endpoints_for_test` is enabled.
pub fn is_permanently_blocked_ssrf_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_link_local() // 169.254.0.0/16 (AWS/GCP/Azure IMDS 169.254.169.254)
                || o == [100, 100, 100, 200] // Alibaba Cloud IMDS
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_permanently_blocked_ssrf_ip(IpAddr::V4(v4));
            }
            let seg = v6.segments();
            if seg[0..6] == [0, 0, 0, 0, 0, 0] && !(seg[6] == 0 && seg[7] <= 1) {
                let v4 = std::net::Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xFF) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xFF) as u8,
                );
                return is_permanently_blocked_ssrf_ip(IpAddr::V4(v4));
            }
            if seg[0] == 0x0064 && seg[1] == 0xff9b && seg[2..6] == [0, 0, 0, 0] {
                let v4 = std::net::Ipv4Addr::new(
                    (seg[6] >> 8) as u8,
                    (seg[6] & 0xFF) as u8,
                    (seg[7] >> 8) as u8,
                    (seg[7] & 0xFF) as u8,
                );
                return is_permanently_blocked_ssrf_ip(IpAddr::V4(v4));
            }
            (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 Link-Local
                || (seg[0] == 0xfd00 && seg[1] == 0x0ec2) // AWS IPv6 IMDS fd00:ec2::254
        }
    }
}

/// Returns `true` if `host` is a cloud metadata hostname that MUST remain permanently blocked even
/// when `--allow-private-stream-brokers` / `allow_private_endpoints_for_test` is enabled.
pub fn is_permanently_blocked_ssrf_hostname(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower == "metadata.google.internal"
        || lower == "metadata.goog"
        || lower == "instance-data"
        || lower == "instance-data.ec2.internal"
        || lower == "metadata.azure.internal"
}

/// Returns `true` if `host` is a well-known loopback or cloud metadata hostname blocked by SSRF policy.
pub fn is_forbidden_ssrf_hostname(host: &str) -> bool {
    let lower = host.trim().trim_end_matches('.').to_ascii_lowercase();
    lower.is_empty()
        || lower == "localhost"
        || lower.ends_with(".localhost")
        || lower == "localhost.localdomain"
        || is_permanently_blocked_ssrf_hostname(host)
}

/// Validate a raw host string and optional literal IP against SSRF policy before DNS lookup.
pub fn validate_endpoint_host_syntax_and_policy(
    host: &str,
    port: u16,
    policy: &NetworkEndpointPolicy,
) -> Result<()> {
    let trimmed = host.trim();
    if trimmed.is_empty() || trimmed.len() > 255 {
        return Err(DbError::InvalidArgument("endpoint host is empty or too long".into()));
    }
    if port == 0 {
        return Err(DbError::InvalidArgument("endpoint port must be non-zero".into()));
    }
    if trimmed
        .bytes()
        .any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'/' | b'\\' | b'@' | b'?' | b'#'))
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid characters in endpoint host '{trimmed}'"
        )));
    }
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(trimmed);
    // Permanently block cloud metadata hostnames and link-local/IMDS literal IPs EVEN when
    // `--allow-private-stream-brokers` / `allow_private_endpoints_for_test` is enabled.
    if is_permanently_blocked_ssrf_hostname(unbracketed) {
        return Err(DbError::PermissionDenied(format!(
            "SSRF protection permanently blocked cloud metadata hostname '{trimmed}'"
        )));
    }
    if let Ok(ip) = unbracketed.parse::<IpAddr>()
        && is_permanently_blocked_ssrf_ip(ip)
    {
        return Err(DbError::PermissionDenied(format!(
            "SSRF protection permanently blocked link-local/metadata IP '{ip}'"
        )));
    }
    if !policy.allow_private_endpoints_for_test {
        if is_forbidden_ssrf_hostname(trimmed) {
            return Err(DbError::PermissionDenied(format!(
                "SSRF protection blocked private/metadata hostname '{trimmed}'"
            )));
        }
        if let Ok(ip) = unbracketed.parse::<IpAddr>()
            && is_forbidden_ssrf_ip(ip)
        {
            return Err(DbError::PermissionDenied(format!(
                "SSRF protection blocked private/loopback/metadata IP '{ip}'"
            )));
        }
    }
    Ok(())
}

/// Parse `host:port` (including bracketed IPv6 `[::1]:9092` or optional default port).
pub fn parse_host_port(addr: &str, default_port: Option<u16>) -> Result<(String, u16)> {
    let s = addr.trim();
    if s.is_empty() {
        return Err(DbError::InvalidArgument("empty network endpoint".into()));
    }
    if let Some(rest) = s.strip_prefix('[') {
        let close = rest
            .find(']')
            .ok_or_else(|| DbError::InvalidArgument(format!("invalid IPv6 endpoint '{addr}'")))?;
        let host = &rest[..close];
        let after = &rest[close + 1..];
        let port = if after.is_empty() {
            default_port.ok_or_else(|| {
                DbError::InvalidArgument(format!("endpoint '{addr}' missing port"))
            })?
        } else if let Some(p_str) = after.strip_prefix(':') {
            p_str
                .parse::<u16>()
                .map_err(|_| DbError::InvalidArgument(format!("invalid port in '{addr}'")))?
        } else {
            return Err(DbError::InvalidArgument(format!("invalid endpoint '{addr}'")));
        };
        if host.is_empty() || port == 0 {
            return Err(DbError::InvalidArgument(format!("invalid endpoint '{addr}'")));
        }
        return Ok((host.to_string(), port));
    }
    if let Some((host, p_str)) = s.rsplit_once(':')
        && !host.contains(':')
    {
        let port = p_str
            .parse::<u16>()
            .map_err(|_| DbError::InvalidArgument(format!("invalid port in '{addr}'")))?;
        if host.is_empty() || port == 0 {
            return Err(DbError::InvalidArgument(format!("invalid endpoint '{addr}'")));
        }
        return Ok((host.to_string(), port));
    }
    let port = default_port
        .ok_or_else(|| DbError::InvalidArgument(format!("endpoint '{addr}' missing port")))?;
    Ok((s.to_string(), port))
}

/// How far a failed endpoint connection got. [`DbError`] alone cannot tell an address that is down
/// from a peer that answered and then failed.
#[derive(Debug)]
pub(crate) enum EndpointConnectError {
    /// The host name did not resolve to any address.
    Resolve(String),
    /// There was no TCP connection: refused, unreachable, or not made before the deadline.
    Connect(DbError),
    /// The peer accepted the TCP connection and then sent no data until the deadline. An unfinished
    /// TLS handshake counts as silence too, because its messages carry no data.
    Silent(DbError),
    /// Anything else: endpoint policy, configuration, cancellation, a fault of this machine, or a
    /// peer that did answer.
    Other(DbError),
}

impl From<DbError> for EndpointConnectError {
    fn from(err: DbError) -> Self {
        Self::Other(err)
    }
}

impl From<EndpointConnectError> for DbError {
    fn from(err: EndpointConnectError) -> Self {
        match err {
            EndpointConnectError::Resolve(msg) => DbError::Http(msg),
            EndpointConnectError::Connect(e)
            | EndpointConnectError::Silent(e)
            | EndpointConnectError::Other(e) => e,
        }
    }
}

/// Resolve `host:port` ONCE and validate EVERY resolved IP against SSRF policy so DNS rebinding
/// or dual-record responses can never connect to a private/loopback/metadata IP.
pub fn resolve_and_validate_socket_addrs(
    host: &str,
    port: u16,
    policy: &NetworkEndpointPolicy,
) -> Result<Vec<SocketAddr>> {
    resolve_endpoint(host, port, policy).map_err(DbError::from)
}

/// [`resolve_and_validate_socket_addrs`] with a separate error for a name that does not resolve.
fn resolve_endpoint(
    host: &str,
    port: u16,
    policy: &NetworkEndpointPolicy,
) -> std::result::Result<Vec<SocketAddr>, EndpointConnectError> {
    validate_endpoint_host_syntax_and_policy(host, port, policy)?;
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| {
            EndpointConnectError::Resolve(format!("DNS resolve failed for '{host}:{port}': {e}"))
        })?
        .collect();
    if addrs.is_empty() {
        return Err(EndpointConnectError::Resolve(format!(
            "DNS resolve returned no addresses for '{host}:{port}'"
        )));
    }
    // Permanently block link-local / cloud metadata resolved IPs EVEN when private brokers are allowed.
    for sa in &addrs {
        if is_permanently_blocked_ssrf_ip(sa.ip()) {
            return Err(EndpointConnectError::Other(DbError::PermissionDenied(format!(
                "SSRF protection permanently blocked resolved link-local/metadata IP '{}' for host '{host}'",
                sa.ip()
            ))));
        }
        if !policy.allow_private_endpoints_for_test && is_forbidden_ssrf_ip(sa.ip()) {
            return Err(EndpointConnectError::Other(DbError::PermissionDenied(format!(
                "SSRF protection blocked resolved private/loopback/metadata IP '{}' for host '{host}'",
                sa.ip()
            ))));
        }
    }
    Ok(addrs)
}

/// DNS-rebinding-safe TCP/TLS connector: resolves once, validates all resolved IPs against SSRF
/// policy, connects directly to a validated `SocketAddr`, and optionally upgrades that exact
/// socket to TLS 1.3 via `crate::crypto::tls::TlsClientConfig`.
pub fn connect_validated_stream(
    host: &str,
    port: u16,
    use_tls: bool,
    tls_server_name: Option<&str>,
    tls_cfg: Option<&TlsClientConfig>,
    timeout: Duration,
    policy: &NetworkEndpointPolicy,
) -> Result<MaybeTlsStream> {
    let deadline = Instant::now() + timeout.max(Duration::from_millis(100));
    connect_validated_stream_with_deadline_cancel(
        host,
        port,
        use_tls,
        tls_server_name,
        tls_cfg,
        deadline,
        None,
        policy,
    )
}

/// DNS-rebinding-safe TCP/TLS connector enforcing one overall wall-clock `deadline` (without
/// flooring short remaining budgets at 100 ms) and checking optional `cancel` before/after DNS
/// resolution, before TCP connect, and in 50 ms slices during TLS handshake.
#[allow(clippy::too_many_arguments)]
pub fn connect_validated_stream_with_deadline_cancel(
    host: &str,
    port: u16,
    use_tls: bool,
    tls_server_name: Option<&str>,
    tls_cfg: Option<&TlsClientConfig>,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
    policy: &NetworkEndpointPolicy,
) -> Result<MaybeTlsStream> {
    connect_endpoint(EndpointConnectParams {
        host,
        port,
        use_tls,
        tls_server_name,
        tls_cfg,
        deadline,
        cancel,
        policy,
    })
    .map_err(DbError::from)
}

/// Target, TLS settings and limits of one outbound connection.
pub(crate) struct EndpointConnectParams<'a> {
    pub host: &'a str,
    pub port: u16,
    pub use_tls: bool,
    pub tls_server_name: Option<&'a str>,
    pub tls_cfg: Option<&'a TlsClientConfig>,
    pub deadline: Instant,
    pub cancel: Option<&'a AtomicBool>,
    pub policy: &'a NetworkEndpointPolicy,
}

/// [`connect_validated_stream_with_deadline_cancel`] that reports how far a failed attempt got.
pub(crate) fn connect_endpoint(
    params: EndpointConnectParams<'_>,
) -> std::result::Result<MaybeTlsStream, EndpointConnectError> {
    let EndpointConnectParams {
        host,
        port,
        use_tls,
        tls_server_name,
        tls_cfg,
        deadline,
        cancel,
        policy,
    } = params;
    let cancelled =
        || EndpointConnectError::Other(DbError::QueryCancelled("connection cancelled".into()));
    let connect_timed_out = || {
        EndpointConnectError::Connect(DbError::Timeout(format!(
            "TCP connect to '{host}:{port}' exceeded deadline"
        )))
    };
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(cancelled());
    }
    if Instant::now() >= deadline {
        return Err(connect_timed_out());
    }
    let addrs = resolve_endpoint(host, port, policy)?;
    let mut tcp_opt = None;
    let mut last_err = None;
    for sa in addrs {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return Err(cancelled());
        }
        if is_permanently_blocked_ssrf_ip(sa.ip())
            || (!policy.allow_private_endpoints_for_test && is_forbidden_ssrf_ip(sa.ip()))
        {
            return Err(EndpointConnectError::Other(DbError::PermissionDenied(format!(
                "SSRF protection blocked connection to {}",
                sa.ip()
            ))));
        }
        let Some(rem) = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
        else {
            return Err(connect_timed_out());
        };
        match TcpStream::connect_timeout(&sa, rem.max(Duration::from_millis(1))) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
            return cancelled();
        }
        if Instant::now() >= deadline
            || last_err.as_ref().is_some_and(|e| {
                matches!(
                    e.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                )
            })
        {
            return EndpointConnectError::Connect(DbError::Timeout(format!(
                "TCP connect to '{host}:{port}' timed out: {}",
                last_err
                    .map(|e| e.to_string())
                    .unwrap_or_else(|| "deadline exceeded".into())
            )));
        }
        // Other errors, such as no free file descriptor or local port, belong to this machine and
        // say nothing about the address.
        let address_down = last_err.as_ref().is_some_and(|e| {
            matches!(
                e.kind(),
                std::io::ErrorKind::ConnectionRefused
                    | std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::ConnectionAborted
                    | std::io::ErrorKind::HostUnreachable
                    | std::io::ErrorKind::NetworkUnreachable
            )
        });
        let err = DbError::Http(format!(
            "TCP connect to '{host}:{port}' failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "timeout".into())
        ));
        if address_down {
            EndpointConnectError::Connect(err)
        } else {
            EndpointConnectError::Other(err)
        }
    })?;
    if cancel.is_some_and(|c| c.load(Ordering::Acquire)) {
        return Err(cancelled());
    }
    let Some(rem_after_connect) = deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
    else {
        return Err(EndpointConnectError::Silent(DbError::Timeout(format!(
            "connection to '{host}:{port}' exceeded deadline"
        ))));
    };
    let sock_timeout = rem_after_connect.max(Duration::from_millis(1));
    let _ = tcp.set_nodelay(true);
    let _ = tcp.set_read_timeout(Some(sock_timeout));
    let _ = tcp.set_write_timeout(Some(sock_timeout));
    if use_tls {
        let sni = tls_server_name.unwrap_or(host);
        let tls = match tls_cfg {
            Some(c) => c.clone(),
            None => TlsClientConfig::from_pem_files(None, None, None)?,
        };
        tls.connect_with_deadline_cancel(sni, tcp, deadline, cancel)
            .map_err(|e| match e {
                DbError::Timeout(_) => EndpointConnectError::Silent(e),
                other => EndpointConnectError::Other(other),
            })
    } else {
        Ok(MaybeTlsStream::Plain(tcp))
    }
}

/// Crash-safe atomic file write with strict `0600` permissions, symlink rejection, and fsync.
pub fn write_atomic_0600(path: &Path, bytes: &[u8]) -> Result<()> {
    write_atomic_0600_staged(path, bytes, || Ok(()))
}

fn write_atomic_0600_staged(
    path: &Path,
    bytes: &[u8],
    before_publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(DbError::PermissionDenied(format!(
            "refusing to write through symlink '{}'",
            path.display()
        )));
    }
    if path.is_dir() {
        return Err(DbError::Storage("checkpoint path is a directory".into()));
    }
    let fname = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("state.bin");
    let seq = STREAMING_TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(
        ".{fname}.{}.{}.{}.tmp",
        std::process::id(),
        seq,
        now_unix_nanos()
    ));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.open(&tmp)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = file.set_permissions(fs::Permissions::from_mode(0o600)) {
            drop(file);
            let _ = fs::remove_file(&tmp);
            return Err(DbError::Io(e));
        }
    }
    if let Err(e) = file.write_all(bytes).and_then(|()| file.sync_all()) {
        drop(file);
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    drop(file);
    // Finish writing and synchronizing the replacement before asking a
    // broker to retire messages. On rejection leave the old file intact.
    if let Err(e) = before_publish() {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(DbError::Io(e));
    }
    let _ = crate::storage::kernel_io::sync_dir(parent);
    Ok(())
}

/// Bounded file read rejecting symlinks and oversized payloads before allocating.
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() {
        return Err(DbError::PermissionDenied(format!(
            "refusing to read symlink '{}'",
            path.display()
        )));
    }
    if !meta.is_file() {
        return Err(DbError::InvalidArgument(format!(
            "expected regular file at '{}'",
            path.display()
        )));
    }
    if meta.len() as usize > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "state file '{}' ({} bytes) exceeds max allowed {} bytes",
            path.display(),
            meta.len(),
            max_bytes
        )));
    }
    let f = File::open(path)?;
    let mut buf = Vec::with_capacity((meta.len() as usize).min(max_bytes));
    f.take((max_bytes as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > max_bytes {
        return Err(DbError::PayloadTooLarge(format!(
            "state file '{}' exceeded max allowed {} bytes",
            path.display(),
            max_bytes
        )));
    }
    Ok(buf)
}

/// Persist an integrity-checked (CRC32C) and optionally KMS-AEAD-encrypted binary envelope
/// atomically with `0600` permissions:
/// `[magic: 6B][flags: 1B (0=plain, 1=KMS AEAD)][version: 1B (1)][body_len: u32 LE][crc32c: u32 LE][body]`.
///
/// Fails closed with `PermissionDenied` if `contains_secrets == true` and `keyring.is_none()`.
pub fn save_sealed_envelope(
    path: &Path,
    magic: &[u8; 6],
    aad: &[u8],
    payload: &[u8],
    keyring: Option<&KeyRing>,
    contains_secrets: bool,
) -> Result<()> {
    save_sealed_envelope_staged(path, magic, aad, payload, keyring, contains_secrets, || Ok(()))
}

pub(crate) fn save_sealed_envelope_staged(
    path: &Path,
    magic: &[u8; 6],
    aad: &[u8],
    payload: &[u8],
    keyring: Option<&KeyRing>,
    contains_secrets: bool,
    before_publish: impl FnOnce() -> Result<()>,
) -> Result<()> {
    let out = encode_sealed_envelope(magic, aad, payload, keyring, contains_secrets)?;
    write_atomic_0600_staged(path, &out, before_publish)
}

/// Shared on-disk and object-store representation.
pub(crate) fn encode_sealed_envelope(
    magic: &[u8; 6],
    aad: &[u8],
    payload: &[u8],
    keyring: Option<&KeyRing>,
    contains_secrets: bool,
) -> Result<Vec<u8>> {
    if contains_secrets && keyring.is_none() {
        return Err(DbError::PermissionDenied(
            "refusing to persist plaintext credentials without a KMS KeyRing".into(),
        ));
    }
    let (flags, body): (u8, Vec<u8>) = match keyring {
        Some(kr) => (1u8, kr.encrypt(aad, payload)?),
        None => (0u8, payload.to_vec()),
    };
    let body_len = u32::try_from(body.len())
        .map_err(|_| DbError::PayloadTooLarge("sealed envelope exceeds u32 length".into()))?;
    let mut header = [0u8; 12];
    header[0..6].copy_from_slice(magic);
    header[6] = flags;
    header[7] = 1; // version 1
    header[8..12].copy_from_slice(&body_len.to_le_bytes());
    let checksum = crc32c_append(crc32c(&header), &body);

    let mut out = Vec::with_capacity(16 + body.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&checksum.to_le_bytes());
    out.extend_from_slice(&body);
    Ok(out)
}

/// Load and verify an envelope written by [`save_sealed_envelope`].
pub fn load_sealed_envelope(
    path: &Path,
    expected_magic: &[u8; 6],
    aad: &[u8],
    keyring: Option<&KeyRing>,
    max_bytes: usize,
) -> Result<Vec<u8>> {
    let raw = read_bounded_file(path, max_bytes)?;
    decode_sealed_envelope(&raw, expected_magic, aad, keyring)
}

pub(crate) fn decode_sealed_envelope(
    raw: &[u8],
    expected_magic: &[u8; 6],
    aad: &[u8],
    keyring: Option<&KeyRing>,
) -> Result<Vec<u8>> {
    if raw.len() < 16 {
        return Err(DbError::Corruption("truncated streaming state envelope".into()));
    }
    if &raw[0..6] != expected_magic {
        return Err(DbError::Corruption(format!(
            "invalid streaming state magic: expected {:?}, got {:?}",
            expected_magic,
            &raw[0..6]
        )));
    }
    let flags = raw[6];
    let version = raw[7];
    if version != 1 {
        return Err(DbError::Corruption(format!(
            "unsupported streaming state version {version}"
        )));
    }
    let body_len = u32::from_le_bytes(raw[8..12].try_into().unwrap()) as usize;
    let expected_crc = u32::from_le_bytes(raw[12..16].try_into().unwrap());
    if 16usize.checked_add(body_len) != Some(raw.len()) {
        return Err(DbError::Corruption(format!(
            "streaming state envelope length mismatch: declared {body_len}, actual {}",
            raw.len().saturating_sub(16)
        )));
    }
    let body = &raw[16..];
    let actual_crc = crc32c_append(crc32c(&raw[0..12]), body);
    if actual_crc != expected_crc {
        return Err(DbError::Corruption(format!(
            "streaming state CRC32C mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
        )));
    }
    match flags {
        0 => {
            if keyring.is_some() {
                return Err(DbError::PermissionDenied(
                    "plaintext streaming state file rejected while KMS KeyRing is configured (TDE downgrade protection)".into(),
                ));
            }
            Ok(body.to_vec())
        }
        1 => {
            let kr = keyring.ok_or_else(|| {
                DbError::PermissionDenied(
                    "streaming state file is KMS-encrypted and requires a KeyRing".into(),
                )
            })?;
            kr.decrypt(aad, body)
        }
        other => Err(DbError::Corruption(format!(
            "unknown streaming state envelope flags {other}"
        ))),
    }
}

/// One published real-time CDC / `NOTIFY` event.
#[derive(Debug, Clone)]
pub struct StreamEvent {
    pub seq_id: u64,
    pub timestamp_ns: u64,
    pub channel: String,
    pub payload: String,
}

impl StreamEvent {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("seq_id".into(), JsonValue::Int(self.seq_id as i64));
        m.insert("timestamp_ns".into(), JsonValue::Int(self.timestamp_ns as i64));
        m.insert("channel".into(), JsonValue::String(self.channel.clone()));
        m.insert("payload".into(), JsonValue::String(self.payload.clone()));
        JsonValue::Object(m)
    }
}

/// Declarative database trigger firing a `NOTIFY` event when matching telemetry arrives.
#[derive(Debug, Clone)]
pub struct TriggerDef {
    pub trigger_name: String,
    pub table_name: String,
    pub field_name: String,
    pub expected_value: String,
    pub notify_channel: String,
    pub created_ns: u64,
}

impl TriggerDef {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "trigger_name".into(),
            JsonValue::String(self.trigger_name.clone()),
        );
        m.insert("table_name".into(), JsonValue::String(self.table_name.clone()));
        m.insert("field_name".into(), JsonValue::String(self.field_name.clone()));
        m.insert(
            "expected_value".into(),
            JsonValue::String(self.expected_value.clone()),
        );
        m.insert(
            "notify_channel".into(),
            JsonValue::String(self.notify_channel.clone()),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            trigger_name: v
                .get("trigger_name")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::InvalidArgument("trigger missing trigger_name".into()))?
                .to_string(),
            table_name: v
                .get("table_name")
                .and_then(|x| x.as_str())
                .unwrap_or("spans")
                .to_ascii_lowercase(),
            field_name: v
                .get("field_name")
                .and_then(|x| x.as_str())
                .unwrap_or("status")
                .to_string(),
            expected_value: v
                .get("expected_value")
                .and_then(|x| x.as_str())
                .unwrap_or("ERROR")
                .to_string(),
            notify_channel: v
                .get("notify_channel")
                .and_then(|x| x.as_str())
                .unwrap_or("alerts")
                .to_string(),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// Structured cursor error returned by [`EventBus::poll_checked`] when a consumer's
/// `since_seq` cannot be served without silent event loss.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StreamCursorError {
    /// One or more events after `since_seq` were evicted from the bounded ring before being read.
    Gap {
        since_seq: u64,
        oldest_seq: u64,
        head_seq: u64,
        dropped_count: u64,
    },
    /// `since_seq` is ahead of the bus's current `head_seq` (for example after a process restart).
    StaleReset {
        since_seq: u64,
        head_seq: u64,
        oldest_seq: Option<u64>,
    },
}

impl std::fmt::Display for StreamCursorError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Gap {
                since_seq,
                oldest_seq,
                head_seq,
                dropped_count,
            } => write!(
                f,
                "stream cursor gap: {dropped_count} event(s) dropped after seq {since_seq} (oldest_seq={oldest_seq}, head_seq={head_seq})"
            ),
            Self::StaleReset {
                since_seq,
                head_seq,
                ..
            } => write!(
                f,
                "stream cursor reset: since_seq {since_seq} exceeds current head_seq {head_seq}"
            ),
        }
    }
}

const EVENT_BUS_HWM_STRIDE: u64 = 1024;

struct EventBusState {
    head_seq: u64,
    evicted_through: u64,
    persisted_ceiling: u64,
    /// The last `open:<ceiling>` write failed and no later write has succeeded yet.
    ceiling_write_failing: bool,
    events: VecDeque<StreamEvent>,
}

/// Bounded in-memory Change Data Capture (CDC) & `LISTEN`/`NOTIFY` ring broker.
pub struct EventBus {
    inner: Mutex<EventBusState>,
    capacity: usize,
    hwm_path: Option<PathBuf>,
}

impl EventBus {
    pub fn new(capacity: usize) -> Self {
        Self::with_initial_seq(capacity, 0)
    }

    pub fn with_initial_seq(capacity: usize, initial_seq: u64) -> Self {
        Self::with_persistence(capacity, initial_seq, None)
    }

    pub fn with_persistence(
        capacity: usize,
        initial_seq: u64,
        hwm_path: Option<PathBuf>,
    ) -> Self {
        Self {
            inner: Mutex::new(EventBusState {
                head_seq: initial_seq,
                evicted_through: initial_seq,
                persisted_ceiling: initial_seq,
                ceiling_write_failing: false,
                events: VecDeque::with_capacity(capacity.min(4096)),
            }),
            capacity: capacity.max(64),
            hwm_path,
        }
    }

    /// Parse persisted `.cdc_seq_hwm` content (`clean:<n>`, `open:<ceiling>`, or legacy `<n>`).
    pub fn parse_persisted_hwm(raw: &str) -> u64 {
        let trimmed = raw.trim();
        let num = trimmed
            .strip_prefix("clean:")
            .or_else(|| trimmed.strip_prefix("open:"))
            .unwrap_or(trimmed);
        num.trim().parse::<u64>().unwrap_or(0)
    }

    pub fn head_seq(&self) -> u64 {
        self.inner.lock().unwrap().head_seq
    }

    /// `true` while the durable `open:<ceiling>` reservation cannot be written. Ids issued in
    /// that state are above the last durable ceiling and can be issued again after a crash.
    pub fn hwm_persist_failing(&self) -> bool {
        self.inner.lock().unwrap().ceiling_write_failing
    }

    /// Atomically persist the exact clean-shutdown high-water mark so clean restarts continue
    /// at `head_seq + 1` while unclean crashes (`kill -9` / OOM) advance past the pre-allocated
    /// `open:<ceiling>` stride and never reuse pre-crash sequence numbers.
    pub fn persist_clean_hwm(&self) {
        let Some(ref path) = self.hwm_path else {
            return;
        };
        let mut guard = self.inner.lock().unwrap();
        if guard.head_seq > 0 {
            let _ = write_atomic_0600(path, format!("clean:{}\n", guard.head_seq).as_bytes());
            guard.persisted_ceiling = guard.head_seq;
        }
    }

    pub fn publish(&self, channel: &str, payload: String) -> StreamEvent {
        let mut guard = self.inner.lock().unwrap();
        let next_seq = guard.head_seq + 1;
        if let Some(ref path) = self.hwm_path
            && next_seq > guard.persisted_ceiling
        {
            let new_ceiling = next_seq.saturating_add(EVENT_BUS_HWM_STRIDE - 1);
            match write_atomic_0600(path, format!("open:{new_ceiling}\n").as_bytes()) {
                Ok(()) => {
                    guard.persisted_ceiling = new_ceiling;
                    guard.ceiling_write_failing = false;
                }
                Err(e) => {
                    // The event is still published. Every later publish retries the write, so
                    // report only the first failure of each failing streak.
                    if !guard.ceiling_write_failing {
                        guard.ceiling_write_failing = true;
                        eprintln!(
                            "trajectdb: cannot persist CDC sequence ceiling '{}': {e}; CDC ids above {} are not durable and can be issued again after a crash",
                            path.display(),
                            guard.persisted_ceiling
                        );
                    }
                }
            }
        }
        guard.head_seq = next_seq;
        let evt = StreamEvent {
            seq_id: guard.head_seq,
            timestamp_ns: now_unix_nanos(),
            channel: channel.to_string(),
            payload,
        };
        if guard.events.len() >= self.capacity
            && let Some(dropped) = guard.events.pop_front()
        {
            guard.evicted_through = guard.evicted_through.max(dropped.seq_id);
        }
        guard.events.push_back(evt.clone());
        evt
    }

    pub fn poll_retained(&self, channel: Option<&str>, limit: usize) -> Vec<StreamEvent> {
        let guard = self.inner.lock().unwrap();
        guard
            .events
            .iter()
            .filter(|e| channel.is_none_or(|ch| ch == "*" || e.channel == ch))
            .take(limit.clamp(1, 1000))
            .cloned()
            .collect()
    }

    pub fn poll_checked(
        &self,
        channel: Option<&str>,
        since_seq: u64,
        limit: usize,
    ) -> std::result::Result<Vec<StreamEvent>, StreamCursorError> {
        self.poll_checked_with_head(channel, since_seq, limit)
            .map(|(events, _)| events)
    }

    /// [`Self::poll_checked`] that also returns `head_seq` read under the same lock as the page.
    /// When the page holds fewer events than the clamped limit, every event with an id at or
    /// below that head that matches `channel` is in the page, so a consumer can move its cursor
    /// to the head without skipping an event published while the response was being built.
    pub fn poll_checked_with_head(
        &self,
        channel: Option<&str>,
        since_seq: u64,
        limit: usize,
    ) -> std::result::Result<(Vec<StreamEvent>, u64), StreamCursorError> {
        let guard = self.inner.lock().unwrap();
        if since_seq > guard.head_seq {
            return Err(StreamCursorError::StaleReset {
                since_seq,
                head_seq: guard.head_seq,
                oldest_seq: guard.events.front().map(|e| e.seq_id),
            });
        }
        if since_seq < guard.evicted_through {
            let oldest_seq = guard
                .events
                .front()
                .map(|e| e.seq_id)
                .unwrap_or(guard.evicted_through + 1);
            return Err(StreamCursorError::Gap {
                since_seq,
                oldest_seq,
                head_seq: guard.head_seq,
                dropped_count: guard.evicted_through.saturating_sub(since_seq),
            });
        }
        let events: Vec<StreamEvent> = guard
            .events
            .iter()
            .filter(|e| e.seq_id > since_seq)
            .filter(|e| channel.is_none_or(|ch| ch == "*" || e.channel == ch))
            .take(limit.clamp(1, 1000))
            .cloned()
            .collect();
        Ok((events, guard.head_seq))
    }

    pub fn poll(&self, channel: Option<&str>, since_seq: u64, limit: usize) -> Vec<StreamEvent> {
        match self.poll_checked(channel, since_seq, limit) {
            Ok(evts) => evts,
            Err(StreamCursorError::Gap { .. }) if since_seq == 0 => {
                self.poll_retained(channel, limit)
            }
            Err(_) => Vec::new(),
        }
    }
}
