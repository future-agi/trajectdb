//! Production Distributed Cluster Coordinator (v0.3):
//! - Consistent-Hash Write Routing (canonicalized `trace_id` / `user_id` / `session_id`)
//! - **Parallel Multi-Shard Writes** with deterministic per-shard `Idempotency-Key` derivation
//!   and OTLP `partialSuccess.rejectedSpans` reporting
//! - **Persistent HTTP/1.1 Keep-Alive** (both inbound client connections AND outbound `ShardConnPool`!)
//! - **Real HTTP/1.1 Response Framing** (`Content-Length` + `Transfer-Encoding: chunked` + bounded fan-in cap -> HTTP 413)
//! - **Fast Connect Timeouts** (`TcpStream::connect_timeout`) + **Background Shard Health Prober & Outlier-Ejection Circuit Breaker**
//! - **Background Raft Control-Plane Watcher** (lease-cached reads + fail-closed quorum-enforced writes)
//! - **Full Cluster Route Parity:** SQL `/api/v1/query`, **Arrow IPC** `/api/v1/flight/query` & `/api/v1/flight/rl`
//!   (and `/api/v1/arrow/*`), **Zstd Parquet v2** `/api/v1/export/parquet`, and **ClickHouse HTTP** `GET/POST /` (JSON/NDJSON/CSV/TSV/Pretty)
//! - **Top-K Pushdown** (`LIMIT offset + limit` pushed to shards for non-grouped `ORDER BY ... LIMIT`) + two-phase distributed re-aggregation
//! - **Coordinator Auth** on `/api/v1/cluster/topology` & `/metrics` + dedicated plaintext `--health-bind` probe port + graceful drain & worker join!

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant};

use crate::cluster::ddsketch::DdSketch;
use crate::cluster::hll::HllSketch;
use crate::cluster::multi_raft::ShardLeaderRouter;
use crate::cluster::raft_net::{ClusterCatalogCommand, NetworkedRaftNode};
use crate::cluster::rebalancer::{ActiveMigration, RebalancePhase};
use crate::cluster::sharding::ConsistentHashRing;
use crate::cluster::shuffle::ShuffleExchange;
use crate::codec::arrow_parquet::{
    stream_arrow_ipc_chunks, stream_merged_arrow_ipc, stream_zstd_parquet_chunks,
};
use crate::codec::json::{self, JsonValue};
use crate::crypto::blake3;
use crate::crypto::tls::{connect_tls_client, MaybeTlsStream, TlsClientConfig, TlsServerConfig};
use crate::error::{DbError, Result};
use crate::model::eval::EvalScore;
use crate::model::ids::{now_unix_nanos, SpanId, TraceId};
use crate::model::span::Span;
use crate::server::http::{
    read_bounded_line, read_http_request_from_reader, update_socket_deadline, write_http_response,
    HttpRequest, HttpResponse,
};

const MAX_KEEPALIVE_REQUESTS: usize = 1000;
const KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const SHARD_POOL_IDLE_TTL: Duration = Duration::from_secs(25);
const MAX_FANOUT_WORKERS: usize = 32;
const SHARD_POOL_MAX_PER_ENDPOINT: usize = 8;
const CIRCUIT_BREAKER_EJECT_SECS: u64 = 10;
const CIRCUIT_BREAKER_FAIL_THRESHOLD: u32 = 2;

type ScoreWritePolicyResult = std::result::Result<Option<(String, Option<String>)>, (u16, String)>;
type ShardHttpOutcome = (u32, Result<(u16, Vec<u8>)>);

/// Role-level write & tenant-scope policy enforced by the Coordinator BEFORE routing writes
/// (including direct Multi-Raft quorum proposals that bypass shard HTTP RBAC!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoordinatorApiKeyPolicy {
    pub role: String,
    pub key_hash: [u8; 32],
    pub is_admin: bool,
    pub can_write: bool,
    /// Map of lowercase tenant column (`project_id`, `org_id`, `workspace_id`, `user_id`, `session_id`)
    /// to allowed tenant values for this API key. Empty means unscoped.
    pub tenant_scopes: BTreeMap<String, Vec<String>>,
}

impl CoordinatorApiKeyPolicy {
    pub fn new(
        role: impl Into<String>,
        raw_key: &str,
        is_admin: bool,
        can_write: bool,
        tenant_scopes: BTreeMap<String, Vec<String>>,
    ) -> Self {
        Self {
            role: role.into(),
            key_hash: blake3::hash(raw_key.trim().as_bytes()),
            is_admin,
            can_write,
            tenant_scopes,
        }
    }

    pub fn with_scope(mut self, column: impl Into<String>, value: impl Into<String>) -> Self {
        self.tenant_scopes
            .entry(column.into().to_ascii_lowercase())
            .or_default()
            .push(value.into());
        self
    }

    fn matches_hash(&self, candidate: &[u8; 32]) -> bool {
        let mut diff = 0u8;
        for (a, b) in self.key_hash.iter().zip(candidate.iter()) {
            diff |= a ^ b;
        }
        diff == 0
    }
}

fn role_is_readonly_name(lower_role: &str) -> bool {
    matches!(
        lower_role,
        "analyst" | "reader" | "readonly" | "viewer" | "auditor"
    ) || lower_role.starts_with("ro_")
        || lower_role.starts_with("read_")
        || lower_role.ends_with("_readonly")
}

/// Parse `--api-keys-file` contents into structured `CoordinatorApiKeyPolicy` records.
///
/// Supports BOTH:
/// 1. Standard TrajectDB line syntax:
///    - `admin:secret_key`
///    - `analyst:ro_key` (inferred `can_write = false`!)
///    - `tenant_writer:key_a:project_id=tenant_a,org_id=org_1` (optional 3rd metadata field!)
///    - `ro_tenant:key_ro:can_write=false,project_id=tenant_a`
///    - `<raw_key>` (legacy unnamed key; first unnamed key is admin)
/// 2. JSON array or JSON-lines objects:
///    `{"role":"tenant_a","api_key":"sk-...","can_write":true,"project_id":"tenant_a"}`
pub fn parse_api_keys_file_for_coordinator(content: &str) -> Result<Vec<CoordinatorApiKeyPolicy>> {
    let trimmed_all = content.trim();
    if trimmed_all.is_empty() {
        return Ok(Vec::new());
    }
    if trimmed_all.starts_with('[') {
        let val = json::parse(trimmed_all)?;
        let arr = val.as_array().ok_or_else(|| {
            DbError::InvalidArgument("api-keys JSON must be an array of key policy objects".into())
        })?;
        let mut out = Vec::with_capacity(arr.len());
        for item in arr {
            out.push(parse_api_key_policy_json(item)?);
        }
        return Ok(out);
    }

    let mut out = Vec::new();
    let mut unnamed_idx = 0usize;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('{') {
            let val = json::parse(trimmed)?;
            out.push(parse_api_key_policy_json(&val)?);
            continue;
        }
        let parts: Vec<&str> = trimmed.splitn(3, ':').collect();
        match parts.as_slice() {
            [role_raw, key_raw, meta_raw]
                if !role_raw.trim().is_empty() && !key_raw.trim().is_empty() =>
            {
                let role = role_raw.trim().to_ascii_lowercase();
                let mut is_admin = matches!(role.as_str(), "admin" | "superuser" | "root");
                let mut can_write = !role_is_readonly_name(&role);
                let mut scopes: BTreeMap<String, Vec<String>> = BTreeMap::new();
                for kv in meta_raw.split([',', ';']) {
                    let kv = kv.trim();
                    if kv.is_empty() {
                        continue;
                    }
                    if let Some((k, v)) = kv.split_once('=') {
                        let kl = k.trim().to_ascii_lowercase();
                        let vt = v.trim();
                        if vt.is_empty() {
                            continue;
                        }
                        match kl.as_str() {
                            "can_write" | "write" => {
                                can_write = matches!(
                                    vt.to_ascii_lowercase().as_str(),
                                    "true" | "1" | "yes"
                                );
                            }
                            "read_only" | "readonly" => {
                                if matches!(vt.to_ascii_lowercase().as_str(), "true" | "1" | "yes")
                                {
                                    can_write = false;
                                }
                            }
                            "is_admin" | "admin" => {
                                is_admin = matches!(
                                    vt.to_ascii_lowercase().as_str(),
                                    "true" | "1" | "yes"
                                );
                            }
                            "project_id" | "org_id" | "organization_id" | "workspace_id"
                            | "user_id" | "session_id" => {
                                let canon_col = if kl == "organization_id" {
                                    "org_id".to_string()
                                } else {
                                    kl
                                };
                                for item in vt.split('|').map(str::trim).filter(|s| !s.is_empty()) {
                                    scopes
                                        .entry(canon_col.clone())
                                        .or_default()
                                        .push(item.to_string());
                                }
                            }
                            _ => {}
                        }
                    }
                }
                out.push(CoordinatorApiKeyPolicy::new(
                    role,
                    key_raw.trim(),
                    is_admin,
                    can_write,
                    scopes,
                ));
            }
            [role_raw, key_raw]
                if !role_raw.trim().is_empty() && !key_raw.trim().is_empty() =>
            {
                let role = role_raw.trim().to_ascii_lowercase();
                let is_admin = matches!(role.as_str(), "admin" | "superuser" | "root");
                let can_write = !role_is_readonly_name(&role);
                out.push(CoordinatorApiKeyPolicy::new(
                    role,
                    key_raw.trim(),
                    is_admin,
                    can_write,
                    BTreeMap::new(),
                ));
            }
            _ => {
                let is_admin = unnamed_idx == 0;
                unnamed_idx += 1;
                let role = if is_admin {
                    "admin".to_string()
                } else {
                    format!("key_{unnamed_idx}")
                };
                out.push(CoordinatorApiKeyPolicy::new(
                    role,
                    trimmed,
                    is_admin,
                    true,
                    BTreeMap::new(),
                ));
            }
        }
    }
    Ok(out)
}

fn parse_api_key_policy_json(v: &JsonValue) -> Result<CoordinatorApiKeyPolicy> {
    let raw_key = v
        .get("api_key")
        .or_else(|| v.get("key"))
        .and_then(|x| x.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DbError::InvalidArgument("api-key policy JSON missing 'api_key'".into()))?;
    let role = v
        .get("role")
        .or_else(|| v.get("name"))
        .and_then(|x| x.as_str())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "writer".into());
    let is_admin = v
        .get("is_admin")
        .or_else(|| v.get("admin"))
        .and_then(|x| x.as_bool())
        .unwrap_or(matches!(role.as_str(), "admin" | "superuser" | "root"));
    let can_write = v
        .get("can_write")
        .and_then(|x| x.as_bool())
        .or_else(|| {
            v.get("read_only")
                .or_else(|| v.get("readonly"))
                .and_then(|x| x.as_bool())
                .map(|ro| !ro)
        })
        .unwrap_or_else(|| !role_is_readonly_name(&role));
    let mut scopes: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (src, dst) in [
        ("project_id", "project_id"),
        ("org_id", "org_id"),
        ("organization_id", "org_id"),
        ("workspace_id", "workspace_id"),
        ("user_id", "user_id"),
        ("session_id", "session_id"),
    ] {
        if let Some(val) = v.get(src) {
            if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                scopes.entry(dst.into()).or_default().push(s.to_string());
            } else if let Some(arr) = val.as_array() {
                for it in arr {
                    if let Some(s) = it.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        scopes.entry(dst.into()).or_default().push(s.to_string());
                    }
                }
            }
        }
    }
    if let Some(obj) = v.get("tenant_scopes").and_then(|x| x.as_object()) {
        for (k, val) in obj {
            let kl = k.trim().to_ascii_lowercase();
            if let Some(s) = val.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                scopes.entry(kl).or_default().push(s.to_string());
            } else if let Some(arr) = val.as_array() {
                for it in arr {
                    if let Some(s) = it.as_str().map(str::trim).filter(|s| !s.is_empty()) {
                        scopes.entry(kl.clone()).or_default().push(s.to_string());
                    }
                }
            }
        }
    }
    Ok(CoordinatorApiKeyPolicy::new(
        role, raw_key, is_admin, can_write, scopes,
    ))
}

/// Production configuration for the Distributed Cluster Coordinator.
#[derive(Clone)]
pub struct CoordinatorConfig {
    pub bind_addr: String,
    /// Optional dedicated plaintext probe/metrics listener (e.g., `0.0.0.0:8081`) so Kubernetes
    /// kubelet probes and Prometheus work cleanly even when `bind_addr` enforces mTLS.
    pub health_bind_addr: Option<String>,
    /// Fixed HTTP worker thread pool size (default 32, clamped 4..=256).
    pub workers: usize,
    pub server_tls: Option<TlsServerConfig>,
    pub client_tls: Option<TlsClientConfig>,
    /// Dedicated inter-shard mutual-TLS (mTLS) client config using `connect_tls_client`.
    pub mtls_client: Option<TlsClientConfig>,
    /// Dedicated mTLS client config for polling Raft `/topology` endpoints using the Raft CA
    /// (isolated from the shard-mesh CA and external client CA). Falls back to `client_tls` if unset.
    pub raft_client_tls: Option<TlsClientConfig>,
    pub control_plane: Option<Arc<NetworkedRaftNode>>,
    /// Optional Multi-Raft per-shard quorum leader router (`ShardLeaderRouter`) for automatic
    /// leader discovery, quorum-replicated span ingest, and transparent leader failover!
    pub multi_raft_router: Option<Arc<ShardLeaderRouter>>,
    /// Optional external Raft control-plane topology HTTP/HTTPS endpoints (`GET <url>/topology`)
    /// for stateless HPA Coordinators that watch a dedicated Raft StatefulSet without voting!
    pub raft_http_endpoints: Vec<String>,
    /// BLAKE3 hashes of API keys required to access Coordinator-owned endpoints (`/api/v1/cluster/topology`, `/metrics`).
    pub api_key_hashes: Vec<[u8; 32]>,
    /// BLAKE3 hashes of privileged admin API keys permitted to invoke mutating cluster control ops (`/api/v1/cluster/rebalance`).
    pub admin_api_key_hashes: Vec<[u8; 32]>,
    /// Optional structured role/write/tenant-scope policies parsed from `--api-keys-file` so
    /// Coordinator enforces `can_write` + tenant write-scope isolation BEFORE proposing to Multi-Raft quorum!
    pub api_key_policies: Vec<CoordinatorApiKeyPolicy>,
    /// Maximum aggregate response bytes buffered across shards in a single scatter-gather query (default 64 MiB -> HTTP 413).
    pub max_fanin_bytes: usize,
    /// Outbound TCP connect timeout per shard endpoint (default 1500 ms — prevents 75-130s OS SYN hangs!).
    pub shard_connect_timeout_ms: u64,
    /// Interval between background `/health` probes of shard endpoints (default 2000 ms).
    pub health_probe_interval_ms: u64,
    /// Optional local state directory for crash-atomic persistence of `ActiveMigration`
    /// (`<state_dir>/active_migration.json`) across coordinator restarts.
    pub state_dir: Option<PathBuf>,
}

impl CoordinatorConfig {
    pub fn new(bind_addr: impl Into<String>) -> Self {
        Self {
            bind_addr: bind_addr.into(),
            health_bind_addr: None,
            workers: 32,
            server_tls: None,
            client_tls: None,
            mtls_client: None,
            raft_client_tls: None,
            control_plane: None,
            multi_raft_router: None,
            raft_http_endpoints: Vec::new(),
            api_key_hashes: Vec::new(),
            admin_api_key_hashes: Vec::new(),
            api_key_policies: Vec::new(),
            max_fanin_bytes: 64 * 1024 * 1024,
            shard_connect_timeout_ms: 1500,
            health_probe_interval_ms: 2000,
            state_dir: None,
        }
    }

    pub fn with_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(dir.into());
        self
    }

    /// Configure structured API key policies (`can_write`, `is_admin`, `tenant_scopes`),
    /// automatically registering their hashes in `api_key_hashes` & `admin_api_key_hashes`.
    pub fn with_api_key_policies(mut self, policies: Vec<CoordinatorApiKeyPolicy>) -> Self {
        for p in &policies {
            if !self.api_key_hashes.contains(&p.key_hash) {
                self.api_key_hashes.push(p.key_hash);
            }
            if p.is_admin && !self.admin_api_key_hashes.contains(&p.key_hash) {
                self.admin_api_key_hashes.push(p.key_hash);
            }
        }
        self.api_key_policies = policies;
        self
    }

    /// Load role/write/tenant-scope policies directly from a `--api-keys-file` path.
    pub fn with_api_keys_file(self, path: impl AsRef<Path>) -> Result<Self> {
        let content = fs::read_to_string(path.as_ref()).map_err(|e| {
            DbError::InvalidArgument(format!(
                "failed reading coordinator api-keys file '{}': {e}",
                path.as_ref().display()
            ))
        })?;
        let policies = parse_api_keys_file_for_coordinator(&content)?;
        Ok(self.with_api_key_policies(policies))
    }

    pub fn with_multi_raft_router(mut self, router: Arc<ShardLeaderRouter>) -> Self {
        self.multi_raft_router = Some(router);
        self
    }

    pub fn with_mtls_client(mut self, tls: TlsClientConfig) -> Self {
        if self.client_tls.is_none() {
            self.client_tls = Some(tls.clone());
        }
        self.mtls_client = Some(tls);
        self
    }

    pub fn with_api_keys(mut self, keys: &[String]) -> Self {
        self.api_key_hashes = keys
            .iter()
            .filter(|k| !k.trim().is_empty())
            .map(|k| blake3::hash(k.trim().as_bytes()))
            .collect();
        self
    }

    pub fn with_admin_api_keys(mut self, keys: &[String]) -> Self {
        self.admin_api_key_hashes = keys
            .iter()
            .filter(|k| !k.trim().is_empty())
            .map(|k| blake3::hash(k.trim().as_bytes()))
            .collect();
        self
    }
}

/// Persistent HTTP/1.1 Keep-Alive connection pool keyed by shard endpoint URL.
struct ShardConnPool {
    idle: Mutex<HashMap<String, Vec<(MaybeTlsStream, Instant)>>>,
    connect_timeout: Duration,
}

impl ShardConnPool {
    fn new(connect_timeout: Duration) -> Self {
        Self {
            idle: Mutex::new(HashMap::new()),
            connect_timeout,
        }
    }

    fn take_idle(&self, endpoint: &str) -> Option<MaybeTlsStream> {
        let mut map = self.idle.lock().ok()?;
        let list = map.get_mut(endpoint)?;
        let now = Instant::now();
        while let Some((conn, ts)) = list.pop() {
            if now.duration_since(ts) < SHARD_POOL_IDLE_TTL && conn.is_idle_alive() {
                return Some(conn);
            }
        }
        None
    }

    fn return_idle(&self, endpoint: &str, conn: MaybeTlsStream) {
        if let Ok(mut map) = self.idle.lock() {
            let list = map.entry(endpoint.to_string()).or_default();
            if list.len() < SHARD_POOL_MAX_PER_ENDPOINT {
                list.push((conn, Instant::now()));
            }
        }
    }

    fn connect_fresh(
        &self,
        endpoint: &str,
        client_tls: Option<&TlsClientConfig>,
        override_connect_timeout: Option<Duration>,
    ) -> std::result::Result<(MaybeTlsStream, String), ShardCallError> {
        let (use_tls, host_port, sni_host) = parse_endpoint_url(endpoint).ok_or_else(|| {
            ShardCallError::ConnectFailed(DbError::InvalidArgument(format!(
                "invalid shard/raft endpoint URL: '{endpoint}'"
            )))
        })?;
        let timeout = override_connect_timeout.unwrap_or(self.connect_timeout);
        let stream = if use_tls {
            let cfg = client_tls.ok_or_else(|| {
                ShardCallError::ConnectFailed(DbError::InvalidArgument(
                    "https:// shard endpoint requires coordinator client_tls/mtls_client config"
                        .into(),
                ))
            })?;
            let tls_stream = connect_tls_client(cfg, &host_port, &sni_host, timeout)
                .map_err(ShardCallError::ConnectFailed)?;
            let _ = tls_stream.set_read_timeout(Some(Duration::from_secs(15)));
            let _ = tls_stream.set_write_timeout(Some(Duration::from_secs(15)));
            tls_stream
        } else {
            let addrs: Vec<_> = host_port
                .to_socket_addrs()
                .map_err(|e| ShardCallError::ConnectFailed(DbError::Io(e)))?
                .collect();
            if addrs.is_empty() {
                return Err(ShardCallError::ConnectFailed(DbError::Http(format!(
                    "DNS resolution returned no addresses for {host_port}"
                ))));
            }
            let mut last_err = None;
            let mut tcp_opt = None;
            for addr in addrs {
                match TcpStream::connect_timeout(&addr, timeout) {
                    Ok(s) => {
                        tcp_opt = Some(s);
                        break;
                    }
                    Err(e) => last_err = Some(e),
                }
            }
            let tcp = tcp_opt.ok_or_else(|| {
                ShardCallError::ConnectFailed(DbError::Io(last_err.unwrap_or_else(|| {
                    std::io::Error::new(std::io::ErrorKind::TimedOut, "connect_timeout failed")
                })))
            })?;
            let _ = tcp.set_nodelay(true);
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(15)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(15)));
            MaybeTlsStream::Plain(tcp)
        };
        Ok((stream, host_port))
    }
}

/// Per-endpoint outlier-ejection circuit breaker fed by both live traffic AND background `/health` probes.
#[derive(Default)]
struct EndpointHealth {
    consecutive_failures: u32,
    ejected_until: Option<Instant>,
}

struct ShardHealthTracker {
    entries: Mutex<HashMap<String, EndpointHealth>>,
}

impl ShardHealthTracker {
    fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    fn record_success(&self, ep: &str) {
        if let Ok(mut map) = self.entries.lock() {
            let e = map.entry(ep.to_string()).or_default();
            e.consecutive_failures = 0;
            e.ejected_until = None;
        }
    }

    fn record_failure(&self, ep: &str, immediate_eject: bool) {
        if let Ok(mut map) = self.entries.lock() {
            let e = map.entry(ep.to_string()).or_default();
            e.consecutive_failures = e.consecutive_failures.saturating_add(1);
            if immediate_eject || e.consecutive_failures >= CIRCUIT_BREAKER_FAIL_THRESHOLD {
                e.ejected_until = Some(Instant::now() + Duration::from_secs(CIRCUIT_BREAKER_EJECT_SECS));
            }
        }
    }

    fn is_ejected(&self, ep: &str) -> bool {
        let Ok(map) = self.entries.lock() else {
            return false;
        };
        map.get(ep)
            .and_then(|e| e.ejected_until)
            .is_some_and(|until| Instant::now() < until)
    }

    /// Sort shard endpoints so non-ejected (healthy or half-open) replicas are ALWAYS tried first,
    /// preserving original priority order within each group.
    fn order_endpoints(&self, endpoints: &[String]) -> Vec<String> {
        let mut healthy = Vec::with_capacity(endpoints.len());
        let mut ejected = Vec::new();
        for ep in endpoints {
            if self.is_ejected(ep) {
                ejected.push(ep.clone());
            } else {
                healthy.push(ep.clone());
            }
        }
        healthy.extend(ejected);
        healthy
    }

    fn ejected_count(&self) -> usize {
        let Ok(map) = self.entries.lock() else {
            return 0;
        };
        let now = Instant::now();
        map.values()
            .filter(|e| e.ejected_until.is_some_and(|u| now < u))
            .count()
    }
}

pub struct CoordinatorState {
    pub ring: RwLock<ConsistentHashRing>,
    pub routed_writes: AtomicU64,
    pub scatter_queries: AtomicU64,
    pub replica_failovers: AtomicU64,
    pub pooled_reuses: AtomicU64,
    pub server_tls_enabled: bool,
    pub client_tls: Option<TlsClientConfig>,
    pub mtls_client: Option<TlsClientConfig>,
    pub raft_client_tls: Option<TlsClientConfig>,
    pub control_plane: Option<Arc<NetworkedRaftNode>>,
    pub multi_raft_router: Option<Arc<ShardLeaderRouter>>,
    pub raft_http_endpoints: Vec<String>,
    pub synced_catalog_epoch: AtomicU64,
    quorum_lease_valid: AtomicBool,
    draining: Arc<AtomicBool>,
    api_key_hashes: Vec<[u8; 32]>,
    admin_api_key_hashes: Vec<[u8; 32]>,
    api_key_policies: Vec<CoordinatorApiKeyPolicy>,
    max_fanin_bytes: usize,
    pool: ShardConnPool,
    health: ShardHealthTracker,
    pub active_migration: RwLock<Option<ActiveMigration>>,
    state_dir: Option<PathBuf>,
    /// Monotonic routing epoch lock: writers hold read lock while registering in `in_flight_by_epoch`
    /// AND snapshotting `(ring, dual_write_target)` atomically; rebalance transitions hold write lock
    /// to update routing & bump epoch -> mathematically eliminates ALL write-quiescence races!
    route_epoch: RwLock<u64>,
    in_flight_by_epoch: Mutex<BTreeMap<u64, usize>>,
}

type DualWriteTarget = (u32, Vec<String>, ConsistentHashRing);

/// Atomic epoch-bound write guard: decrements its exact `in_flight_by_epoch[epoch]` count on drop.
struct WriteEpochGuard<'a> {
    map: &'a Mutex<BTreeMap<u64, usize>>,
    epoch: u64,
}

impl Drop for WriteEpochGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut m) = self.map.lock()
            && let Some(cnt) = m.get_mut(&self.epoch)
        {
            if *cnt <= 1 {
                m.remove(&self.epoch);
            } else {
                *cnt -= 1;
            }
        }
    }
}

impl CoordinatorState {
    /// Effective outbound TLS/mTLS client config for inter-shard HTTP & Arrow Shuffle RPCs.
    pub fn effective_client_tls(&self) -> Option<&TlsClientConfig> {
        self.mtls_client.as_ref().or(self.client_tls.as_ref())
    }

    /// Atomically register an in-flight writer under the current routing epoch AND snapshot
    /// `(ConsistentHashRing, Option<DualWriteTarget>)` under the same `route_epoch` read lock!
    fn enter_write_snapshot(
        &self,
    ) -> std::result::Result<(WriteEpochGuard<'_>, ConsistentHashRing, Option<DualWriteTarget>), String>
    {
        let ep_guard = self
            .route_epoch
            .read()
            .map_err(|_| "route epoch lock poisoned".to_string())?;
        let epoch = *ep_guard;
        {
            let mut map = self
                .in_flight_by_epoch
                .lock()
                .map_err(|_| "in-flight epoch map poisoned".to_string())?;
            *map.entry(epoch).or_insert(0) += 1;
        }
        let guard = WriteEpochGuard {
            map: &self.in_flight_by_epoch,
            epoch,
        };
        let ring = self
            .ring
            .read()
            .map_err(|_| "shard ring lock poisoned".to_string())?
            .clone();
        let dual = self
            .active_migration
            .read()
            .ok()
            .and_then(|g| {
                g.as_ref().and_then(|m| {
                    if m.dual_write_active {
                        Some((m.new_shard_id, m.new_endpoints.clone(), m.target_ring.clone()))
                    } else {
                        None
                    }
                })
            });
        Ok((guard, ring, dual))
    }

    /// Wait until EVERY writer registered under any epoch strictly `< min_epoch` has finished.
    /// Returns `true` ONLY when true quiescence (0 writers `< min_epoch`) was achieved before `max_wait`.
    fn drain_epochs_before(&self, min_epoch: u64, max_wait: Duration) -> bool {
        let deadline = Instant::now() + max_wait;
        loop {
            let still_active = self
                .in_flight_by_epoch
                .lock()
                .map(|m| m.range(..min_epoch).any(|(_, &c)| c > 0))
                .unwrap_or(true);
            if !still_active {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            thread::sleep(Duration::from_millis(1));
        }
    }

    fn check_coord_admin_auth(&self, req: &HttpRequest) -> bool {
        if self.api_key_hashes.is_empty() && self.admin_api_key_hashes.is_empty() {
            return true;
        }
        let target_set = if !self.admin_api_key_hashes.is_empty() {
            &self.admin_api_key_hashes
        } else {
            // If api_keys were configured with ZERO admin keys, fail closed for admin ops!
            return false;
        };
        let supplied = req
            .headers
            .get("x-api-key")
            .map(|s| s.trim().to_string())
            .or_else(|| {
                req.headers.get("authorization").and_then(|v| {
                    v.strip_prefix("Bearer ")
                        .or_else(|| v.strip_prefix("bearer "))
                        .map(|t| t.trim().to_string())
                })
            });
        let Some(token) = supplied else {
            return false;
        };
        let h = blake3::hash(token.as_bytes());
        target_set.iter().any(|allowed| {
            let mut diff = 0u8;
            for (a, b) in allowed.iter().zip(h.iter()) {
                diff |= a ^ b;
            }
            diff == 0
        })
    }

    fn extract_coord_auth_token(req: &HttpRequest) -> Option<String> {
        req.headers
            .get("x-api-key")
            .or_else(|| req.headers.get("x-clickhouse-key"))
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| {
                req.headers.get("authorization").and_then(|v| {
                    if let Some(tok) = v
                        .strip_prefix("Bearer ")
                        .or_else(|| v.strip_prefix("bearer "))
                    {
                        Some(tok.trim().to_string())
                    } else if let Some(b64) = v
                        .strip_prefix("Basic ")
                        .or_else(|| v.strip_prefix("basic "))
                        && let Ok(bytes) = crate::codec::base64::base64_decode(b64.trim())
                        && let Ok(decoded) = String::from_utf8(bytes)
                    {
                        if let Some((user, pass)) = decoded.split_once(':') {
                            if !pass.is_empty() {
                                Some(pass.to_string())
                            } else if !user.is_empty() {
                                Some(user.to_string())
                            } else {
                                None
                            }
                        } else if !decoded.is_empty() {
                            Some(decoded)
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                })
            })
            .or_else(|| {
                parse_query_param(&req.query, "password")
                    .map(|p| url_decode(&p))
                    .filter(|s| !s.is_empty())
            })
    }

    fn check_coord_auth(&self, req: &HttpRequest) -> bool {
        if self.api_key_hashes.is_empty() && self.api_key_policies.is_empty() {
            return true;
        }
        let Some(token) = Self::extract_coord_auth_token(req) else {
            return false;
        };
        let h = blake3::hash(token.as_bytes());
        if self.api_key_policies.iter().any(|p| p.matches_hash(&h)) {
            return true;
        }
        self.api_key_hashes.iter().any(|allowed| {
            // Constant-time byte comparison
            let mut diff = 0u8;
            for (a, b) in allowed.iter().zip(h.iter()) {
                diff |= a ^ b;
            }
            diff == 0
        })
    }

    /// Resolve the authenticated caller's `CoordinatorApiKeyPolicy` (when configured),
    /// returning HTTP 401 if auth is required and token is missing/invalid.
    fn resolve_caller_policy(
        &self,
        req: &HttpRequest,
    ) -> std::result::Result<Option<&CoordinatorApiKeyPolicy>, (u16, String)> {
        if self.api_key_policies.is_empty() && self.api_key_hashes.is_empty() {
            return Ok(None);
        }
        let Some(token) = Self::extract_coord_auth_token(req) else {
            return Err((401, "unauthorized: valid API key required".into()));
        };
        let h = blake3::hash(token.as_bytes());
        if let Some(pol) = self.api_key_policies.iter().find(|p| p.matches_hash(&h)) {
            return Ok(Some(pol));
        }
        let legacy_ok = self.api_key_hashes.iter().any(|allowed| {
            let mut diff = 0u8;
            for (a, b) in allowed.iter().zip(h.iter()) {
                diff |= a ^ b;
            }
            diff == 0
        });
        if legacy_ok {
            Ok(None)
        } else {
            Err((401, "unauthorized: invalid API key".into()))
        }
    }

    /// Enforce `can_write` + tenant write-scope isolation on a batch of `Span`s BEFORE
    /// routing (critical for Multi-Raft quorum paths that bypass shard HTTP RBAC!).
    /// Auto-stamps missing tenant tags when caller is scoped to a single tenant value.
    fn enforce_span_write_policy(
        &self,
        req: &HttpRequest,
        spans: &mut [Span],
    ) -> std::result::Result<(), (u16, String)> {
        let Some(policy) = self.resolve_caller_policy(req)? else {
            return Ok(());
        };
        if !policy.can_write {
            return Err((
                403,
                format!("forbidden: role '{}' lacks write privileges", policy.role),
            ));
        }
        if policy.is_admin || policy.tenant_scopes.is_empty() {
            return Ok(());
        }
        // Two-pass atomic validation: reject the ENTIRE batch if ANY span crosses tenant scope!
        for sp in spans.iter() {
            for (col, allowed) in &policy.tenant_scopes {
                for existing in extract_span_scope_values(sp, col) {
                    if !allowed.iter().any(|a| a == &existing) {
                        return Err((
                            403,
                            format!(
                                "forbidden: cross-tenant span write rejected ({col}='{existing}' not permitted for role '{}')",
                                policy.role
                            ),
                        ));
                    }
                }
            }
        }
        // Pass 2: auto-stamp single-tenant scope onto spans omitting that tag
        for sp in spans.iter_mut() {
            for (col, allowed) in &policy.tenant_scopes {
                if allowed.len() == 1 && extract_span_scope_values(sp, col).is_empty() {
                    stamp_span_scope_value(sp, col, &allowed[0]);
                }
            }
        }
        Ok(())
    }

    /// Enforce `can_write` + tenant write-scope isolation on a batch of eval score rows BEFORE
    /// routing to Multi-Raft quorum or shards!
    ///
    /// - Multi-tenant roles (`allowed.len() > 1`): **fail closed (HTTP 403)** if ANY score row omits
    ///   a required tenant scope column.
    /// - Single-tenant roles (`allowed.len() == 1`): auto-stamp the single allowed tenant value onto
    ///   rows omitting that scope column.
    /// - Trace-ownership verification: for every referenced `trace_id`, checks the owning shard for
    ///   existing spans and **rejects with HTTP 403** if the target trace belongs to a foreign tenant!
    ///
    /// Returns `Ok(Some((role_name, canonical_tenant_scope)))` when authenticated as a named policy.
    fn enforce_score_write_policy(
        &self,
        req: &HttpRequest,
        raw_rows: &mut [JsonValue],
        ring: &ConsistentHashRing,
        fwd_hdrs: &[(String, String)],
    ) -> ScoreWritePolicyResult {
        let Some(policy) = self.resolve_caller_policy(req)? else {
            return Ok(None);
        };
        if !policy.can_write {
            return Err((
                403,
                format!("forbidden: role '{}' lacks write privileges", policy.role),
            ));
        }
        if policy.is_admin || policy.tenant_scopes.is_empty() {
            return Ok(Some((policy.role.clone(), None)));
        }

        // Pass 1: atomic validation across every row (reject cross-tenant values AND missing
        // tenant scope on multi-tenant roles!).
        let mut canonical_tenant: Option<String> = None;
        for row in raw_rows.iter() {
            for (col, allowed) in &policy.tenant_scopes {
                let existing_vals = extract_json_scope_values(row, col);
                if existing_vals.is_empty() {
                    if allowed.len() > 1 {
                        return Err((
                            403,
                            format!(
                                "forbidden: cross-tenant score write rejected: missing required tenant scope '{col}' for multi-tenant role '{}'",
                                policy.role
                            ),
                        ));
                    }
                } else {
                    for existing in &existing_vals {
                        if !allowed.iter().any(|a| a == existing) {
                            return Err((
                                403,
                                format!(
                                    "forbidden: cross-tenant score write rejected ({col}='{existing}' not permitted for role '{}')",
                                    policy.role
                                ),
                            ));
                        }
                        if canonical_tenant.is_none()
                            && matches!(
                                col.to_ascii_lowercase().as_str(),
                                "project_id" | "tenant_id" | "org_id" | "workspace_id"
                            )
                        {
                            canonical_tenant = Some(existing.clone());
                        }
                    }
                }
            }
        }

        // Pass 2: auto-stamp single-tenant scope onto rows omitting that scope column.
        for row in raw_rows.iter_mut() {
            if let JsonValue::Object(map) = row {
                for (col, allowed) in &policy.tenant_scopes {
                    if allowed.len() == 1 {
                        let single = &allowed[0];
                        if canonical_tenant.is_none()
                            && matches!(
                                col.to_ascii_lowercase().as_str(),
                                "project_id" | "tenant_id" | "org_id" | "workspace_id"
                            )
                        {
                            canonical_tenant = Some(single.clone());
                        }
                        let already_present = map.get(col).is_some_and(|v| match v {
                            JsonValue::Null => false,
                            JsonValue::String(s) => !s.trim().is_empty(),
                            _ => true,
                        });
                        if !already_present {
                            map.insert(col.clone(), JsonValue::String(single.clone()));
                        }
                    }
                }
            }
        }

        // Pass 3: Trace-ownership check via owning shard lookup BEFORE Multi-Raft or shard write!
        // Ensures a tenant cannot attach scores to another tenant's trace_id.
        let mut unique_tids: HashSet<String> = HashSet::new();
        for row in raw_rows.iter() {
            if let Some(tid) = row
                .get("trace_id")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.bytes().any(|b| b != b'0' && b != b'-'))
            {
                unique_tids.insert(tid.to_string());
            }
        }
        for tid_raw in unique_tids {
            let shard_key = canonical_shard_key(&tid_raw);
            let Some(sg) = ring.route(&shard_key) else {
                continue;
            };
            let check_hdrs: Vec<(String, String)> = fwd_hdrs
                .iter()
                .filter(|(k, _)| !k.eq_ignore_ascii_case("idempotency-key"))
                .cloned()
                .collect();
            let mut candidate_rows: Vec<JsonValue> = Vec::new();
            let trace_path = format!("/api/v1/traces/{tid_raw}");
            if let Ok((200, resp_bytes)) = send_with_safe_failover(
                self,
                &sg.endpoints,
                "GET",
                &trace_path,
                &[],
                &check_hdrs,
                true,
                1024 * 1024,
            ) && let Ok(resp_str) = std::str::from_utf8(&resp_bytes)
                && let Ok(v) = json::parse(resp_str)
            {
                if let Some(spans) = v.get("spans").and_then(|s| s.as_array()) {
                    candidate_rows.extend(spans.iter().cloned());
                } else if let Some(arr) = v.as_array() {
                    candidate_rows.extend(arr.iter().cloned());
                }
            }
            if candidate_rows.is_empty() {
                let escaped = tid_raw.replace('\'', "''");
                let check_sql = format!(
                    "SELECT user_id, session_id, attributes FROM spans WHERE trace_id = '{escaped}' LIMIT 4"
                );
                let mut q_obj = BTreeMap::new();
                q_obj.insert("query".into(), JsonValue::String(check_sql));
                let body = JsonValue::Object(q_obj).to_canonical_string().into_bytes();
                if let Ok((200, resp_bytes)) = send_with_safe_failover(
                    self,
                    &sg.endpoints,
                    "POST",
                    "/api/v1/query",
                    &body,
                    &check_hdrs,
                    true,
                    1024 * 1024,
                ) && let Ok(resp_str) = std::str::from_utf8(&resp_bytes)
                    && let Ok(v) = json::parse(resp_str)
                    && let (Some(cols), Some(rows)) = (
                        v.get("columns").and_then(|c| c.as_array()),
                        v.get("rows").and_then(|r| r.as_array()),
                    )
                {
                    for r in rows {
                        let Some(cells) = r.as_array() else {
                            continue;
                        };
                        let mut row_obj = BTreeMap::new();
                        for (c, val) in cols.iter().zip(cells.iter()) {
                            if let Some(cname) = c.as_str() {
                                row_obj.insert(cname.to_string(), val.clone());
                            }
                        }
                        candidate_rows.push(JsonValue::Object(row_obj));
                    }
                }
            }
            for row_json in &candidate_rows {
                for (col, allowed) in &policy.tenant_scopes {
                    let vals = extract_json_scope_values(row_json, col);
                    if !vals.is_empty() && !vals.iter().any(|ev| allowed.iter().any(|a| a == ev)) {
                        return Err((
                            403,
                            format!(
                                "forbidden: cross-tenant score write rejected: trace '{tid_raw}' belongs to a foreign tenant outside role '{}'",
                                policy.role
                            ),
                        ));
                    }
                }
            }
        }

        Ok(Some((policy.role.clone(), canonical_tenant)))
    }

    fn persist_migration_snapshot(&self, mig: Option<&ActiveMigration>) {
        let Some(ref dir) = self.state_dir else {
            return;
        };
        if let Err(e) = persist_active_migration_atomic(dir, mig) {
            eprintln!(
                "[trajectdb-coord] failed to persist active_migration.json under {}: {e}",
                dir.display()
            );
        }
    }

    fn check_readiness(&self) -> std::result::Result<(), String> {
        if self.draining.load(Ordering::Acquire) {
            return Err("coordinator draining for graceful shutdown".into());
        }
        let has_raft = self.control_plane.is_some() || !self.raft_http_endpoints.is_empty();
        if has_raft && !self.quorum_lease_valid.load(Ordering::Acquire) {
            // One live check in case quorum just recovered between watcher ticks
            let live_ok = if self.control_plane.is_some() {
                sync_ring_from_control_plane(self).is_ok()
            } else {
                sync_ring_from_raft_http(self).is_ok()
            };
            if live_ok {
                self.quorum_lease_valid.store(true, Ordering::Release);
            } else {
                return Err("Raft control-plane quorum lease expired".into());
            }
        }
        if let Ok(ring) = self.ring.read() {
            for sg in ring.all_shards() {
                if !sg.endpoints.is_empty()
                    && sg.endpoints.iter().all(|ep| self.health.is_ejected(ep))
                {
                    return Err(format!(
                        "shard {} has zero healthy endpoints (all replicas ejected)",
                        sg.shard_id
                    ));
                }
            }
        }
        Ok(())
    }
}

pub struct CoordinatorHandle {
    pub addr: String,
    pub health_addr: Option<String>,
    state: Arc<CoordinatorState>,
    draining: Arc<AtomicBool>,
    shutdown: Arc<AtomicBool>,
    join: Option<thread::JoinHandle<()>>,
    health_join: Option<thread::JoinHandle<()>>,
    prober_join: Option<thread::JoinHandle<()>>,
    raft_sync_join: Option<thread::JoinHandle<()>>,
    worker_joins: Vec<thread::JoinHandle<()>>,
    overflow_joins: Vec<thread::JoinHandle<()>>,
}

impl CoordinatorHandle {
    pub fn state(&self) -> &Arc<CoordinatorState> {
        &self.state
    }

    /// Build a [`ClickHouseTcpHandler`] backed by this Coordinator's distributed scatter-gather,
    /// cluster DDL broadcast, and Multi-Raft/HTTP write router so `--clickhouse-tcp-port` works
    /// identically in Coordinator mode!
    pub fn clickhouse_tcp_handler(
        &self,
    ) -> Arc<dyn crate::server::clickhouse_tcp::ClickHouseTcpHandler> {
        Arc::new(CoordinatorClickHouseHandler::new(Arc::clone(&self.state)))
    }

    /// Directly ingest a batch of `Span`s through the Coordinator's consistent-hash router.
    /// When `multi_raft_router` is attached, routes each shard batch through
    /// `ShardLeaderRouter::propose_span_batch_quorum` with automatic leader discovery & failover!
    pub fn ingest_spans(&self, spans: Vec<Span>) -> Result<usize> {
        ingest_spans_direct(&self.state, spans, &[])
    }

    /// Enter graceful drain mode: `/readyz` immediately returns `503 Service Unavailable`
    /// while in-flight requests finish cleanly.
    pub fn begin_drain(&self) {
        self.draining.store(true, Ordering::Release);
    }

    pub fn stop(mut self) {
        self.draining.store(true, Ordering::Release);
        self.shutdown.store(true, Ordering::Release);
        let _ = TcpStream::connect(&self.addr);
        if let Some(ref ha) = self.health_addr {
            let _ = TcpStream::connect(ha);
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.health_join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.prober_join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.raft_sync_join.take() {
            let _ = j.join();
        }
        for w in self.worker_joins.drain(..) {
            let _ = w.join();
        }
        for o in self.overflow_joins.drain(..) {
            let _ = o.join();
        }
    }
}

/// Parse `--shards` CLI spec: `"0=http://127.0.0.1:5001|http://127.0.0.1:5002,1=http://127.0.0.1:5003"`.
pub fn parse_shard_spec(spec: &str) -> Result<ConsistentHashRing> {
    let mut ring = ConsistentHashRing::new(128);
    let mut seen_ids = HashSet::new();
    for (idx, part) in spec.split(',').enumerate() {
        let p = part.trim();
        if p.is_empty() {
            continue;
        }
        let (sid, eps_str) = if let Some((l, r)) = p.split_once('=') {
            (l.trim().parse::<u32>().unwrap_or(idx as u32), r.trim())
        } else {
            (idx as u32, p)
        };
        if !seen_ids.insert(sid) {
            return Err(DbError::InvalidArgument(format!(
                "duplicate shard_id {sid} in shard spec"
            )));
        }
        let mut eps = Vec::new();
        for raw in eps_str.split('|').map(|e| e.trim()).filter(|e| !e.is_empty()) {
            let Some(norm) = normalize_valid_endpoint(raw, false) else {
                return Err(DbError::InvalidArgument(format!(
                    "invalid shard endpoint URL '{raw}' for shard {sid}"
                )));
            };
            eps.push(norm);
        }
        if !eps.is_empty() {
            ring.add_shard(sid, eps);
        }
    }
    if ring.shard_count() == 0 {
        return Err(DbError::InvalidArgument("no valid shards configured".into()));
    }
    Ok(ring)
}

/// Spawn a live bounded-pool Distributed Coordinator HTTP server.
pub fn spawn_coordinator(ring: ConsistentHashRing, bind_addr: &str) -> Result<CoordinatorHandle> {
    spawn_coordinator_with_config(ring, CoordinatorConfig::new(bind_addr))
}

/// Spawn a live Distributed Coordinator with optional external TLS 1.3/mTLS listener (`server_tls`),
/// outbound shard HTTPS/mTLS (`client_tls`), and live Raft consensus control-plane topology sync!
pub fn spawn_coordinator_tls(
    ring: ConsistentHashRing,
    bind_addr: &str,
    server_tls: Option<TlsServerConfig>,
    client_tls: Option<TlsClientConfig>,
    control_plane: Option<Arc<NetworkedRaftNode>>,
) -> Result<CoordinatorHandle> {
    let mut cfg = CoordinatorConfig::new(bind_addr);
    cfg.server_tls = server_tls;
    cfg.client_tls = client_tls;
    cfg.control_plane = control_plane;
    spawn_coordinator_with_config(ring, cfg)
}

/// Spawn a fully configured v0.3 Distributed Coordinator with Keep-Alive, connection pooling,
/// background health prober, Raft topology lease watcher, dedicated health listener, and graceful drain!
pub fn spawn_coordinator_with_config(
    ring: ConsistentHashRing,
    cfg: CoordinatorConfig,
) -> Result<CoordinatorHandle> {
    let listener = TcpListener::bind(&cfg.bind_addr)?;
    crate::storage::kernel_io::tune_tcp_listener(&listener);
    let local_addr = listener.local_addr()?.to_string();
    listener.set_nonblocking(true)?;

    let health_listener = if let Some(ref ha) = cfg.health_bind_addr {
        let hl = TcpListener::bind(ha)?;
        hl.set_nonblocking(true)?;
        Some(hl)
    } else {
        None
    };
    let health_addr = health_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.to_string());

    let shutdown = Arc::new(AtomicBool::new(false));
    let draining = Arc::new(AtomicBool::new(false));
    let workers = cfg.workers.clamp(4, 256);
    let connect_timeout = Duration::from_millis(cfg.shard_connect_timeout_ms.max(200));
    let probe_interval = Duration::from_millis(cfg.health_probe_interval_ms.max(200));

    let mut initial_ring = ring;
    let recovered_migration = if let Some(ref dir) = cfg.state_dir {
        fs::create_dir_all(dir)?;
        match load_active_migration_from_dir(dir)? {
            Some(mig) => {
                // If a committed migration persisted on disk already cut over to `target_ring`
                // and no control plane overrides topology, restore the cutover ring seamlessly!
                if mig.phase == RebalancePhase::Committed
                    && cfg.control_plane.is_none()
                    && cfg.raft_http_endpoints.is_empty()
                    && !initial_ring
                        .all_shards()
                        .iter()
                        .any(|s| s.shard_id == mig.new_shard_id)
                {
                    initial_ring = mig.target_ring.clone();
                }
                Some(mig)
            }
            None => None,
        }
    } else {
        None
    };

    let state = Arc::new(CoordinatorState {
        ring: RwLock::new(initial_ring),
        routed_writes: AtomicU64::new(0),
        scatter_queries: AtomicU64::new(0),
        replica_failovers: AtomicU64::new(0),
        pooled_reuses: AtomicU64::new(0),
        server_tls_enabled: cfg.server_tls.is_some(),
        client_tls: cfg.client_tls,
        mtls_client: cfg.mtls_client,
        raft_client_tls: cfg.raft_client_tls,
        control_plane: cfg.control_plane,
        multi_raft_router: cfg.multi_raft_router,
        raft_http_endpoints: cfg.raft_http_endpoints,
        synced_catalog_epoch: AtomicU64::new(0),
        quorum_lease_valid: AtomicBool::new(true),
        draining: draining.clone(),
        api_key_hashes: cfg.api_key_hashes,
        admin_api_key_hashes: cfg.admin_api_key_hashes,
        api_key_policies: cfg.api_key_policies,
        max_fanin_bytes: cfg.max_fanin_bytes.max(1024 * 1024),
        pool: ShardConnPool::new(connect_timeout),
        health: ShardHealthTracker::new(),
        active_migration: RwLock::new(recovered_migration),
        state_dir: cfg.state_dir,
        route_epoch: RwLock::new(1),
        in_flight_by_epoch: Mutex::new(BTreeMap::new()),
    });
    if state.control_plane.is_some() {
        let ok = sync_ring_from_control_plane(&state).is_ok();
        state.quorum_lease_valid.store(ok, Ordering::Release);
    } else if !state.raft_http_endpoints.is_empty() {
        let ok = sync_ring_from_raft_http(&state).is_ok();
        state.quorum_lease_valid.store(ok, Ordering::Release);
    }

    // Main worker pool
    let queue_cap = (workers * 8).max(256);
    let (tx, rx) = mpsc::sync_channel::<TcpStream>(queue_cap);
    let rx = Arc::new(Mutex::new(rx));
    let mut worker_joins = Vec::with_capacity(workers);
    for i in 0..workers {
        let rx_w = rx.clone();
        let st_w = state.clone();
        let tls_w = cfg.server_tls.clone();
        let sd_w = shutdown.clone();
        let dr_w = draining.clone();
        let j = thread::Builder::new()
            .name(format!("trajectdb-coord-{i}"))
            .spawn(move || loop {
                let stream = {
                    let Ok(lock) = rx_w.lock() else {
                        break;
                    };
                    lock.recv()
                };
                match stream {
                    Ok(s) => {
                        let st_c = st_w.clone();
                        let tls_c = tls_w.clone();
                        let sd_c = sd_w.clone();
                        let dr_c = dr_w.clone();
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                            crate::storage::kernel_io::tune_tcp_stream(&s);
                            let _ = s.set_read_timeout(Some(Duration::from_secs(10)));
                            let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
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
                            handle_coord_conn(transport, &st_c, &sd_c, &dr_c);
                        }));
                    }
                    Err(_) => break,
                }
            })?;
        worker_joins.push(j);
    }

    // TLS-aware 503 overflow pool (sends real HTTP 503 + Retry-After instead of raw TCP RST!)
    let (ov_tx, ov_rx) = mpsc::sync_channel::<TcpStream>(64);
    let ov_rx = Arc::new(Mutex::new(ov_rx));
    let mut overflow_joins = Vec::with_capacity(4);
    for i in 0..4 {
        let rx_o = ov_rx.clone();
        let tls_o = cfg.server_tls.clone();
        let j = thread::Builder::new()
            .name(format!("trajectdb-coord-503-{i}"))
            .spawn(move || loop {
                let stream = {
                    let Ok(lock) = rx_o.lock() else {
                        break;
                    };
                    lock.recv()
                };
                match stream {
                    Ok(s) => {
                        let tls_c = tls_o.clone();
                        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
                            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
                            let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
                            let mut transport = match tls_c {
                                Some(tcfg) => match tcfg
                                    .accept_with_deadline(s, Instant::now() + Duration::from_secs(3))
                                {
                                    Ok(ts) => ts,
                                    Err(_) => return,
                                },
                                None => MaybeTlsStream::Plain(s),
                            };
                            let resp = HttpResponse::error_json(
                                503,
                                "coordinator overloaded: admission queue full",
                            )
                            .with_header("Retry-After", "1");
                            let _ = write_http_response(&mut transport, resp, false, false);
                        }));
                    }
                    Err(_) => break,
                }
            })?;
        overflow_joins.push(j);
    }

    // Background Shard Health Prober thread (outlier ejection & half-open recovery)
    let prober_join = {
        let st_p = state.clone();
        let sd_p = shutdown.clone();
        thread::Builder::new()
            .name("trajectdb-coord-prober".into())
            .spawn(move || {
                let mut last_probe = Instant::now() - probe_interval;
                while !sd_p.load(Ordering::Acquire) {
                    if last_probe.elapsed() >= probe_interval {
                        last_probe = Instant::now();
                        let endpoints: Vec<String> = st_p
                            .ring
                            .read()
                            .map(|r| {
                                let mut seen = HashSet::new();
                                let mut out = Vec::new();
                                for sg in r.all_shards() {
                                    for ep in &sg.endpoints {
                                        if seen.insert(ep.clone()) {
                                            out.push(ep.clone());
                                        }
                                    }
                                }
                                out
                            })
                            .unwrap_or_default();
                        for ep in endpoints {
                            if sd_p.load(Ordering::Acquire) {
                                break;
                            }
                            match probe_shard_health(&st_p, &ep) {
                                Ok(true) => st_p.health.record_success(&ep),
                                _ => st_p.health.record_failure(&ep, false),
                            }
                        }
                    }
                    thread::sleep(Duration::from_millis(50));
                }
            })?
    };

    // Background Raft Control-Plane Topology Lease Watcher:
    // - Embedded `control_plane`: 50ms local lease check -> instant failover, zero hot-path stall
    // - External `raft_http_endpoints` (`--raft-endpoints`): 1s HTTP/HTTPS `/topology` poll for stateless HPA coordinators!
    let raft_sync_join = if state.control_plane.is_some() || !state.raft_http_endpoints.is_empty() {
        let st_r = state.clone();
        let sd_r = shutdown.clone();
        Some(
            thread::Builder::new()
                .name("trajectdb-coord-raft-sync".into())
                .spawn(move || {
                    let mut ticks = 0u64;
                    while !sd_r.load(Ordering::Acquire) {
                        let sync_res = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                            if st_r.control_plane.is_some() {
                                sync_ring_from_control_plane(&st_r).is_ok()
                            } else if ticks.is_multiple_of(20) {
                                sync_ring_from_raft_http(&st_r).is_ok()
                            } else {
                                st_r.quorum_lease_valid.load(Ordering::Acquire)
                            }
                        }));
                        // Fail CLOSED if a sync iteration ever panics (never leave quorum lease stuck valid!)
                        let ok = sync_res.unwrap_or(false);
                        st_r.quorum_lease_valid.store(ok, Ordering::Release);
                        ticks = ticks.wrapping_add(1);
                        thread::sleep(Duration::from_millis(50));
                    }
                })?,
        )
    } else {
        None
    };

    // Optional dedicated plaintext probe/metrics listener (`--health-bind`)
    let health_join = if let Some(hl) = health_listener {
        let st_h = state.clone();
        let sd_h = shutdown.clone();
        Some(
            thread::Builder::new()
                .name("trajectdb-coord-health".into())
                .spawn(move || {
                    while !sd_h.load(Ordering::Acquire) {
                        match hl.accept() {
                            Ok((s, _)) => {
                                let _ = s.set_nonblocking(false);
                                let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                                let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
                                let mut reader = BufReader::new(MaybeTlsStream::Plain(s));
                                if let Ok(Some(parsed)) = read_http_request_from_reader(
                                    &mut reader,
                                    Duration::from_secs(5),
                                    false,
                                ) {
                                    let resp = dispatch_health_only(&st_h, &parsed.req);
                                    let _ = write_http_response(reader.get_mut(), resp, false, false);
                                }
                            }
                            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                thread::sleep(Duration::from_millis(10));
                            }
                            Err(e) => {
                                eprintln!(
                                    "[trajectdb-coord] transient health accept error (retrying): {e}"
                                );
                                thread::sleep(Duration::from_millis(20));
                            }
                        }
                    }
                })?,
        )
    } else {
        None
    };

    // Main resilient accept loop (NEVER breaks permanently on transient OS errors like EMFILE/ECONNABORTED!)
    let sd_a = shutdown.clone();
    let join = thread::Builder::new()
        .name("trajectdb-coord-accept".into())
        .spawn(move || {
            while !sd_a.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        if let Err(mpsc::TrySendError::Full(s)) = tx.try_send(stream) {
                            let _ = ov_tx.try_send(s);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => {
                        if sd_a.load(Ordering::Acquire) {
                            break;
                        }
                        eprintln!("[trajectdb-coord] transient accept error (backing off 20ms): {e}");
                        thread::sleep(Duration::from_millis(20));
                    }
                }
            }
            drop(tx);
            drop(ov_tx);
        })?;

    Ok(CoordinatorHandle {
        addr: local_addr,
        health_addr,
        state,
        draining,
        shutdown,
        join: Some(join),
        health_join,
        prober_join: Some(prober_join),
        raft_sync_join,
        worker_joins,
        overflow_joins,
    })
}

fn dispatch_health_only(state: &CoordinatorState, req: &HttpRequest) -> HttpResponse {
    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") | ("GET", "/healthz") => {
            HttpResponse::json(200, r#"{"status":"ok","role":"coordinator"}"#.into())
        }
        ("GET", "/readyz") => match state.check_readiness() {
            Ok(()) => HttpResponse::json(200, r#"{"status":"ready","role":"coordinator"}"#.into()),
            Err(reason) => HttpResponse::error_json(503, &reason).with_header("Retry-After", "2"),
        },
        ("GET", "/metrics") => render_coordinator_metrics(state),
        _ => HttpResponse::error_json(404, "health listener only serves /healthz, /readyz, /metrics"),
    }
}

fn render_coordinator_metrics(state: &CoordinatorState) -> HttpResponse {
    let Ok(ring) = state.ring.read() else {
        return HttpResponse::error_json(500, "coordinator ring lock poisoned");
    };
    let (rebal_active, rebal_migrated) = state
        .active_migration
        .read()
        .ok()
        .and_then(|g| {
            g.as_ref().map(|m| {
                (
                    u8::from(matches!(
                        m.phase,
                        RebalancePhase::Preparing
                            | RebalancePhase::Backfilling
                            | RebalancePhase::Verifying
                    )),
                    m.spans_migrated,
                )
            })
        })
        .unwrap_or((0, 0));
    let body = format!(
        "# TYPE trajectdb_coordinator_shards gauge\ntrajectdb_coordinator_shards {}\n\
         # TYPE trajectdb_coordinator_ejected_endpoints gauge\ntrajectdb_coordinator_ejected_endpoints {}\n\
         # TYPE trajectdb_coordinator_routed_writes_total counter\ntrajectdb_coordinator_routed_writes_total {}\n\
         # TYPE trajectdb_coordinator_scatter_queries_total counter\ntrajectdb_coordinator_scatter_queries_total {}\n\
         # TYPE trajectdb_coordinator_replica_failovers_total counter\ntrajectdb_coordinator_replica_failovers_total {}\n\
         # TYPE trajectdb_coordinator_pooled_reuses_total counter\ntrajectdb_coordinator_pooled_reuses_total {}\n\
         # TYPE trajectdb_coordinator_rebalance_active gauge\ntrajectdb_coordinator_rebalance_active {}\n\
         # TYPE trajectdb_coordinator_rebalance_spans_migrated_total counter\ntrajectdb_coordinator_rebalance_spans_migrated_total {}\n",
        ring.shard_count(),
        state.health.ejected_count(),
        state.routed_writes.load(Ordering::Relaxed),
        state.scatter_queries.load(Ordering::Relaxed),
        state.replica_failovers.load(Ordering::Relaxed),
        state.pooled_reuses.load(Ordering::Relaxed),
        rebal_active,
        rebal_migrated
    );
    HttpResponse::bytes(200, "text/plain; version=0.0.4", body.into_bytes())
}

/// Poll external Raft control-plane HTTPS/mTLS `/topology` endpoints for stateless HPA Coordinators!
fn sync_ring_from_raft_http(state: &CoordinatorState) -> Result<u64> {
    let mut last_err = DbError::Http("no Raft topology endpoints configured".into());
    let raft_tls = state
        .raft_client_tls
        .as_ref()
        .or_else(|| state.effective_client_tls());
    let require_https_shards = state.effective_client_tls().is_some() || state.server_tls_enabled;
    for ep in &state.raft_http_endpoints {
        let Some(norm_ep) = normalize_valid_endpoint(ep, require_https_shards) else {
            last_err = DbError::InvalidArgument(if require_https_shards {
                format!(
                    "refusing invalid or plaintext Raft topology endpoint '{ep}' while coordinator TLS is enabled"
                )
            } else {
                format!("refusing invalid Raft topology endpoint '{ep}'")
            });
            continue;
        };
        match http_call_pooled_with_tls(
            state,
            &norm_ep,
            "GET",
            "/topology",
            &[],
            &[],
            1024 * 1024,
            None,
            true,
            raft_tls,
        ) {
            Ok((200, body)) => {
                let txt = String::from_utf8_lossy(&body);
                let val = json::parse(&txt)?;
                let epoch = val.get("epoch").and_then(|v| v.as_u64()).unwrap_or(0);
                if epoch > state.synced_catalog_epoch.load(Ordering::Acquire)
                    && let Some(shards_obj) = val.get("shards").and_then(|v| v.as_object())
                {
                    let existing_by_shard: HashMap<u32, Vec<String>> = state
                        .ring
                        .read()
                        .map(|r| {
                            r.all_shards()
                                .into_iter()
                                .map(|sg| (sg.shard_id, sg.endpoints.clone()))
                                .collect()
                        })
                        .unwrap_or_default();
                    let mut new_ring = ConsistentHashRing::new(128);
                    let mut skipped_invalid = 0usize;
                    for (sid_str, eps_val) in shards_obj {
                        if let Ok(sid) = sid_str.parse::<u32>()
                            && let Some(arr) = eps_val.as_array()
                        {
                            let mut eps = Vec::new();
                            let mut shard_had_invalid = false;
                            for x in arr {
                                if let Some(raw) = x.as_str() {
                                    if let Some(norm) =
                                        normalize_valid_endpoint(raw, require_https_shards)
                                    {
                                        eps.push(norm);
                                    } else {
                                        skipped_invalid += 1;
                                        shard_had_invalid = true;
                                    }
                                }
                            }
                            if !eps.is_empty() {
                                new_ring.add_shard(sid, eps);
                            } else if shard_had_invalid
                                && let Some(prev_eps) = existing_by_shard.get(&sid)
                                && !prev_eps.is_empty()
                            {
                                // Preserve previously-healthy shard endpoints so a single poisoned
                                // plaintext/invalid shard entry NEVER evicts a healthy shard!
                                new_ring.add_shard(sid, prev_eps.clone());
                            }
                        }
                    }
                    let has_existing_shards = !existing_by_shard.is_empty();
                    if new_ring.shard_count() == 0 && skipped_invalid > 0 && !has_existing_shards {
                        return Err(DbError::InvalidArgument(
                            "refusing Raft topology containing only invalid or plaintext shard URLs".into(),
                        ));
                    }
                    if new_ring.shard_count() > 0
                        && let Ok(mut ring_w) = state.ring.write()
                        && epoch > state.synced_catalog_epoch.load(Ordering::Acquire)
                    {
                        *ring_w = new_ring;
                        state.synced_catalog_epoch.store(epoch, Ordering::Release);
                    }
                }
                return Ok(epoch);
            }
            Ok((code, _)) => {
                last_err = DbError::Http(format!("Raft topology endpoint {ep} returned HTTP {code}"));
            }
            Err(ShardCallError::ConnectFailed(e))
            | Err(ShardCallError::InFlightFailed(e))
            | Err(ShardCallError::PayloadTooLarge(e)) => {
                last_err = e;
            }
        }
    }
    Err(last_err)
}

/// Synchronize coordinator shard ring from the embedded Raft control plane using quorum-verified
/// lease checks, validating & normalizing shard URLs and enforcing `https://` when TLS is enabled!
fn sync_ring_from_control_plane(state: &CoordinatorState) -> Result<u64> {
    let Some(ref cp) = state.control_plane else {
        return Ok(state.synced_catalog_epoch.load(Ordering::Acquire));
    };
    let cat = cp.catalog_quorum_checked()?;
    if cat.epoch > state.synced_catalog_epoch.load(Ordering::Acquire) {
        let require_https_shards = state.client_tls.is_some() || state.server_tls_enabled;
        let existing_by_shard: HashMap<u32, Vec<String>> = state
            .ring
            .read()
            .map(|r| {
                r.all_shards()
                    .into_iter()
                    .map(|sg| (sg.shard_id, sg.endpoints.clone()))
                    .collect()
            })
            .unwrap_or_default();
        let mut new_ring = ConsistentHashRing::new(128);
        let mut skipped_invalid = 0usize;
        for (&sid, raw_eps) in &cat.shards {
            let mut eps = Vec::new();
            let mut shard_had_invalid = false;
            for raw in raw_eps {
                if let Some(norm) = normalize_valid_endpoint(raw, require_https_shards) {
                    eps.push(norm);
                } else {
                    skipped_invalid += 1;
                    shard_had_invalid = true;
                }
            }
            if !eps.is_empty() {
                new_ring.add_shard(sid, eps);
            } else if shard_had_invalid
                && let Some(prev_eps) = existing_by_shard.get(&sid)
                && !prev_eps.is_empty()
            {
                // Preserve previously-healthy shard endpoints when an update poisons one shard
                // with plaintext/invalid URLs!
                new_ring.add_shard(sid, prev_eps.clone());
            }
        }
        let has_existing_shards = !existing_by_shard.is_empty();
        if new_ring.shard_count() == 0 && skipped_invalid > 0 && !has_existing_shards {
            return Ok(state.synced_catalog_epoch.load(Ordering::Acquire));
        }
        if (new_ring.shard_count() > 0 || cat.shards.is_empty())
            && let Ok(mut ring_w) = state.ring.write()
            && cat.epoch > state.synced_catalog_epoch.load(Ordering::Acquire)
        {
            if new_ring.shard_count() > 0 {
                *ring_w = new_ring;
            }
            state
                .synced_catalog_epoch
                .store(cat.epoch, Ordering::Release);
        }
    }
    Ok(cat.epoch)
}

fn handle_coord_conn(
    stream: MaybeTlsStream,
    state: &CoordinatorState,
    shutdown: &AtomicBool,
    draining: &AtomicBool,
) {
    let mut reader = BufReader::with_capacity(16 * 1024, stream);
    let mut requests_served = 0usize;

    loop {
        if shutdown.load(Ordering::Acquire) || requests_served >= MAX_KEEPALIVE_REQUESTS {
            break;
        }
        let is_keepalive_idle = requests_served > 0;
        let first_timeout = if is_keepalive_idle {
            KEEPALIVE_IDLE_TIMEOUT
        } else {
            Duration::from_secs(10)
        };

        let parsed = match read_http_request_from_reader(&mut reader, first_timeout, is_keepalive_idle) {
            Ok(Some(p)) => p,
            Ok(None) => break,
            Err((status, msg)) => {
                let resp = HttpResponse::error_json(status, &msg);
                let _ = write_http_response(reader.get_mut(), resp, false, false);
                break;
            }
        };
        requests_served += 1;
        let keep_alive = parsed.keep_alive
            && !shutdown.load(Ordering::Acquire)
            && !draining.load(Ordering::Acquire)
            && requests_served < MAX_KEEPALIVE_REQUESTS;

        let resp = dispatch_coordinator(state, &parsed.req);
        if write_http_response(reader.get_mut(), resp, keep_alive, false).is_err() {
            break;
        }
        if !keep_alive {
            break;
        }
    }
    let _ = reader.into_inner();
}

fn full_target_path(req: &HttpRequest) -> String {
    if req.query.is_empty() {
        req.path.clone()
    } else {
        format!("{}?{}", req.path, req.query)
    }
}

fn canonical_shard_key(raw: &str) -> String {
    if let Ok(tid) = TraceId::parse_flexible(raw) {
        tid.to_hex()
    } else {
        raw.trim().to_string()
    }
}

fn extract_fwd_headers(req: &HttpRequest) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut has_ch_key = false;
    for k in [
        "authorization",
        "x-api-key",
        "x-clickhouse-key",
        "x-clickhouse-user",
        "idempotency-key",
        "content-type",
    ] {
        if let Some(v) = req.headers.get(k) {
            if k == "x-clickhouse-key" || k == "x-api-key" || k == "authorization" {
                has_ch_key = true;
            }
            out.push((k.to_string(), v.clone()));
        }
    }
    if !has_ch_key
        && let Some(pwd) = parse_query_param(&req.query, "password")
            .map(|p| url_decode(&p))
            .filter(|s| !s.is_empty())
    {
        out.push(("x-clickhouse-key".into(), pwd));
    }
    out
}

/// Derive a deterministic per-shard `Idempotency-Key` (`<req_key>:shard-<sid>`, or a 70-byte
/// BLAKE3 hash when `<req_key>:shard-<sid>` would exceed the shard's 256-byte limit!) so parallel
/// multi-shard writes are ALWAYS safely deduplicated even for 241..=256 byte client keys!
fn derive_shard_headers(fwd_hdrs: &[(String, String)], shard_id: u32) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(fwd_hdrs.len() + 1);
    for (k, v) in fwd_hdrs {
        if k.eq_ignore_ascii_case("idempotency-key") {
            let candidate = format!("{v}:shard-{shard_id}");
            let bounded = if candidate.len() <= 256 {
                candidate
            } else {
                let h = blake3::hash(candidate.as_bytes());
                format!("h:{}:s{shard_id}", crate::codec::base64::hex_encode(&h))
            };
            out.push((k.clone(), bounded));
        } else {
            out.push((k.clone(), v.clone()));
        }
    }
    out
}

fn is_sql_readonly_statement(stmt: &crate::query::ast::Statement) -> bool {
    use crate::query::ast::Statement;
    match stmt {
        Statement::Select(_)
        | Statement::ShowTables
        | Statement::ShowViews
        | Statement::ShowIndexes
        | Statement::ShowTiers
        | Statement::ShowRoles
        | Statement::ShowPolicies
        | Statement::ShowTriggers
        | Statement::ShowQueries { .. }
        | Statement::ShowTree { .. }
        | Statement::ShowTimeline { .. }
        | Statement::ShowLineage
        | Statement::DescribeTable { .. }
        | Statement::Listen { .. }
        | Statement::Stats
        | Statement::HybridSearch { .. }
        | Statement::RecallMemory { .. }
        | Statement::DiffExperiments { .. }
        | Statement::DiffTrajectories { .. }
        | Statement::AnalyzeCache { .. }
        | Statement::AnalyzeVoice { .. }
        | Statement::SyncMultimodal { .. }
        | Statement::ClusterFailures { .. }
        | Statement::MineDpo { .. }
        | Statement::MineGrpo { .. }
        | Statement::VerifyIntegrity => true,
        Statement::SetOp { left, right, .. } => {
            is_sql_readonly_statement(left) && is_sql_readonly_statement(right)
        }
        Statement::Explain(inner) => is_sql_readonly_statement(inner),
        // All DDL, DML, RBAC/RLS mutations, admin mutations, EXPLAIN ANALYZE, prepared/tx commands
        // are treated as writes so Raft quorum fencing ALWAYS blocks them when quorum is lost!
        _ => false,
    }
}

/// Fail-closed SQL write classifier: returns `true` unless the statement cleanly parses as a
/// strictly read-only SQL/ATQL query (also strips trailing ClickHouse `FORMAT <fmt>` clauses).
fn sql_str_is_mutating(raw_sql: &str) -> bool {
    let mut sql = raw_sql.trim().to_string();
    if sql.is_empty() {
        return false;
    }
    let upper = sql.to_ascii_uppercase();
    if let Some(fpos) = upper.rfind(" FORMAT ") {
        let fmt_tail = sql[fpos + 8..].trim().trim_end_matches(';').trim();
        if !fmt_tail.is_empty() && !fmt_tail.contains(' ') {
            sql = sql[..fpos].trim().to_string();
        }
    }
    match crate::query::parser::parse_query(&sql) {
        Ok(stmt) => !is_sql_readonly_statement(&stmt),
        // Unrecognized syntax (e.g. ClickHouse `INSERT INTO ... FORMAT JSONEachRow\n{...}`)
        // MUST fail closed as mutating so quorum loss blocks it!
        Err(_) => true,
    }
}

fn sql_request_is_mutating(req: &HttpRequest) -> bool {
    let q_param = parse_query_param(&req.query, "query")
        .map(|q| url_decode(&q))
        .unwrap_or_default();
    if q_param
        .trim_start()
        .to_ascii_uppercase()
        .starts_with("INSERT INTO ")
    {
        return true;
    }
    let mut sql = q_param;
    if !req.body.is_empty() {
        let Ok(body_str) = std::str::from_utf8(&req.body) else {
            return true;
        };
        let trimmed = body_str.trim();
        if trimmed.to_ascii_uppercase().starts_with("INSERT INTO ") {
            return true;
        }
        if !trimmed.is_empty() {
            if sql.is_empty() {
                if let Ok(val) = json::parse(trimmed)
                    && let Some(q) = val
                        .get("query")
                        .or_else(|| val.get("sql"))
                        .and_then(|v| v.as_str())
                {
                    sql = q.to_string();
                } else {
                    sql = trimmed.to_string();
                }
            } else {
                sql.push(' ');
                sql.push_str(trimmed);
            }
        }
    }
    let (stripped, _) = strip_trailing_clickhouse_format(&sql);
    let ch_params = extract_clickhouse_query_params(&req.query);
    let eff_sql = if !ch_params.is_empty() {
        substitute_clickhouse_params(&stripped, &ch_params).unwrap_or(stripped)
    } else {
        stripped
    };
    sql_str_is_mutating(&eff_sql)
}

fn is_write_request(req: &HttpRequest) -> bool {
    match (req.method.as_str(), req.path.as_str()) {
        // ClickHouse GET /?query=... can carry mutating SQL statements!
        ("GET", "/") if !req.query.is_empty() => sql_request_is_mutating(req),
        ("GET", _) | ("HEAD", _) | ("OPTIONS", _) => false,
        // Analytical SQL / Arrow / Parquet / ClickHouse endpoints: inspect the SQL AST!
        (
            "POST",
            "/api/v1/query"
            | "/api/v1/flight/query"
            | "/api/v1/arrow/query"
            | "/api/v1/export/parquet"
            | "/",
        ) => sql_request_is_mutating(req),
        ("POST", "/api/v1/flight/rl" | "/api/v1/arrow/rl" | "/api/v1/cluster" | "/api/v1/failures/cluster") => false,
        // MCP JSON-RPC 2.0 endpoint: fence `trajectdb_store_memory` and mutating `trajectdb_query_sql`
        ("POST", "/mcp") => {
            let Ok(s) = std::str::from_utf8(&req.body) else {
                return true;
            };
            let Ok(val) = json::parse(s) else {
                return false;
            };
            if val.get("method").and_then(|v| v.as_str()) != Some("tools/call") {
                return false;
            }
            let params = val.get("params");
            let tool = params
                .and_then(|p| p.get("name"))
                .and_then(|v| v.as_str())
                .unwrap_or("");
            match tool {
                "trajectdb_store_memory" => true,
                "trajectdb_query_sql" => {
                    let q = params
                        .and_then(|p| p.get("arguments"))
                        .and_then(|a| a.get("query"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("");
                    sql_str_is_mutating(q)
                }
                _ => false,
            }
        }
        // All other POST/PUT/DELETE/PATCH endpoints are mutating writes
        ("POST" | "PUT" | "DELETE" | "PATCH", _) => true,
        _ => false,
    }
}

fn dispatch_coordinator(state: &CoordinatorState, req: &HttpRequest) -> HttpResponse {
    let mut fwd_hdrs = extract_fwd_headers(req);
    let is_probe = matches!(
        (req.method.as_str(), req.path.as_str()),
        ("GET", "/health") | ("GET", "/healthz") | ("GET", "/readyz") | ("GET", "/metrics")
    );
    let has_raft = state.control_plane.is_some() || !state.raft_http_endpoints.is_empty();
    if !is_probe && has_raft {
        let is_write = is_write_request(req);
        if is_write {
            // Writes ALWAYS fail closed if Raft control-plane quorum lease expired (embedded OR polling)!
            if !state.quorum_lease_valid.load(Ordering::Acquire) {
                let res = if state.control_plane.is_some() {
                    sync_ring_from_control_plane(state)
                } else {
                    sync_ring_from_raft_http(state)
                };
                match res {
                    Ok(_) => state.quorum_lease_valid.store(true, Ordering::Release),
                    Err(e) => return HttpResponse::error_json(503, &e.to_string()),
                }
            }
        }
        let epoch = state.synced_catalog_epoch.load(Ordering::Acquire);
        if epoch > 0 {
            fwd_hdrs.push(("x-trajectdb-topology-epoch".into(), epoch.to_string()));
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") | ("GET", "/healthz") => {
            HttpResponse::json(200, r#"{"status":"ok","role":"coordinator"}"#.into())
        }
        ("GET", "/readyz") => match state.check_readiness() {
            Ok(()) => HttpResponse::json(200, r#"{"status":"ready","role":"coordinator"}"#.into()),
            Err(reason) => HttpResponse::error_json(503, &reason).with_header("Retry-After", "2"),
        },
        ("GET", "/api/v1/cluster/topology") => {
            if !state.check_coord_auth(req) {
                return HttpResponse::error_json(
                    401,
                    "unauthorized: valid API key required for /api/v1/cluster/topology",
                );
            }
            // Refresh topology opportunistically if control plane is attached
            if state.control_plane.is_some() {
                let _ = sync_ring_from_control_plane(state);
            }
            let Ok(ring) = state.ring.read() else {
                return HttpResponse::error_json(500, "coordinator ring lock poisoned");
            };
            HttpResponse::json(200, ring.to_json().to_canonical_string())
        }
        ("GET", "/api/v1/cluster/rebalance/status") => {
            if !state.check_coord_auth(req) {
                return HttpResponse::error_json(
                    401,
                    "unauthorized: valid API key required for /api/v1/cluster/rebalance/status",
                );
            }
            let Ok(guard) = state.active_migration.read() else {
                return HttpResponse::error_json(500, "rebalance lock poisoned");
            };
            match guard.as_ref() {
                Some(mig) => HttpResponse::json(200, mig.to_json().to_canonical_string()),
                None => HttpResponse::json(200, r#"{"phase":"IDLE","dual_write_active":false}"#.into()),
            }
        }
        ("POST", "/api/v1/cluster/rebalance") => {
            if !state.check_coord_auth(req) {
                return HttpResponse::error_json(
                    401,
                    "unauthorized: valid API key required for /api/v1/cluster/rebalance",
                );
            }
            if !state.check_coord_admin_auth(req) {
                return HttpResponse::error_json(
                    403,
                    "forbidden: admin API key required for /api/v1/cluster/rebalance",
                );
            }
            handle_cluster_rebalance(state, req, &fwd_hdrs)
        }
        ("GET", "/metrics") => {
            if !state.check_coord_auth(req) {
                return HttpResponse::error_json(
                    401,
                    "unauthorized: valid API key required for /metrics",
                );
            }
            render_coordinator_metrics(state)
        }
        // Route writes by consistent hash of canonicalized trace_id / user_id
        ("POST", "/api/v1/spans") | ("POST", "/api/v1/spans/batch") => {
            route_span_write(state, req, &fwd_hdrs)
        }
        ("POST", "/v1/traces") => route_otlp_write(state, req, &fwd_hdrs),
        ("POST", "/api/v1/scores") | ("POST", "/api/v1/annotations") => {
            route_keyed_write(state, req, "trace_id", &fwd_hdrs)
        }
        ("GET", "/api/v1/annotations") => scatter_gather_annotations(state, req, &fwd_hdrs),
        ("GET", "/api/v1/attributes/values") => scatter_gather_attribute_values(state, req, &fwd_hdrs),
        ("GET", "/api/v1/autocomplete") => scatter_gather_autocomplete(state, req, &fwd_hdrs),
        ("POST", "/api/v1/cluster") | ("POST", "/api/v1/failures/cluster") => {
            scatter_gather_cluster(state, req, &fwd_hdrs)
        }
        ("POST", "/api/v1/memories") | ("POST", "/api/v1/memories/recall") => {
            route_keyed_write(state, req, "user_id", &fwd_hdrs)
        }
        ("POST", "/api/v1/robotics/frames") => route_keyed_write(state, req, "trace_id", &fwd_hdrs),
        ("POST", "/api/v1/rl/signals") => route_keyed_write(state, req, "trace_id", &fwd_hdrs),
        ("POST", "/api/v1/media") => route_keyed_write(state, req, "trace_id", &fwd_hdrs),
        ("POST", "/api/v1/computer-use") => route_keyed_write(state, req, "trace_id", &fwd_hdrs),
        ("POST", "/api/v1/voice/sessions")
        | ("POST", "/api/v1/voice/turns")
        | ("POST", "/api/v1/media/tracks") => route_keyed_write(state, req, "trace_id", &fwd_hdrs),

        // Scatter-gather analytical endpoints (JSON SQL, Arrow IPC, Zstd Parquet v2, ClickHouse HTTP, MCP!)
        ("POST", "/api/v1/query") => scatter_gather_query(state, req, &fwd_hdrs),
        ("POST", "/mcp") => handle_coordinator_mcp(state, req, &fwd_hdrs),
        ("POST", "/api/v1/flight/query") | ("POST", "/api/v1/arrow/query") => {
            scatter_gather_flight_query(state, req, &fwd_hdrs)
        }
        ("POST", "/api/v1/flight/rl") | ("POST", "/api/v1/arrow/rl") => {
            scatter_gather_flight_rl(state, req, &fwd_hdrs)
        }
        ("POST", "/api/v1/export/parquet") => scatter_gather_parquet_export(state, req, &fwd_hdrs),
        ("GET", "/") if !req.query.is_empty() => scatter_gather_clickhouse(state, req, &fwd_hdrs),
        ("POST", "/") => scatter_gather_clickhouse(state, req, &fwd_hdrs),

        ("GET", "/api/v1/stats") => scatter_gather_stats(state, &fwd_hdrs),
        ("POST", "/api/v1/admin/flush") | ("POST", "/api/v1/admin/compact") => {
            broadcast_admin(state, &full_target_path(req), &fwd_hdrs)
        }
        _ => {
            // Dynamic trace route `/api/v1/traces/<tid>/...` -> canonicalize tid & preserve query string!
            let segs: Vec<&str> = req.path.trim_matches('/').split('/').collect();
            if segs.len() >= 4 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "traces" {
                let key = canonical_shard_key(segs[3]);
                return forward_to_key_shard(
                    state,
                    &key,
                    &req.method,
                    &full_target_path(req),
                    &req.body,
                    &fwd_hdrs,
                );
            }
            HttpResponse::error_json(
                404,
                &format!("coordinator route not found: {} {}", req.method, req.path),
            )
        }
    }
}

/// Parallel multi-shard span batch router with per-shard deterministic `Idempotency-Key`
/// and structured partial-failure reporting!
fn route_span_write(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return HttpResponse::error_json(400, "invalid JSON");
    };

    let mut spans: Vec<JsonValue> = if let Some(arr) = val.as_array() {
        arr.to_vec()
    } else if let Some(arr) = val.get("spans").and_then(|v| v.as_array()) {
        arr.to_vec()
    } else {
        vec![val]
    };
    let input_span_count = spans.len();

    // Enforce Coordinator `can_write` + tenant write-scope isolation BEFORE routing to
    // Multi-Raft quorum (which bypasses shard HTTP RBAC) or HTTP shards!
    if !state.api_key_policies.is_empty()
        || (state.multi_raft_router.is_some() && !state.api_key_hashes.is_empty())
    {
        let mut parsed_spans = Vec::with_capacity(spans.len());
        for item in &spans {
            match Span::from_json(item) {
                Ok(sp) => parsed_spans.push(sp),
                Err(e) => return HttpResponse::error_json(400, &format!("invalid span JSON: {e}")),
            }
        }
        if let Err((code, msg)) = state.enforce_span_write_policy(req, &mut parsed_spans) {
            return HttpResponse::error_json(code, &msg);
        }
        spans = parsed_spans.iter().map(|sp| sp.to_json()).collect();
    }

    let (_write_guard, ring, dual_write_target) = match state.enter_write_snapshot() {
        Ok(s) => s,
        Err(e) => return HttpResponse::error_json(500, &e),
    };

    let mut by_shard: BTreeMap<u32, (Vec<String>, bool, Vec<JsonValue>)> = BTreeMap::new();
    for mut sp in spans {
        let key = sp
            .get("trace_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(canonical_shard_key)
            .unwrap_or_else(|| TraceId::new_random().to_hex());

        // When live shard rebalancing dual-write is active, ensure both primary and target shards
        // receive identical concrete (trace_id, span_id) so idempotent backfill deduplicates 100%!
        let needs_dual = if let Some((new_sid, _, ref t_ring)) = dual_write_target {
            let primary_sid = ring.route(&key).map(|s| s.shard_id);
            let target_sid = t_ring.route(&key).map(|s| s.shard_id);
            target_sid == Some(new_sid) && primary_sid != Some(new_sid)
        } else {
            false
        };
        let needs_trace_id_pin = needs_dual || state.multi_raft_router.is_some();
        if needs_trace_id_pin && let JsonValue::Object(ref mut map) = sp {
            let has_tid = map
                .get("trace_id")
                .and_then(|v| v.as_str())
                .is_some_and(|s| !s.is_empty());
            if !has_tid {
                map.insert("trace_id".into(), JsonValue::String(key.clone()));
            }
            if needs_dual {
                let has_sid = map
                    .get("span_id")
                    .and_then(|v| v.as_str())
                    .is_some_and(|s| !s.is_empty());
                if !has_sid {
                    map.insert(
                        "span_id".into(),
                        JsonValue::String(SpanId::new_random().to_hex()),
                    );
                }
            }
        }

        if needs_dual && let Some((new_sid, ref new_eps, _)) = dual_write_target {
            by_shard
                .entry(new_sid)
                .or_insert_with(|| (new_eps.clone(), true, Vec::new()))
                .2
                .push(sp.clone());
        }
        if let Some(sg) = ring.route(&key) {
            by_shard
                .entry(sg.shard_id)
                .or_insert_with(|| (sg.endpoints.clone(), false, Vec::new()))
                .2
                .push(sp);
        }
    }

    type ShardWriteJob = (u32, Vec<String>, bool, Vec<JsonValue>);
    let shard_jobs: Vec<ShardWriteJob> = by_shard
        .into_iter()
        .map(|(sid, (eps, is_dual, batch))| (sid, eps, is_dual, batch))
        .collect();

    type ShardWriteOutcome = (u32, bool, usize, Result<(u16, Vec<u8>)>);
    let outcomes: Vec<ShardWriteOutcome> = thread::scope(|scope| {
        let handles: Vec<_> = shard_jobs
            .iter()
            .map(|(sid, eps, is_dual, batch)| {
                let sid = *sid;
                let is_dual = *is_dual;
                let cnt = batch.len();
                scope.spawn(move || {
                    // When Multi-Raft `ShardLeaderRouter` is attached and owns this shard,
                    // route batches through Raft quorum consensus with automatic leader failover!
                    if let Some(ref router) = state.multi_raft_router
                        && !router.tracker().candidate_replicas(sid).is_empty()
                    {
                        let mut parsed = Vec::with_capacity(batch.len());
                        for item in batch {
                            match Span::from_json(item) {
                                Ok(sp) => parsed.push(sp),
                                Err(e) => {
                                    return (
                                        sid,
                                        is_dual,
                                        cnt,
                                        Ok((400, format!("invalid span JSON: {e}").into_bytes())),
                                    );
                                }
                            }
                        }
                        let res = router
                            .propose_span_batch_quorum(sid, parsed, Duration::from_secs(10))
                            .map(|receipt| {
                                let ack = format!(
                                    r#"{{"ingested":{},"raft_index":{},"raft_term":{},"leader_id":{}}}"#,
                                    receipt.applied_spans,
                                    receipt.index,
                                    receipt.term,
                                    receipt.leader_id
                                );
                                (201u16, ack.into_bytes())
                            });
                        return (sid, is_dual, cnt, res);
                    }

                    let payload = JsonValue::Array(batch.clone())
                        .to_canonical_string()
                        .into_bytes();
                    let sh_hdrs = derive_shard_headers(fwd_hdrs, sid);
                    let path = if is_dual {
                        "/api/v1/spans/batch?dedup_span_id=1"
                    } else {
                        "/api/v1/spans/batch"
                    };
                    let res = send_with_safe_failover(
                        state,
                        eps,
                        "POST",
                        path,
                        &payload,
                        &sh_hdrs,
                        false,
                        state.max_fanin_bytes,
                    );
                    (sid, is_dual, cnt, res)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    (
                        0,
                        false,
                        0,
                        Err(DbError::Http("shard write worker panicked".into())),
                    )
                })
            })
            .collect()
    });

    let mut total_ingested = 0usize;
    let mut total_rejected = 0usize;
    let mut shards_written = 0usize;
    let mut failed_shards = Vec::new();
    let mut first_err_code = 502u16;

    for (sid, is_dual, cnt, res) in outcomes {
        match res {
            Ok((200..=299, _)) => {
                if !is_dual {
                    total_ingested += cnt;
                    shards_written += 1;
                    state
                        .routed_writes
                        .fetch_add(cnt as u64, Ordering::Relaxed);
                }
            }
            Ok((code, body)) => {
                if !is_dual {
                    total_rejected += cnt;
                }
                if failed_shards.is_empty() {
                    first_err_code = code;
                }
                failed_shards.push(format!(
                    "shard {sid} HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ));
            }
            Err(e) => {
                if !is_dual {
                    total_rejected += cnt;
                }
                failed_shards.push(format!("shard {sid}: {e}"));
            }
        }
    }

    if failed_shards.is_empty() {
        let reported = total_ingested.min(input_span_count);
        HttpResponse::json(
            201,
            format!(r#"{{"ingested":{reported},"shards_written":{shards_written}}}"#),
        )
    } else {
        let mut out = BTreeMap::new();
        out.insert("ingested".into(), JsonValue::Int(total_ingested as i64));
        out.insert("rejected".into(), JsonValue::Int(total_rejected as i64));
        out.insert(
            "shards_written".into(),
            JsonValue::Int(shards_written as i64),
        );
        out.insert(
            "error".into(),
            JsonValue::String(failed_shards.join("; ")),
        );
        HttpResponse::json(first_err_code, JsonValue::Object(out).to_canonical_string())
    }
}

/// Direct Rust-API span ingestion through the Coordinator's consistent-hash ring, using
/// `ShardLeaderRouter::propose_span_batch_quorum` whenever Multi-Raft is attached!
fn ingest_spans_direct(
    state: &CoordinatorState,
    spans: Vec<Span>,
    fwd_hdrs: &[(String, String)],
) -> Result<usize> {
    if spans.is_empty() {
        return Ok(0);
    }
    let (_write_guard, ring, _) = state
        .enter_write_snapshot()
        .map_err(DbError::LockPoisoned)?;

    let mut by_shard: BTreeMap<u32, (Vec<String>, Vec<Span>)> = BTreeMap::new();
    for sp in spans {
        let key = canonical_shard_key(&sp.trace_id.to_hex());
        let sg = ring
            .route(&key)
            .ok_or_else(|| DbError::InvalidArgument("coordinator has no shards configured".into()))?;
        by_shard
            .entry(sg.shard_id)
            .or_insert_with(|| (sg.endpoints.clone(), Vec::new()))
            .1
            .push(sp);
    }

    let mut total_ingested = 0usize;
    for (sid, (eps, batch)) in by_shard {
        let cnt = batch.len();
        if let Some(ref router) = state.multi_raft_router
            && !router.tracker().candidate_replicas(sid).is_empty()
        {
            router.propose_span_batch_quorum(sid, batch, Duration::from_secs(10))?;
            total_ingested += cnt;
            state
                .routed_writes
                .fetch_add(cnt as u64, Ordering::Relaxed);
            continue;
        }
        let payload = JsonValue::Array(batch.iter().map(|s| s.to_json()).collect())
            .to_canonical_string()
            .into_bytes();
        let sh_hdrs = derive_shard_headers(fwd_hdrs, sid);
        let (code, body) = send_with_safe_failover(
            state,
            &eps,
            "POST",
            "/api/v1/spans/batch",
            &payload,
            &sh_hdrs,
            false,
            state.max_fanin_bytes,
        )?;
        if !(200..300).contains(&code) {
            return Err(DbError::Http(format!(
                "shard {sid} ingest HTTP {code}: {}",
                String::from_utf8_lossy(&body)
            )));
        }
        total_ingested += cnt;
        state
            .routed_writes
            .fetch_add(cnt as u64, Ordering::Relaxed);
    }
    Ok(total_ingested)
}

fn extract_idempotency_key_header(
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> Option<String> {
    req.headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .chain(fwd_hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())))
        .find(|(k, _)| k.eq_ignore_ascii_case("idempotency-key"))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn assign_deterministic_score_id(
    sc: &mut EvalScore,
    raw_json: &JsonValue,
    req_idem_key: Option<&str>,
    row_idx: usize,
    explicit_tenant_scope: Option<&str>,
) {
    if let Some(ts) = explicit_tenant_scope
        && !ts.is_empty()
        && sc.tenant_scope().is_empty()
    {
        sc.set_tenant_scope(ts);
    }
    let eff_tenant = sc.tenant_scope();
    let has_explicit_id = ["score_id", "id"].iter().any(|k| {
        raw_json
            .get(k)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .is_some_and(|s| !s.is_empty() && s.bytes().any(|b| b != b'0' && b != b'-'))
    });
    if has_explicit_id {
        return;
    }
    let item_idem = ["idempotency_key", "dedup_key"]
        .iter()
        .filter_map(|k| raw_json.get(k).and_then(|v| v.as_str()).map(str::trim))
        .find(|s| !s.is_empty());
    if let Some(ik) = item_idem {
        sc.score_id = crate::model::eval::derive_idempotent_score_id_scoped(&eff_tenant, ik);
    } else if let Some(rk) = req_idem_key {
        let composite = format!("{rk}:{row_idx}");
        sc.score_id = crate::model::eval::derive_idempotent_score_id_scoped(&eff_tenant, &composite);
    } else {
        let has_explicit_ver = [
            "version_ns",
            "_version",
            "_peerdb_version",
            "updated_at",
            "created_ns",
            "created_at",
        ]
        .iter()
        .any(|k| raw_json.get(k).is_some_and(|v| !matches!(v, JsonValue::Null)));
        let tid_disp = sc.display_trace_id();
        let sid_disp = sc.display_span_id();
        let ver_tag = if has_explicit_ver && sc.version_ns > 0 {
            format!("{}:{}", sc.evaluator_version, sc.version_ns)
        } else {
            sc.evaluator_version.clone()
        };
        sc.score_id = crate::model::eval::derive_deterministic_score_id_scoped(
            &eff_tenant,
            &tid_disp,
            sid_disp.as_deref(),
            &sc.name,
            &ver_tag,
        );
    }
}

fn inject_score_id_into_json(raw: &JsonValue, score_id: &str) -> JsonValue {
    if let JsonValue::Object(map) = raw {
        let mut cloned = map.clone();
        let has_explicit = ["score_id", "id"].iter().any(|k| {
            cloned
                .get(*k)
                .and_then(|v| v.as_str())
                .map(str::trim)
                .is_some_and(|s| !s.is_empty() && s.bytes().any(|b| b != b'0' && b != b'-'))
        });
        if !has_explicit {
            cloned.insert("score_id".into(), JsonValue::String(score_id.to_string()));
        }
        JsonValue::Object(cloned)
    } else {
        raw.clone()
    }
}

fn build_multi_shard_insert_error_response(
    status: u16,
    committed_shards: &[u32],
    failed_shards: &[(u32, String)],
) -> HttpResponse {
    let mut committed_sorted = committed_shards.to_vec();
    committed_sorted.sort_unstable();
    committed_sorted.dedup();
    let partial_commit = !committed_sorted.is_empty();
    let err_summary: Vec<String> = failed_shards
        .iter()
        .map(|(sid, msg)| format!("shard {sid}: {msg}"))
        .collect();
    let ch_msg = if partial_commit {
        format!(
            "Code: 62. DB::Exception: partial commit (committed_shards={committed_sorted:?}, failed={})",
            err_summary.join("; ")
        )
    } else {
        format!("Code: 62. DB::Exception: {}", err_summary.join("; "))
    };
    let mut obj = BTreeMap::new();
    obj.insert(
        "error".into(),
        JsonValue::String(
            if partial_commit {
                "partial_commit_failure"
            } else {
                "shard_insert_failure"
            }
            .into(),
        ),
    );
    obj.insert("code".into(), JsonValue::Int(62));
    obj.insert("partial_commit".into(), JsonValue::Bool(partial_commit));
    obj.insert(
        "committed_shards".into(),
        JsonValue::Array(
            committed_sorted
                .iter()
                .map(|&s| JsonValue::Int(s as i64))
                .collect(),
        ),
    );
    obj.insert(
        "failed_shards".into(),
        JsonValue::Array(
            failed_shards
                .iter()
                .map(|(sid, msg)| {
                    let mut m = BTreeMap::new();
                    m.insert("shard_id".into(), JsonValue::Int(*sid as i64));
                    m.insert("error".into(), JsonValue::String(msg.clone()));
                    JsonValue::Object(m)
                })
                .collect(),
        ),
    );
    obj.insert("message".into(), JsonValue::String(ch_msg));
    HttpResponse::bytes(
        status,
        "application/json; charset=utf-8",
        JsonValue::Object(obj).to_canonical_string().into_bytes(),
    )
}

fn route_keyed_write(
    state: &CoordinatorState,
    req: &HttpRequest,
    key_field: &str,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8");
    };
    let parsed_body = json::parse(s).ok();
    let (_write_guard, ring, dual_write_target) = match state.enter_write_snapshot() {
        Ok(s) => s,
        Err(e) => return HttpResponse::error_json(500, &e),
    };
    let path = full_target_path(req);

    // Deterministic score ID assignment + tenant-scoped policy check + per-shard routing for `/api/v1/scores`!
    if req.path == "/api/v1/scores"
        && let Some(ref val) = parsed_body
    {
        let req_idem_key = extract_idempotency_key_header(req, fwd_hdrs);
        let is_batch_input =
            val.as_array().is_some() || val.get("scores").and_then(|x| x.as_array()).is_some();
        let mut raw_items: Vec<JsonValue> = if let Some(arr) = val.as_array() {
            arr.to_vec()
        } else if let Some(arr) = val.get("scores").and_then(|x| x.as_array()) {
            arr.to_vec()
        } else {
            vec![val.clone()]
        };
        if raw_items.is_empty() {
            return HttpResponse::json(201, r#"{"upserted":0}"#.to_string());
        }
        // Enforce Coordinator `can_write` + tenant write-scope isolation + trace ownership check
        // BEFORE Multi-Raft quorum or HTTP shard forwarding!
        let (caller_role, caller_tenant_scope) = if !state.api_key_policies.is_empty()
            || (state.multi_raft_router.is_some() && !state.api_key_hashes.is_empty())
        {
            match state.enforce_score_write_policy(req, &mut raw_items, &ring, fwd_hdrs) {
                Ok(Some((r, ts))) => (Some(r), ts),
                Ok(None) => (None, None),
                Err((code, msg)) => return HttpResponse::error_json(code, &msg),
            }
        } else {
            (None, None)
        };
        struct ScoreShardBatch {
            endpoints: Vec<String>,
            scores: Vec<EvalScore>,
            jsons: Vec<JsonValue>,
        }
        type ScoreShardOutcome = (u32, Result<(u16, Vec<u8>)>);
        let mut by_shard: BTreeMap<u32, ScoreShardBatch> = BTreeMap::new();
        let mut total_count = 0usize;
        for (idx, it) in raw_items.iter().enumerate() {
            let mut sc = match EvalScore::from_json(it) {
                Ok(sc) => sc,
                Err(e) => return HttpResponse::error_json(400, &e.to_string()),
            };
            assign_deterministic_score_id(
                &mut sc,
                it,
                req_idem_key.as_deref(),
                idx,
                caller_tenant_scope.as_deref(),
            );
            let enriched_json = inject_score_id_into_json(it, &sc.score_id);
            let shard_key = canonical_shard_key(&sc.trace_id.to_hex());
            let primary_sg = match ring.route(&shard_key) {
                Some(sg) => sg,
                None => return HttpResponse::error_json(500, "empty shard ring"),
            };
            if let Some((new_sid, ref new_eps, ref t_ring)) = dual_write_target
                && t_ring.route(&shard_key).map(|sg| sg.shard_id) == Some(new_sid)
                && primary_sg.shard_id != new_sid
            {
                let entry = by_shard.entry(new_sid).or_insert_with(|| ScoreShardBatch {
                    endpoints: new_eps.clone(),
                    scores: Vec::new(),
                    jsons: Vec::new(),
                });
                entry.scores.push(sc.clone());
                entry.jsons.push(enriched_json.clone());
            }
            let entry = by_shard
                .entry(primary_sg.shard_id)
                .or_insert_with(|| ScoreShardBatch {
                    endpoints: primary_sg.endpoints.clone(),
                    scores: Vec::new(),
                    jsons: Vec::new(),
                });
            entry.scores.push(sc);
            entry.jsons.push(enriched_json);
            total_count += 1;
        }

        let single_shard = by_shard.len() == 1;
        let jobs: Vec<(u32, ScoreShardBatch)> = by_shard.into_iter().collect();
        let role_ref = caller_role.as_deref();
        let tenant_ref = caller_tenant_scope.as_deref();
        let outcomes: Vec<ScoreShardOutcome> = thread::scope(|scope| {
            let handles: Vec<_> = jobs
                .into_iter()
                .map(|(sid, batch)| {
                    let path_ref = path.as_str();
                    let method_ref = req.method.as_str();
                    scope.spawn(move || {
                        let ScoreShardBatch {
                            endpoints: eps,
                            scores,
                            jsons,
                        } = batch;
                        if let Some(ref router) = state.multi_raft_router
                            && !router.tracker().candidate_replicas(sid).is_empty()
                        {
                            let cnt = scores.len();
                            let res = router
                                .propose_score_batch_quorum_scoped(
                                    sid,
                                    scores,
                                    role_ref.map(str::to_string),
                                    tenant_ref.map(str::to_string),
                                    Duration::from_secs(10),
                                )
                                .map(|receipt| {
                                    (
                                        201u16,
                                        format!(
                                            r#"{{"upserted":{cnt},"raft_index":{},"raft_term":{},"leader_id":{}}}"#,
                                            receipt.index, receipt.term, receipt.leader_id
                                        )
                                        .into_bytes(),
                                    )
                                });
                            return (sid, res);
                        }
                        let body_bytes = if !is_batch_input && jsons.len() == 1 {
                            jsons[0].to_canonical_string().into_bytes()
                        } else {
                            JsonValue::Array(jsons).to_canonical_string().into_bytes()
                        };
                        let sh_hdrs = derive_shard_headers(fwd_hdrs, sid);
                        let res = send_with_safe_failover(
                            state,
                            &eps,
                            method_ref,
                            path_ref,
                            &body_bytes,
                            &sh_hdrs,
                            false,
                            state.max_fanin_bytes,
                        );
                        (sid, res)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        (
                            0,
                            Err(DbError::Http("score shard worker panicked".into())),
                        )
                    })
                })
                .collect()
        });

        let mut committed_shards = Vec::new();
        let mut failed_shards = Vec::new();
        let mut first_err_code = 502u16;
        let mut single_ok_resp: Option<(u16, Vec<u8>)> = None;
        for (sid, res) in outcomes {
            match res {
                Ok((status @ 200..=299, body)) => {
                    committed_shards.push(sid);
                    if single_shard {
                        single_ok_resp = Some((status, body));
                    }
                }
                Ok((code, body)) => {
                    if failed_shards.is_empty() {
                        first_err_code = code;
                    }
                    failed_shards.push((
                        sid,
                        format!("HTTP {code}: {}", String::from_utf8_lossy(&body)),
                    ));
                }
                Err(e) => {
                    let msg = e.to_string();
                    if failed_shards.is_empty() && msg.contains("413") {
                        first_err_code = 413;
                    }
                    failed_shards.push((sid, msg));
                }
            }
        }
        if !failed_shards.is_empty() {
            return build_multi_shard_insert_error_response(
                first_err_code,
                &committed_shards,
                &failed_shards,
            );
        }
        state
            .routed_writes
            .fetch_add(total_count as u64, Ordering::Relaxed);
        if let Some((status, body)) = single_ok_resp {
            return HttpResponse::bytes(status, "application/json; charset=utf-8", body);
        }
        return HttpResponse::json(
            201,
            format!(
                r#"{{"status":"ok","upserted":{total_count},"shards":{}}}"#,
                committed_shards.len()
            ),
        );
    }

    // Also enforce Coordinator `can_write` policy on non-`/api/v1/scores` keyed writes (`/api/v1/annotations`)
    if !state.api_key_policies.is_empty()
        || (state.multi_raft_router.is_some() && !state.api_key_hashes.is_empty())
    {
        let mut rows_to_check: Vec<JsonValue> = match &parsed_body {
            Some(JsonValue::Array(arr)) => arr.clone(),
            Some(v) => vec![v.clone()],
            None => Vec::new(),
        };
        if let Err((code, msg)) =
            state.enforce_score_write_policy(req, &mut rows_to_check, &ring, fwd_hdrs)
        {
            return HttpResponse::error_json(code, &msg);
        }
    }

    let key = parsed_body
        .as_ref()
        .and_then(|v| {
            v.get(key_field)
                .and_then(|x| x.as_str())
                .filter(|st| !st.is_empty())
                .map(canonical_shard_key)
                .or_else(|| {
                    if key_field == "trace_id" {
                        v.get("session_id")
                            .or_else(|| v.get("trace_session_id"))
                            .and_then(|x| x.as_str())
                            .filter(|st| !st.is_empty())
                            .map(|sess| {
                                crate::model::eval::derive_session_trace_id(sess).to_hex()
                            })
                    } else {
                        None
                    }
                })
        })
        .unwrap_or_else(|| TraceId::new_random().to_hex());
    let primary_sg = match ring.route(&key) {
        Some(sg) => sg,
        None => return HttpResponse::error_json(500, "empty shard ring"),
    };
    // Dual-write migrating trace-keyed records during live rebalance!
    if key_field == "trace_id"
        && let Some((new_sid, ref new_eps, ref t_ring)) = dual_write_target
        && t_ring.route(&key).map(|sg| sg.shard_id) == Some(new_sid)
        && primary_sg.shard_id != new_sid
    {
        let dual_hdrs = derive_shard_headers(fwd_hdrs, new_sid);
        if let Err(e) = send_with_safe_failover(
            state,
            new_eps,
            &req.method,
            &path,
            &req.body,
            &dual_hdrs,
            false,
            state.max_fanin_bytes,
        ) {
            return HttpResponse::error_json(502, &format!("dual-write target shard {new_sid} error: {e}"));
        }
    }
    state.routed_writes.fetch_add(1, Ordering::Relaxed);
    match send_with_safe_failover(
        state,
        &primary_sg.endpoints,
        &req.method,
        &path,
        &req.body,
        fwd_hdrs,
        false,
        state.max_fanin_bytes,
    ) {
        Ok((status, resp_body)) => {
            HttpResponse::bytes(status, "application/json; charset=utf-8", resp_body)
        }
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.contains("413") { 413 } else { 502 };
            HttpResponse::error_json(code, &msg)
        }
    }
}

fn forward_to_key_shard(
    state: &CoordinatorState,
    key: &str,
    method: &str,
    path: &str,
    body: &[u8],
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let endpoints = {
        let Ok(ring) = state.ring.read() else {
            return HttpResponse::error_json(500, "shard ring lock poisoned");
        };
        match ring.route(key) {
            Some(sg) => sg.endpoints.clone(),
            None => return HttpResponse::error_json(500, "empty shard ring"),
        }
    };
    match send_with_safe_failover(
        state,
        &endpoints,
        method,
        path,
        body,
        fwd_hdrs,
        false,
        state.max_fanin_bytes,
    ) {
        Ok((status, resp_body)) => {
            HttpResponse::bytes(status, "application/json; charset=utf-8", resp_body)
        }
        Err(e) => {
            let msg = e.to_string();
            let code = if msg.contains("413") { 413 } else { 502 };
            HttpResponse::error_json(code, &msg)
        }
    }
}

/// Extract cell value from a row represented as either positional JSON array or JSON object.
fn row_cell<'a>(row: &'a JsonValue, col_idx: usize, col_name: &str) -> Option<&'a JsonValue> {
    match row {
        JsonValue::Array(arr) => arr.get(col_idx),
        JsonValue::Object(m) => m.get(col_name),
        _ => None,
    }
}

fn cell_sort_cmp(a: &JsonValue, b: &JsonValue) -> std::cmp::Ordering {
    match (a.as_f64(), b.as_f64()) {
        (Some(x), Some(y)) => x.total_cmp(&y),
        _ => a.to_canonical_string().cmp(&b.to_canonical_string()),
    }
}

struct MergedQueryResult {
    columns: Vec<String>,
    rows: Vec<JsonValue>,
    shards_queried: usize,
    segments_scanned: i64,
    segments_pruned: i64,
    elapsed_ms: f64,
}

impl MergedQueryResult {
    fn rows_as_positional(&self) -> Vec<Vec<JsonValue>> {
        self.rows
            .iter()
            .map(|r| match r {
                JsonValue::Array(arr) => arr.clone(),
                JsonValue::Object(m) => self
                    .columns
                    .iter()
                    .map(|c| m.get(c).cloned().unwrap_or(JsonValue::Null))
                    .collect(),
                other => vec![other.clone()],
            })
            .collect()
    }
}

/// Core distributed scatter-gather engine with:
/// - AST-based cross-shard safety check (rejects unmergeable JOIN/WINDOW/AVG/COUNT(DISTINCT)/HAVING)
/// - **Top-K Pushdown** (`LIMIT offset + limit` pushed to shards when non-grouped `ORDER BY ... LIMIT`!)
/// - **Bounded Fan-In Byte Cap** (`max_fanin_bytes` -> HTTP 413 Payload Too Large)
/// - Two-phase distributed re-aggregation for `COUNT`/`SUM`/`MIN`/`MAX` + `GROUP BY`
/// - Global `ORDER BY` + `OFFSET` + `LIMIT`
fn extract_pinned_trace_id_from_expr(e: &crate::query::ast::Expr) -> Option<String> {
    use crate::query::ast::{BinOp, Expr, Literal};
    match e {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => extract_pinned_trace_id_from_expr(left)
            .or_else(|| extract_pinned_trace_id_from_expr(right)),
        Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } => match (left.as_ref(), right.as_ref()) {
            (Expr::Column(c), Expr::Literal(Literal::Str(s)))
            | (Expr::Literal(Literal::Str(s)), Expr::Column(c))
                if c.eq_ignore_ascii_case("trace_id") && !s.trim().is_empty() =>
            {
                Some(canonical_shard_key(s))
            }
            _ => None,
        },
        _ => None,
    }
}

fn expr_contains_subquery(e: &crate::query::ast::Expr) -> bool {
    use crate::query::ast::Expr;
    match e {
        Expr::InSubquery { .. } | Expr::NotInSubquery { .. } | Expr::Exists(_) => true,
        Expr::Binary { left, right, .. } => {
            expr_contains_subquery(left) || expr_contains_subquery(right)
        }
        Expr::Not(x)
        | Expr::UnaryNeg(x)
        | Expr::Cast { expr: x, .. }
        | Expr::IsNull { expr: x, .. }
        | Expr::InList { expr: x, .. }
        | Expr::NotInList { expr: x, .. }
        | Expr::CountDistinct(x) => expr_contains_subquery(x),
        Expr::Between {
            expr, low, high, ..
        } => {
            expr_contains_subquery(expr)
                || expr_contains_subquery(low)
                || expr_contains_subquery(high)
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, v)| expr_contains_subquery(c) || expr_contains_subquery(v))
                || else_expr.as_deref().is_some_and(expr_contains_subquery)
        }
        Expr::Function { args, .. } => args.iter().any(expr_contains_subquery),
        Expr::Window { args, order_by, .. } => {
            args.iter().any(expr_contains_subquery)
                || order_by
                    .iter()
                    .any(|ob| ob.expr.as_ref().is_some_and(expr_contains_subquery))
        }
        _ => false,
    }
}

fn select_has_any_subquery(sel: &crate::query::ast::SelectStmt) -> bool {
    use crate::query::ast::SelectItem;
    sel.where_clause.as_ref().is_some_and(expr_contains_subquery)
        || sel.having.as_ref().is_some_and(expr_contains_subquery)
        || sel.group_by_exprs.iter().any(expr_contains_subquery)
        || sel
            .order_by
            .iter()
            .any(|ob| ob.expr.as_ref().is_some_and(expr_contains_subquery))
        || sel.projections.iter().any(|p| match p {
            SelectItem::Expr { expr, .. } => expr_contains_subquery(expr),
            _ => false,
        })
}

fn extract_pinned_trace_id_from_select(sel: &crate::query::ast::SelectStmt) -> Option<String> {
    use crate::query::ast::TableRef;
    if !sel.joins.is_empty() || !sel.ctes.is_empty() {
        return None;
    }
    if !matches!(sel.from, TableRef::Spans | TableRef::Traces | TableRef::Scores) {
        return None;
    }
    if select_has_any_subquery(sel) {
        return None;
    }
    extract_pinned_trace_id_from_expr(sel.where_clause.as_ref()?)
}

fn is_single_shard_metadata_sql(
    sql_text: &str,
    parsed_stmt: &Option<crate::query::ast::Statement>,
) -> bool {
    if matches!(
        parsed_stmt,
        Some(
            crate::query::ast::Statement::ShowTables
                | crate::query::ast::Statement::ShowViews
                | crate::query::ast::Statement::ShowTiers
                | crate::query::ast::Statement::ShowDictionaries
                | crate::query::ast::Statement::ShowTriggers
                | crate::query::ast::Statement::DescribeTable { .. }
        )
    ) {
        return true;
    }
    let upper = sql_text.trim().to_ascii_uppercase();
    if upper.starts_with("SHOW ")
        || upper.starts_with("DESCRIBE ")
        || upper.starts_with("DESC ")
    {
        return true;
    }
    if upper.starts_with("SELECT ") {
        if upper.contains(" FROM SYSTEM.") || upper.contains("\nFROM SYSTEM.") {
            return true;
        }
        // Tableless scalar queries (e.g. `SELECT 1`, `SELECT version()`, `SELECT currentDatabase()`)
        if !upper.contains(" FROM ")
            && !upper.contains("\nFROM ")
            && !upper.contains("\tFROM ")
        {
            return true;
        }
    }
    false
}

/// Distributed ClickHouse Native TCP backend handler backed by [`CoordinatorState`].
///
/// Routes:
/// - `authenticate`: validates supplied API key against Coordinator `api_key_policies` / `api_key_hashes`
///   and preserves an in-memory bounded token lookup (keyed by opaque hash actor ID, never logged)
///   so shard HTTP RBAC receives the caller's exact `X-Api-Key`.
/// - `execute_query`: broadcasts cluster DDL across all shards, runs single-shard metadata/dual
///   queries on one shard, and executes distributed scatter-gather SQL across all shards!
/// - `describe_insert_target` & `execute_insert`: resolves built-in or custom-table schemas and
///   routes streaming ClickHouse native inserts via consistent hashing / Multi-Raft / HTTP!
pub struct CoordinatorClickHouseHandler {
    state: Arc<CoordinatorState>,
    key_cache: Mutex<HashMap<String, String>>,
}

impl CoordinatorClickHouseHandler {
    pub fn new(state: Arc<CoordinatorState>) -> Self {
        Self {
            state,
            key_cache: Mutex::new(HashMap::new()),
        }
    }

    fn cache_key(&self, actor: &str, raw_key: &str) {
        if let Ok(mut guard) = self.key_cache.lock() {
            if guard.len() >= 256 && !guard.contains_key(actor) {
                guard.clear();
            }
            guard.insert(actor.to_string(), raw_key.to_string());
        }
    }

    fn lookup_key(&self, actor: &str) -> Option<String> {
        self.key_cache
            .lock()
            .ok()
            .and_then(|g| g.get(actor).cloned())
    }

    fn build_req_and_headers(
        &self,
        principal: &crate::engine::AuthenticatedPrincipal,
    ) -> (HttpRequest, Vec<(String, String)>) {
        let mut headers = HashMap::new();
        let mut fwd_hdrs = Vec::new();
        if let Some(key) = self.lookup_key(&principal.actor) {
            headers.insert("x-api-key".to_string(), key.clone());
            fwd_hdrs.push(("X-Api-Key".to_string(), key));
        }
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/".to_string(),
            query: String::new(),
            headers,
            body: Vec::new(),
        };
        (req, fwd_hdrs)
    }
}

impl crate::server::clickhouse_tcp::ClickHouseTcpHandler for CoordinatorClickHouseHandler {
    fn authenticate(
        &self,
        supplied_key: Option<&str>,
    ) -> std::result::Result<crate::engine::AuthenticatedPrincipal, crate::engine::HttpAuthFailure>
    {
        let auth_configured = !self.state.api_key_policies.is_empty()
            || !self.state.api_key_hashes.is_empty();
        let supplied_clean = supplied_key
            .map(str::trim)
            .filter(|s| !s.is_empty());

        if let Some(raw_key) = supplied_clean {
            let h = blake3::hash(raw_key.as_bytes());
            let tag = format!(
                "ch_tcp:{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                h[0], h[1], h[2], h[3], h[4], h[5], h[6], h[7]
            );
            if let Some(pol) = self
                .state
                .api_key_policies
                .iter()
                .find(|p| p.matches_hash(&h))
            {
                self.cache_key(&tag, raw_key);
                let scopes: Vec<String> = pol
                    .tenant_scopes
                    .values()
                    .flat_map(|v| v.iter().cloned())
                    .collect();
                let unscoped_single_tenant = scopes.is_empty() && !pol.is_admin;
                return Ok(crate::engine::AuthenticatedPrincipal {
                    actor: tag,
                    resolved_role: Some(pol.role.clone()),
                    is_admin: pol.is_admin,
                    can_write: pol.can_write || pol.is_admin,
                    tenant_scopes: scopes,
                    unscoped_single_tenant,
                    auth_method: "api_key",
                });
            }
            let legacy_ok = self.state.api_key_hashes.iter().any(|allowed| {
                let mut diff = 0u8;
                for (a, b) in allowed.iter().zip(h.iter()) {
                    diff |= a ^ b;
                }
                diff == 0
            });
            if legacy_ok {
                let is_admin = self.state.admin_api_key_hashes.iter().any(|allowed| {
                    let mut diff = 0u8;
                    for (a, b) in allowed.iter().zip(h.iter()) {
                        diff |= a ^ b;
                    }
                    diff == 0
                });
                self.cache_key(&tag, raw_key);
                return Ok(crate::engine::AuthenticatedPrincipal {
                    actor: tag,
                    resolved_role: if is_admin { Some("admin".into()) } else { None },
                    is_admin,
                    can_write: true,
                    tenant_scopes: Vec::new(),
                    unscoped_single_tenant: !is_admin,
                    auth_method: "api_key",
                });
            }
            if auth_configured {
                return Err(crate::engine::HttpAuthFailure::Unauthorized(
                    "invalid API key".into(),
                ));
            }
            // Coordinator itself has no API keys configured, but forward caller's key to shards!
            self.cache_key(&tag, raw_key);
            return Ok(crate::engine::AuthenticatedPrincipal {
                actor: tag,
                resolved_role: None,
                is_admin: true,
                can_write: true,
                tenant_scopes: Vec::new(),
                unscoped_single_tenant: false,
                auth_method: "api_key",
            });
        }

        if auth_configured {
            return Err(crate::engine::HttpAuthFailure::Unauthorized(
                "API key required".into(),
            ));
        }

        Ok(crate::engine::AuthenticatedPrincipal {
            actor: "anonymous".into(),
            resolved_role: None,
            is_admin: true,
            can_write: true,
            tenant_scopes: Vec::new(),
            unscoped_single_tenant: false,
            auth_method: "anonymous",
        })
    }

    fn execute_query(
        &self,
        sql: &str,
        principal: &crate::engine::AuthenticatedPrincipal,
    ) -> Result<crate::query::executor::QueryResult> {
        let (synthetic_req, fwd_hdrs) = self.build_req_and_headers(principal);
        if is_cluster_broadcast_ddl(sql) {
            match broadcast_cluster_ddl(&self.state, &synthetic_req, sql, &fwd_hdrs) {
                Ok((applied, total)) => {
                    return Ok(crate::query::executor::QueryResult {
                        columns: vec!["status".into()],
                        rows: vec![vec![JsonValue::String(format!(
                            "OK ({applied}/{total} shards)"
                        ))]],
                        elapsed_ms: 0.0,
                        segments_scanned: 0,
                        segments_pruned: 0,
                        text_output: None,
                        extra_json: None,
                    });
                }
                Err(resp) => {
                    let msg = String::from_utf8_lossy(&resp.body).to_string();
                    return Err(match resp.status {
                        401 | 403 => DbError::PermissionDenied(msg),
                        404 => DbError::NotFound(msg),
                        _ => DbError::InvalidArgument(msg),
                    });
                }
            }
        }
        match execute_scatter_gather_sql(&self.state, sql, None, &fwd_hdrs) {
            Ok(merged) => {
                let rows = merged.rows_as_positional();
                Ok(crate::query::executor::QueryResult {
                    columns: merged.columns,
                    rows,
                    elapsed_ms: merged.elapsed_ms,
                    segments_scanned: merged.segments_scanned.max(0) as usize,
                    segments_pruned: merged.segments_pruned.max(0) as usize,
                    text_output: None,
                    extra_json: None,
                })
            }
            Err((status, msg)) => Err(match status {
                401 | 403 => DbError::PermissionDenied(msg),
                404 => DbError::NotFound(msg),
                _ => DbError::InvalidArgument(msg),
            }),
        }
    }

    fn describe_insert_target(
        &self,
        table: &str,
        requested_cols: &[String],
        principal: &crate::engine::AuthenticatedPrincipal,
    ) -> Result<Vec<(String, crate::server::clickhouse_tcp::ChType)>> {
        if let Some(cols) =
            crate::server::clickhouse_tcp::default_insert_schema_for_table(table, requested_cols)
        {
            return Ok(cols);
        }
        // Custom table: introspect schema from one shard via `DESCRIBE TABLE <table>`
        let (_, fwd_hdrs) = self.build_req_and_headers(principal);
        let safe_table = table
            .rsplit('.')
            .next()
            .unwrap_or(table)
            .trim_matches(|c| c == '`' || c == '"');
        let describe_sql = format!("DESCRIBE TABLE {safe_table}");
        let merged =
            execute_scatter_gather_sql(&self.state, &describe_sql, None, &fwd_hdrs).map_err(
                |(status, msg)| match status {
                    401 | 403 => DbError::PermissionDenied(msg),
                    404 => DbError::NotFound(msg),
                    _ if msg.contains("Code: 60") || msg.to_ascii_lowercase().contains("does not exist") => {
                        DbError::NotFound(msg)
                    }
                    _ => DbError::InvalidArgument(msg),
                },
            )?;
        let mut all_cols = Vec::new();
        for row in merged.rows_as_positional() {
            if let (Some(JsonValue::String(name)), Some(JsonValue::String(ty_str))) =
                (row.first(), row.get(1))
            {
                let ch_ty = crate::server::clickhouse_tcp::ChType::parse(ty_str)
                    .unwrap_or(crate::server::clickhouse_tcp::ChType::String);
                all_cols.push((name.clone(), ch_ty));
            }
        }
        if all_cols.is_empty() {
            return Err(DbError::NotFound(format!(
                "Code: 60. DB::Exception: Table {safe_table} does not exist"
            )));
        }
        if requested_cols.is_empty() {
            return Ok(all_cols);
        }
        let mut selected = Vec::with_capacity(requested_cols.len());
        for rc in requested_cols {
            let found = all_cols
                .iter()
                .find(|(n, _)| n.eq_ignore_ascii_case(rc))
                .ok_or_else(|| {
                    DbError::InvalidArgument(format!(
                        "unknown column '{rc}' for table '{safe_table}'"
                    ))
                })?;
            selected.push(found.clone());
        }
        Ok(selected)
    }

    fn execute_insert(
        &self,
        table: &str,
        rows: Vec<JsonValue>,
        principal: &crate::engine::AuthenticatedPrincipal,
    ) -> Result<usize> {
        if rows.is_empty() {
            return Ok(0);
        }
        let (synthetic_req, fwd_hdrs) = self.build_req_and_headers(principal);
        let header_part = format!("INSERT INTO {table} FORMAT JSONEachRow");
        let ndjson: String = rows
            .iter()
            .map(|r| r.to_canonical_string())
            .collect::<Vec<_>>()
            .join("\n");
        let resp = route_clickhouse_jsoneachrow_insert(
            &self.state,
            &synthetic_req,
            &header_part,
            &ndjson,
            &fwd_hdrs,
        );
        if resp.status == 200 {
            Ok(rows.len())
        } else {
            let msg = String::from_utf8_lossy(&resp.body).to_string();
            Err(match resp.status {
                401 | 403 => DbError::PermissionDenied(msg),
                404 => DbError::NotFound(msg),
                _ => DbError::InvalidArgument(msg),
            })
        }
    }
}

fn execute_scatter_gather_sql(
    state: &CoordinatorState,
    sql_text: &str,
    extra_req_obj: Option<JsonValue>,
    fwd_hdrs: &[(String, String)],
) -> std::result::Result<MergedQueryResult, (u16, String)> {
    let start = Instant::now();
    state.scatter_queries.fetch_add(1, Ordering::Relaxed);
    let parsed_stmt = crate::query::parser::parse_query(sql_text).ok();
    let single_shard_meta = is_single_shard_metadata_sql(sql_text, &parsed_stmt);
    let is_read_only_select = single_shard_meta
        || matches!(
            parsed_stmt,
            Some(crate::query::ast::Statement::Select(_))
                | Some(crate::query::ast::Statement::Explain(_))
                | Some(crate::query::ast::Statement::Stats)
        );
    let parsed_select = match parsed_stmt {
        Some(crate::query::ast::Statement::Select(sel)) => Some(sel),
        _ => None,
    };

    // Single-shard `trace_id` routing: `SELECT ... FROM spans/traces/scores WHERE trace_id = '...'`
    // hits ONLY the 1 owning shard instead of fanning out to all S shards!
    let pinned_tid = parsed_select
        .as_ref()
        .and_then(extract_pinned_trace_id_from_select);
    let mut shards: Vec<Vec<String>> = {
        let Ok(ring) = state.ring.read() else {
            return Err((500, "coordinator ring lock poisoned".into()));
        };
        if let Some(ref tid_key) = pinned_tid
            && let Some(sh) = ring.route(tid_key)
        {
            vec![sh.endpoints.clone()]
        } else {
            ring.all_shards()
                .into_iter()
                .map(|s| s.endpoints.clone())
                .collect()
        }
    };
    if shards.is_empty() {
        return Err((503, "coordinator has no shards configured".into()));
    }
    if single_shard_meta && shards.len() > 1 {
        shards.truncate(1);
    }

    if shards.len() > 1 {
        if let Some(ref sel) = parsed_select {
            // Distributed Arrow IPC Shuffle Exchange:
            // 1. Cross-shard arbitrary JOINs (`spans JOIN scores`, `traces JOIN scores`, `spans JOIN memories`, ...)
            // 2. Cross-shard `users` & `conversations` (`sessions`) full accumulator shuffle + post-merge SQL!
            let can_shuffle_join = !sel.joins.is_empty() && !select_has_any_subquery(sel);
            let can_shuffle_entity = sel.joins.is_empty()
                && matches!(
                    sel.from,
                    crate::query::ast::TableRef::Users | crate::query::ast::TableRef::Conversations
                )
                && !select_has_any_subquery(sel);
            if can_shuffle_join || can_shuffle_entity {
                let exchange = ShuffleExchange::new(shards.clone())
                    .with_mtls_client(state.effective_client_tls().cloned())
                    .with_max_fanin_bytes(state.max_fanin_bytes)
                    .with_fwd_headers(fwd_hdrs.to_vec());
                let qr = if can_shuffle_join {
                    exchange.execute_join_shuffle_query(sel, start)?
                } else {
                    exchange.execute_entity_shuffle_query(sel, start)?
                };
                return Ok(MergedQueryResult {
                    columns: qr.columns,
                    rows: qr.rows.into_iter().map(JsonValue::Array).collect(),
                    shards_queried: shards.len(),
                    segments_scanned: qr.segments_scanned as i64,
                    segments_pruned: qr.segments_pruned as i64,
                    elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            }
            if select_has_unmergeable_cross_shard_ops(sel) {
                return Err((
                    400,
                    "distributed scatter-gather rejects non-associative cross-shard WINDOW/SUBQUERY/DISTINCT (route by trace_id or query COUNT/COUNT(DISTINCT)/SUM/MIN/MAX/AVG/P50..P99/COUNT_IF/HAVING/JOIN)".into(),
                ));
            }
        } else if !is_read_only_select && !sql_text.is_empty() {
            return Err((
                400,
                "distributed scatter-gather only allows read-only SELECT statements across multiple shards".into(),
            ));
        }
    }

    // BigQuery / Dremel multi-level MapReduce planner:
    // Rewrites AVG -> (SUM, COUNT), COUNT(DISTINCT)/UNIQ -> HLL_SKETCH, P25..P99/QUANTILE -> DDSKETCH,
    // COUNT_IF/SUM_IF/AVG_IF, post-aggregate arithmetic (error_rate), and HAVING cleanly across all shards!
    let dremel_plan = if shards.len() > 1
        && let Some(ref sel) = parsed_select
    {
        build_dremel_plan(sql_text, sel)
    } else {
        None
    };

    let rewritten_sql = if let Some(ref plan) = dremel_plan {
        Some(plan.map_sql.clone())
    } else if shards.len() > 1
        && let Some(ref sel) = parsed_select
        && (sel.limit.is_some() || sel.offset > 0)
    {
        let has_agg = sel.projections.iter().any(|p| match p {
            crate::query::ast::SelectItem::Expr { expr, .. } => expr_contains_any_agg(expr),
            _ => false,
        });
        if sel.group_by.is_empty() && sel.group_by_exprs.is_empty() && !has_agg {
            if let Some(lim) = sel.limit {
                let top_k = sel.offset.saturating_add(lim);
                Some(format!(
                    "{} LIMIT {}",
                    strip_trailing_limit_offset(sql_text),
                    top_k
                ))
            } else {
                Some(strip_trailing_limit_offset(sql_text))
            }
        } else {
            Some(strip_trailing_limit_offset(sql_text))
        }
    } else {
        None
    };

    let body = {
        let mut req_obj = extra_req_obj;
        let final_sql = rewritten_sql.as_deref().unwrap_or(sql_text);
        if let Some(JsonValue::Object(ref mut m)) = req_obj {
            if m.contains_key("query") {
                m.insert("query".into(), JsonValue::String(final_sql.to_string()));
            } else {
                m.insert("sql".into(), JsonValue::String(final_sql.to_string()));
            }
            JsonValue::Object(m.clone()).to_canonical_string().into_bytes()
        } else {
            let mut m = BTreeMap::new();
            m.insert("query".into(), JsonValue::String(final_sql.to_string()));
            JsonValue::Object(m).to_canonical_string().into_bytes()
        }
    };

    let per_shard_cap = state.max_fanin_bytes;
    let fanin_bytes = AtomicU64::new(0);
    let max_fanin = state.max_fanin_bytes as u64;

    // Bounded worker pool (<= MAX_FANOUT_WORKERS = 32) so 256-shard clusters NEVER exhaust OS threads!
    let worker_count = shards.len().clamp(1, MAX_FANOUT_WORKERS);
    let next_idx = AtomicUsize::new(0);
    let results: Vec<std::result::Result<JsonValue, (u16, String)>> = if worker_count == 1 {
        let eps = &shards[0];
        vec![(|| {
            let (code, rbody) = send_with_safe_failover_budgeted(
                state,
                eps,
                "POST",
                "/api/v1/query",
                &body,
                fwd_hdrs,
                is_read_only_select,
                per_shard_cap,
                Some((&fanin_bytes, max_fanin)),
            )
            .map_err(|e| {
                let msg = e.to_string();
                let st = if msg.contains("413") { 413 } else { 502 };
                (st, msg)
            })?;
            if !(200..300).contains(&code) {
                return Err((
                    code,
                    format!(
                        "shard query HTTP {code}: {}",
                        String::from_utf8_lossy(&rbody)
                    ),
                ));
            }
            let txt = String::from_utf8_lossy(&rbody);
            json::parse(&txt).map_err(|e| (502, e.to_string()))
        })()]
    } else {
        let batches: Vec<Vec<std::result::Result<JsonValue, (u16, String)>>> =
            thread::scope(|scope| {
                let handles: Vec<_> = (0..worker_count)
                    .map(|_| {
                        let b = &body;
                        let fb = &fanin_bytes;
                        let next_ref = &next_idx;
                        let shards_ref = &shards;
                        scope.spawn(move || {
                            let mut local = Vec::new();
                            loop {
                                let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                                if idx >= shards_ref.len() {
                                    break;
                                }
                                let eps = &shards_ref[idx];
                                let res = (|| {
                                    let (code, rbody) = send_with_safe_failover_budgeted(
                                        state,
                                        eps,
                                        "POST",
                                        "/api/v1/query",
                                        b,
                                        fwd_hdrs,
                                        is_read_only_select,
                                        per_shard_cap,
                                        Some((fb, max_fanin)),
                                    )
                                    .map_err(|e| {
                                        let msg = e.to_string();
                                        let st = if msg.contains("413") { 413 } else { 502 };
                                        (st, msg)
                                    })?;
                                    if !(200..300).contains(&code) {
                                        return Err((
                                            code,
                                            format!(
                                                "shard query HTTP {code}: {}",
                                                String::from_utf8_lossy(&rbody)
                                            ),
                                        ));
                                    }
                                    let txt = String::from_utf8_lossy(&rbody);
                                    json::parse(&txt).map_err(|e| (502, e.to_string()))
                                })();
                                local.push(res);
                            }
                            local
                        })
                    })
                    .collect();
                handles
                    .into_iter()
                    .map(|h| {
                        h.join().unwrap_or_else(|_| {
                            vec![Err((500, "shard query worker panicked".into()))]
                        })
                    })
                    .collect()
            });
        batches.into_iter().flatten().collect()
    };

    let mut columns: Vec<String> = Vec::new();
    let mut merged_rows: Vec<JsonValue> = Vec::new();
    let mut total_scanned = 0i64;
    let mut total_pruned = 0i64;

    for r in results {
        let v = r?;
        if columns.is_empty()
            && let Some(cols) = v.get("columns").and_then(|c| c.as_array())
        {
            columns = cols
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
        }
        if let Some(rows) = v.get("rows").and_then(|r| r.as_array()) {
            merged_rows.extend(rows.iter().cloned());
        }
        total_scanned += v
            .get("segments_scanned")
            .and_then(|x| x.as_i64())
            .unwrap_or(0);
        total_pruned += v
            .get("segments_pruned")
            .and_then(|x| x.as_i64())
            .unwrap_or(0);
    }

    // Two-phase / N-tier Dremel distributed re-aggregation:
    // COUNT / SUM / MIN / MAX / AVG / COUNT_IF / SUM_IF / AVG_IF / HLL++ COUNT(DISTINCT) /
    // DdSketch P25..P99 / QUANTILE / post-aggregate arithmetic / HAVING!
    if let Some(ref plan) = dremel_plan
        && !columns.is_empty()
        && columns.len() == plan.map_kinds.len()
    {
        let row_is_obj = matches!(merged_rows.first(), Some(JsonValue::Object(_)));
        let groups = reduce_map_rows(&columns, &merged_rows, &plan.map_kinds);
        let final_cols: Vec<String> = plan.final_specs.iter().map(|s| s.name().to_string()).collect();
        let mut out_rows = Vec::with_capacity(groups.len());
        for acc in groups.into_values() {
            if let Some(ref hav) = plan.having
                && !eval_dremel_having(hav, &acc, plan)
            {
                continue;
            }
            let vals: Vec<JsonValue> = plan
                .final_specs
                .iter()
                .enumerate()
                .map(|(idx, sp)| {
                    let mut active = std::collections::HashSet::new();
                    eval_final_spec_guarded(Some(idx), sp, &acc, plan, &mut active, 0)
                })
                .collect();
            if row_is_obj {
                let mut m = BTreeMap::new();
                for (c, v) in final_cols.iter().zip(vals) {
                    m.insert(c.clone(), v);
                }
                out_rows.push(JsonValue::Object(m));
            } else {
                out_rows.push(JsonValue::Array(vals));
            }
        }
        columns = final_cols;
        merged_rows = out_rows;
    } else if shards.len() > 1
        && !columns.is_empty()
        && !merged_rows.is_empty()
        && let Some(ref sel) = parsed_select
        && sel.projections.len() == columns.len()
    {
        let col_kinds: Vec<DremelAggKind> = sel
            .projections
            .iter()
            .map(|proj| match proj {
                crate::query::ast::SelectItem::Expr {
                    expr: crate::query::ast::Expr::Function { name, .. },
                    ..
                } => match name.as_str() {
                    "COUNT" | "COUNT_IF" | "COUNTIF" => DremelAggKind::Count,
                    "SUM" | "SUM_IF" | "SUMIF" => DremelAggKind::Sum,
                    "MIN" => DremelAggKind::Min,
                    "MAX" => DremelAggKind::Max,
                    _ => DremelAggKind::GroupKey,
                },
                _ => DremelAggKind::GroupKey,
            })
            .collect();

        let has_agg = col_kinds.iter().any(|k| !matches!(k, DremelAggKind::GroupKey));
        let is_grouped_or_scalar = !sel.group_by.is_empty()
            || !sel.group_by_exprs.is_empty()
            || col_kinds.iter().all(|k| !matches!(k, DremelAggKind::GroupKey));

        if has_agg && is_grouped_or_scalar {
            let row_is_obj = matches!(merged_rows.first(), Some(JsonValue::Object(_)));
            let groups = reduce_map_rows(&columns, &merged_rows, &col_kinds);
            merged_rows = groups
                .into_values()
                .map(|accs| {
                    let vals: Vec<JsonValue> = accs.into_iter().map(|a| a.into_json()).collect();
                    if row_is_obj {
                        let mut m = BTreeMap::new();
                        for (c, v) in columns.iter().zip(vals) {
                            m.insert(c.clone(), v);
                        }
                        JsonValue::Object(m)
                    } else {
                        JsonValue::Array(vals)
                    }
                })
                .collect();
        }
    }

    // Re-apply global ORDER BY (supports aliases, columns, and 1-based ordinals!), OFFSET & LIMIT
    if let Some(ref sel) = parsed_select {
        if !sel.order_by.is_empty() {
            let specs: Vec<(usize, String, bool)> = sel
                .order_by
                .iter()
                .filter_map(|ob| {
                    if let Some(crate::query::ast::Expr::Literal(crate::query::ast::Literal::Int(ord))) =
                        &ob.expr
                        && *ord >= 1
                    {
                        let idx = (*ord - 1) as usize;
                        if idx < columns.len() {
                            return Some((idx, columns[idx].clone(), ob.desc));
                        }
                    }
                    columns
                        .iter()
                        .position(|c| c.eq_ignore_ascii_case(&ob.column))
                        .map(|idx| (idx, columns[idx].clone(), ob.desc))
                })
                .collect();
            if !specs.is_empty() {
                merged_rows.sort_by(|ra, rb| {
                    for (idx, cname, desc) in &specs {
                        let va = row_cell(ra, *idx, cname).unwrap_or(&JsonValue::Null);
                        let vb = row_cell(rb, *idx, cname).unwrap_or(&JsonValue::Null);
                        let ord = cell_sort_cmp(va, vb);
                        if ord != std::cmp::Ordering::Equal {
                            return if *desc { ord.reverse() } else { ord };
                        }
                    }
                    std::cmp::Ordering::Equal
                });
            }
        }
        if sel.offset > 0 {
            if sel.offset >= merged_rows.len() {
                merged_rows.clear();
            } else {
                merged_rows.drain(..sel.offset);
            }
        }
        if let Some(lim) = sel.limit {
            merged_rows.truncate(lim);
        }
    }

    Ok(MergedQueryResult {
        columns,
        rows: merged_rows,
        shards_queried: shards.len(),
        segments_scanned: total_scanned,
        segments_pruned: total_pruned,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    })
}

fn parse_sql_body(body: &[u8]) -> std::result::Result<(String, Option<JsonValue>), HttpResponse> {
    let Ok(s) = std::str::from_utf8(body) else {
        return Err(HttpResponse::error_json(400, "invalid utf8"));
    };
    let parsed_obj = json::parse(s).ok();
    let sql = parsed_obj
        .as_ref()
        .and_then(|v| {
            v.get("query")
                .or_else(|| v.get("sql"))
                .and_then(|x| x.as_str())
                .map(|st| st.to_string())
        })
        .unwrap_or_else(|| s.trim().to_string());
    if sql.is_empty() {
        return Err(HttpResponse::error_json(400, "missing 'query' SQL field"));
    }
    Ok((sql, parsed_obj))
}

fn strip_leading_sql_comments(mut s: &str) -> &str {
    loop {
        s = s.trim_start();
        if let Some(rest) = s.strip_prefix("--") {
            match rest.find('\n') {
                Some(idx) => s = &rest[idx + 1..],
                None => return "",
            }
        } else if let Some(rest) = s.strip_prefix("/*") {
            match rest.find("*/") {
                Some(idx) => s = &rest[idx + 2..],
                None => return "",
            }
        } else {
            return s;
        }
    }
}

/// Return `true` when `sql` is a cluster-wide DDL or schema-evolution / table-mutation
/// statement that must be broadcast across all shards (and replicated via Multi-Raft
/// `MultiRaftCmd::ExecuteDdl` when Multi-Raft is attached).
pub fn is_cluster_broadcast_ddl(sql: &str) -> bool {
    let trimmed = strip_leading_sql_comments(sql).trim();
    if trimmed.is_empty() {
        return false;
    }
    let up = trimmed.to_ascii_uppercase();
    let words: Vec<&str> = up
        .split_whitespace()
        .take(4)
        .map(|w| w.trim_end_matches(';'))
        .collect();
    matches!(
        words.as_slice(),
        ["CREATE", "TABLE", ..]
            | ["CREATE", "OR", "REPLACE", "TABLE"]
            | ["CREATE", "DATABASE", ..]
            | ["CREATE", "MATERIALIZED", "VIEW", ..]
            | ["CREATE", "OR", "REPLACE", "MATERIALIZED"]
            | ["CREATE", "VIEW", ..]
            | ["CREATE", "OR", "REPLACE", "VIEW"]
            | ["CREATE", "DICTIONARY", ..]
            | ["CREATE", "OR", "REPLACE", "DICTIONARY"]
            | ["DROP", "TABLE", ..]
            | ["DROP", "DATABASE", ..]
            | ["DROP", "MATERIALIZED", "VIEW", ..]
            | ["DROP", "VIEW", ..]
            | ["DROP", "DICTIONARY", ..]
            | ["OPTIMIZE", "TABLE", ..]
            | ["VACUUM", ..]
            | ["SYSTEM", "RELOAD", "DICTIONARY", ..]
            | ["SYSTEM", "RELOAD", "DICTIONARIES", ..]
            | ["SYSTEM", "COMPACT", ..]
            | ["SYSTEM", "STOP", "MERGES", ..]
            | ["SYSTEM", "START", "MERGES", ..]
            | ["SYSTEM", "FLUSH", "LOGS", ..]
            | ["SYSTEM", "DROP", "MARK", ..]
            | ["SYSTEM", "SYNC", "REPLICA", ..]
            | ["ALTER", "TABLE", ..]
            | ["RENAME", "TABLE", ..]
            | ["RENAME", "DICTIONARY", ..]
            | ["TRUNCATE", "TABLE", ..]
            | ["TRUNCATE", _, ..]
            | ["UPDATE", _, "SET", ..]
    )
}

/// Broadcast a cluster DDL statement across every shard in the ring (replicating through
/// Multi-Raft `ExecuteDdl` when attached, or parallel HTTP `POST /api/v1/query`).
fn broadcast_cluster_ddl(
    state: &CoordinatorState,
    req: &HttpRequest,
    sql: &str,
    fwd_hdrs: &[(String, String)],
) -> std::result::Result<(usize, usize), HttpResponse> {
    let caller_role = match state.resolve_caller_policy(req) {
        Ok(Some(pol)) => {
            if !pol.can_write {
                return Err(HttpResponse::error_json(
                    403,
                    &format!("forbidden: role '{}' lacks write privileges for DDL", pol.role),
                ));
            }
            if !pol.is_admin && sql.to_ascii_uppercase().contains("SOURCE(FILE(") {
                return Err(HttpResponse::error_json(
                    403,
                    &format!("forbidden: role '{}' requires admin privilege for FILE dictionary source", pol.role),
                ));
            }
            Some(pol.role.clone())
        }
        Ok(None) => None,
        Err((code, msg)) => return Err(HttpResponse::error_json(code, &msg)),
    };
    let (_write_guard, ring, _) = state
        .enter_write_snapshot()
        .map_err(|e| HttpResponse::error_json(500, &e))?;
    let shards = ring.all_shards();
    if shards.is_empty() {
        return Err(HttpResponse::error_json(503, "coordinator has no shards configured"));
    }
    let mut q_obj = BTreeMap::new();
    q_obj.insert("query".into(), JsonValue::String(sql.to_string()));
    let q_body = JsonValue::Object(q_obj).to_canonical_string().into_bytes();
    let role_ref = caller_role.as_deref();
    let outcomes: Vec<ShardHttpOutcome> = thread::scope(|scope| {
        let handles: Vec<_> = shards
            .iter()
            .map(|sg| {
                let sid = sg.shard_id;
                let eps = sg.endpoints.clone();
                let q_bytes = q_body.as_slice();
                scope.spawn(move || {
                    if let Some(ref router) = state.multi_raft_router
                        && !router.tracker().candidate_replicas(sid).is_empty()
                    {
                        let res = router
                            .propose_ddl_quorum(
                                sid,
                                sql.to_string(),
                                role_ref.map(str::to_string),
                                Duration::from_secs(10),
                            )
                            .map(|_| (200u16, Vec::new()));
                        return (sid, res);
                    }
                    let sh_hdrs = derive_shard_headers(fwd_hdrs, sid);
                    let res = send_with_safe_failover(
                        state,
                        &eps,
                        "POST",
                        "/api/v1/query",
                        q_bytes,
                        &sh_hdrs,
                        false,
                        state.max_fanin_bytes,
                    );
                    (sid, res)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    (0, Err(DbError::Http("cluster DDL shard worker panicked".into())))
                })
            })
            .collect()
    });

    let mut committed = Vec::new();
    let mut failed = Vec::new();
    let mut first_code = 502u16;
    for (sid, res) in outcomes {
        match res {
            Ok((200..=299, _)) => committed.push(sid),
            Ok((code, body)) => {
                if failed.is_empty() {
                    first_code = code;
                }
                failed.push((sid, format!("HTTP {code}: {}", String::from_utf8_lossy(&body))));
            }
            Err(e) => failed.push((sid, e.to_string())),
        }
    }
    if !failed.is_empty() {
        return Err(build_multi_shard_insert_error_response(
            first_code, &committed, &failed,
        ));
    }
    Ok((committed.len(), shards.len()))
}

fn scatter_gather_query(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let (sql_text, parsed_req_obj) = match parse_sql_body(&req.body) {
        Ok(x) => x,
        Err(resp) => return resp,
    };
    if is_cluster_broadcast_ddl(&sql_text) {
        return match broadcast_cluster_ddl(state, req, &sql_text, fwd_hdrs) {
            Ok((applied_shards, total_shards)) => {
                let mut out = BTreeMap::new();
                out.insert(
                    "columns".into(),
                    JsonValue::Array(vec![JsonValue::String("status".into())]),
                );
                out.insert("row_count".into(), JsonValue::Int(1));
                out.insert(
                    "rows".into(),
                    JsonValue::Array(vec![JsonValue::Array(vec![JsonValue::String(format!(
                        "OK ({applied_shards}/{total_shards} shards)"
                    ))])]),
                );
                out.insert("shards_queried".into(), JsonValue::Int(total_shards as i64));
                HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
            }
            Err(resp) => resp,
        };
    }
    let merged = match execute_scatter_gather_sql(state, &sql_text, parsed_req_obj, fwd_hdrs) {
        Ok(m) => m,
        Err((code, msg)) => return HttpResponse::error_json(code, &msg),
    };
    let mut out = BTreeMap::new();
    out.insert(
        "columns".into(),
        JsonValue::Array(merged.columns.into_iter().map(JsonValue::String).collect()),
    );
    out.insert("row_count".into(), JsonValue::Int(merged.rows.len() as i64));
    out.insert("rows".into(), JsonValue::Array(merged.rows));
    out.insert(
        "shards_queried".into(),
        JsonValue::Int(merged.shards_queried as i64),
    );
    out.insert(
        "segments_scanned".into(),
        JsonValue::Int(merged.segments_scanned),
    );
    out.insert(
        "segments_pruned".into(),
        JsonValue::Int(merged.segments_pruned),
    );
    out.insert("elapsed_ms".into(), JsonValue::Float(merged.elapsed_ms));
    HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
}

/// Distributed Arrow IPC stream query (`POST /api/v1/flight/query` & `/api/v1/arrow/query`):
/// - For queries with cross-shard re-aggregation / ORDER BY / LIMIT: runs two-phase merge & streams Arrow IPC chunks!
/// - For pure scan/filter queries: fans out native Arrow IPC directly to shards in parallel and merges RecordBatches!
fn scatter_gather_flight_query(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let (sql_text, parsed_req_obj) = match parse_sql_body(&req.body) {
        Ok(x) => x,
        Err(resp) => return resp,
    };
    let shards: Vec<Vec<String>> = {
        let Ok(ring) = state.ring.read() else {
            return HttpResponse::error_json(500, "coordinator ring lock poisoned");
        };
        ring.all_shards()
            .into_iter()
            .map(|s| s.endpoints.clone())
            .collect()
    };
    if shards.is_empty() {
        return HttpResponse::error_json(503, "coordinator has no shards configured");
    }

    // Strictly allow ONLY read-only SELECT / EXPLAIN / STATS on Arrow IPC scatter-gather
    // so mutating DML/DDL statements (INSERT/UPDATE/DELETE/DROP) can NEVER be fanned out or retried!
    let parsed_stmt = match crate::query::parser::parse_query(&sql_text) {
        Ok(st) => st,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid Arrow query SQL: {e}")),
    };
    let parsed_sel = match parsed_stmt {
        crate::query::ast::Statement::Select(sel) => Some(sel),
        crate::query::ast::Statement::Explain(_) | crate::query::ast::Statement::Stats => None,
        _ => {
            return HttpResponse::error_json(
                400,
                "distributed Arrow Flight query strictly allows read-only SELECT statements",
            );
        }
    };

    let needs_two_phase_merge = if shards.len() > 1
        && let Some(ref sel) = parsed_sel
    {
        let can_shuffle_join = !sel.joins.is_empty() && !select_has_any_subquery(sel);
        let can_shuffle_entity = sel.joins.is_empty()
            && matches!(
                sel.from,
                crate::query::ast::TableRef::Users | crate::query::ast::TableRef::Conversations
            )
            && !select_has_any_subquery(sel);
        if !can_shuffle_join && !can_shuffle_entity && select_has_unmergeable_cross_shard_ops(sel) {
            return HttpResponse::error_json(
                400,
                "distributed Arrow query rejects non-associative cross-shard WINDOW/SUBQUERY/DISTINCT",
            );
        }
        let has_agg = sel.projections.iter().any(|p| match p {
            crate::query::ast::SelectItem::Expr { expr, .. } => expr_contains_any_agg(expr),
            _ => false,
        });
        can_shuffle_join
            || can_shuffle_entity
            || !sel.group_by.is_empty()
            || sel.having.is_some()
            || !sel.order_by.is_empty()
            || sel.limit.is_some()
            || sel.offset > 0
            || has_agg
    } else {
        false
    };

    if needs_two_phase_merge {
        let merged = match execute_scatter_gather_sql(state, &sql_text, parsed_req_obj, fwd_hdrs) {
            Ok(m) => m,
            Err((code, msg)) => return HttpResponse::error_json(code, &msg),
        };
        let rows_pos = merged.rows_as_positional();
        return match stream_arrow_ipc_chunks(merged.columns, rows_pos, 4096) {
            Ok(stream) => {
                HttpResponse::chunked(200, "application/vnd.apache.arrow.stream", stream)
            }
            Err(e) => HttpResponse::error_json(500, &e.to_string()),
        };
    }

    // Pure scan/filter: fan out native Arrow IPC directly across all shards and concatenate RecordBatches!
    state.scatter_queries.fetch_add(1, Ordering::Relaxed);
    let max_fanin = state.max_fanin_bytes as u64;
    let total_bytes = AtomicU64::new(0);
    let shard_streams: Vec<std::result::Result<Vec<u8>, (u16, String)>> = thread::scope(|scope| {
        let handles: Vec<_> = shards
            .iter()
            .map(|eps| {
                let tb = &total_bytes;
                scope.spawn(move || {
                    let (code, body) = send_with_safe_failover_budgeted(
                        state,
                        eps,
                        "POST",
                        "/api/v1/flight/query",
                        &req.body,
                        fwd_hdrs,
                        true,
                        state.max_fanin_bytes,
                        Some((tb, max_fanin)),
                    )
                    .map_err(|e| {
                        let msg = e.to_string();
                        (if msg.contains("413") { 413 } else { 502 }, msg)
                    })?;
                    if !(200..300).contains(&code) {
                        return Err((code, String::from_utf8_lossy(&body).to_string()));
                    }
                    Ok(body)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err((500, "arrow scatter worker panicked".into())))
            })
            .collect()
    });

    let mut raw_streams = Vec::with_capacity(shard_streams.len());
    for r in shard_streams {
        match r {
            Ok(bytes) => raw_streams.push(bytes),
            Err((code, msg)) => return HttpResponse::error_json(code, &msg),
        }
    }
    match stream_merged_arrow_ipc(raw_streams) {
        Ok(stream) => HttpResponse::chunked(200, "application/vnd.apache.arrow.stream", stream),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

/// Distributed RL Arrow IPC stream (`POST /api/v1/flight/rl` & `/api/v1/arrow/rl`):
/// Fans out across all shards in parallel and streams merged Arrow IPC RecordBatches!
fn scatter_gather_flight_rl(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    state.scatter_queries.fetch_add(1, Ordering::Relaxed);
    let shards: Vec<Vec<String>> = {
        let Ok(ring) = state.ring.read() else {
            return HttpResponse::error_json(500, "coordinator ring lock poisoned");
        };
        ring.all_shards()
            .into_iter()
            .map(|s| s.endpoints.clone())
            .collect()
    };
    if shards.is_empty() {
        return HttpResponse::error_json(503, "coordinator has no shards configured");
    }
    let max_fanin = state.max_fanin_bytes as u64;
    let total_bytes = AtomicU64::new(0);
    let shard_streams: Vec<std::result::Result<Vec<u8>, (u16, String)>> = thread::scope(|scope| {
        let handles: Vec<_> = shards
            .iter()
            .map(|eps| {
                let tb = &total_bytes;
                scope.spawn(move || {
                    let (code, body) = send_with_safe_failover_budgeted(
                        state,
                        eps,
                        "POST",
                        "/api/v1/flight/rl",
                        &req.body,
                        fwd_hdrs,
                        true,
                        state.max_fanin_bytes,
                        Some((tb, max_fanin)),
                    )
                    .map_err(|e| {
                        let msg = e.to_string();
                        (if msg.contains("413") { 413 } else { 502 }, msg)
                    })?;
                    if !(200..300).contains(&code) {
                        return Err((code, String::from_utf8_lossy(&body).to_string()));
                    }
                    Ok(body)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| Err((500, "rl arrow scatter worker panicked".into())))
            })
            .collect()
    });
    let mut raw_streams = Vec::with_capacity(shard_streams.len());
    for r in shard_streams {
        match r {
            Ok(bytes) => raw_streams.push(bytes),
            Err((code, msg)) => return HttpResponse::error_json(code, &msg),
        }
    }
    match stream_merged_arrow_ipc(raw_streams) {
        Ok(stream) => HttpResponse::chunked(200, "application/vnd.apache.arrow.stream", stream),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

/// Distributed Zstd Parquet v2 export (`POST /api/v1/export/parquet`) streamed over HTTP chunked encoding!
fn scatter_gather_parquet_export(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let (sql_text, parsed_req_obj) = match parse_sql_body(&req.body) {
        Ok(x) => x,
        Err(resp) => return resp,
    };
    match crate::query::parser::parse_query(&sql_text) {
        Ok(ref stmt) if is_sql_readonly_statement(stmt) => {}
        Ok(_) => {
            return HttpResponse::error_json(
                400,
                "distributed Parquet export strictly allows read-only SELECT statements",
            );
        }
        Err(e) => return HttpResponse::error_json(400, &format!("invalid Parquet export SQL: {e}")),
    }
    let merged = match execute_scatter_gather_sql(state, &sql_text, parsed_req_obj, fwd_hdrs) {
        Ok(m) => m,
        Err((code, msg)) => return HttpResponse::error_json(code, &msg),
    };
    let rows_pos = merged.rows_as_positional();
    match stream_zstd_parquet_chunks(merged.columns, rows_pos) {
        Ok(stream) => HttpResponse::chunked(200, "application/vnd.apache.parquet", stream),
        Err(e) => HttpResponse::error_json(500, &e.to_string()),
    }
}

/// Distributed ClickHouse `INSERT INTO <table> ... FORMAT JSONEachRow` router:
/// parses FutureAGI/ClickHouse NDJSON rows into canonical `Span`s or `EvalScore`s, partitions by
/// consistent-hash shard (`trace_id`), and fans out in parallel via Multi-Raft quorum or HTTP!
fn route_clickhouse_jsoneachrow_insert(
    state: &CoordinatorState,
    req: &HttpRequest,
    header_part: &str,
    ndjson_part: &str,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let raw_target = header_part[12..]
        .trim_start()
        .split(|c: char| c.is_ascii_whitespace() || c == '(')
        .next()
        .unwrap_or("")
        .trim_matches(|c| c == '`' || c == '"' || c == ';');
    let target = raw_target
        .rsplit('.')
        .next()
        .unwrap_or("")
        .trim_matches(|c| c == '`' || c == '"')
        .to_ascii_lowercase();

    let is_span_target = matches!(
        target.as_str(),
        "spans" | "observations" | "tracer_observation_span" | "tracer_observation_span_v2"
    );
    let is_score_target = matches!(
        target.as_str(),
        "scores"
            | "eval_results"
            | "annotations"
            | "tracer_eval_logger"
            | "tracer_eval_logger_v2"
            | "model_hub_score"
    );

    let mut rows_json = Vec::new();
    for (lineno, line) in ndjson_part.lines().enumerate() {
        let l = line.trim();
        if l.is_empty() {
            continue;
        }
        match json::parse(l) {
            Ok(v) => rows_json.push(v),
            Err(e) => {
                return HttpResponse::bytes(
                    400,
                    "text/plain; charset=utf-8",
                    format!(
                        "Code: 27. DB::Exception: JSONEachRow line {}: {e}\n",
                        lineno + 1
                    )
                    .into_bytes(),
                );
            }
        }
    }
    let count = rows_json.len();
    if count == 0 && (is_span_target || is_score_target) {
        return HttpResponse::bytes(200, "text/plain; charset=utf-8", b"OK 0\n".to_vec());
    }

    let (_write_guard, ring, dual_write_target) = match state.enter_write_snapshot() {
        Ok(s) => s,
        Err(e) => {
            return HttpResponse::bytes(
                500,
                "text/plain; charset=utf-8",
                format!("Code: 62. DB::Exception: {e}\n").into_bytes(),
            );
        }
    };

    // Custom user-defined ClickHouse table or dictionary INSERT routing across shards!
    if !is_span_target && !is_score_target {
        let caller_role = match state.resolve_caller_policy(req) {
            Ok(Some(pol)) => {
                if !pol.can_write {
                    return HttpResponse::bytes(
                        403,
                        "text/plain; charset=utf-8",
                        format!(
                            "Code: 497. DB::Exception: role '{}' lacks write privileges\n",
                            pol.role
                        )
                        .into_bytes(),
                    );
                }
                Some(pol.role.clone())
            }
            Ok(None) => None,
            Err((code, msg)) => {
                return HttpResponse::bytes(
                    code,
                    "text/plain; charset=utf-8",
                    format!("Code: 497. DB::Exception: {msg}\n").into_bytes(),
                );
            }
        };
        let all_shards = ring.all_shards();
        if all_shards.is_empty() {
            return HttpResponse::bytes(
                500,
                "text/plain; charset=utf-8",
                b"Code: 62. DB::Exception: empty shard ring\n".to_vec(),
            );
        }
        // Partition rows by `trace_id` when present; otherwise route to shard 0 (canonical owner
        // for unsharded custom tables) so rows are never silently duplicated across shards!
        let mut by_shard: BTreeMap<u32, (Vec<String>, Vec<JsonValue>)> = BTreeMap::new();
        for row in rows_json {
            let target_sg = row
                .get("trace_id")
                .and_then(|v| v.as_str())
                .filter(|s| !s.trim().is_empty())
                .and_then(|tid| ring.route(&canonical_shard_key(tid)))
                .unwrap_or(all_shards[0]);
            by_shard
                .entry(target_sg.shard_id)
                .or_insert_with(|| (target_sg.endpoints.clone(), Vec::new()))
                .1
                .push(row);
        }
        if by_shard.is_empty() {
            // Even for 0-row custom table inserts, validate table existence on shard 0!
            by_shard.insert(all_shards[0].shard_id, (all_shards[0].endpoints.clone(), Vec::new()));
        }
        let target_name = target.clone();
        let header_line = format!("INSERT INTO {raw_target} FORMAT JSONEachRow\n");
        let role_ref = caller_role.as_deref();
        let jobs: Vec<(u32, Vec<String>, Vec<JsonValue>)> = by_shard
            .into_iter()
            .map(|(sid, (eps, rows))| (sid, eps, rows))
            .collect();
        let outcomes: Vec<ShardHttpOutcome> = thread::scope(|scope| {
            let handles: Vec<_> = jobs
                .into_iter()
                .map(|(sid, eps, rows)| {
                    let tname = target_name.as_str();
                    let hdr_prefix = header_line.as_str();
                    scope.spawn(move || {
                        if !rows.is_empty()
                            && let Some(ref router) = state.multi_raft_router
                            && !router.tracker().candidate_replicas(sid).is_empty()
                        {
                            let rjson = JsonValue::Array(rows).to_canonical_string();
                            let res = router
                                .propose_custom_rows_quorum(
                                    sid,
                                    tname.to_string(),
                                    rjson,
                                    role_ref.map(str::to_string),
                                    Duration::from_secs(10),
                                )
                                .map(|_| (200u16, Vec::new()));
                            return (sid, res);
                        }
                        let mut body = String::from(hdr_prefix);
                        for r in &rows {
                            body.push_str(&r.to_canonical_string());
                            body.push('\n');
                        }
                        let mut sh_hdrs = derive_shard_headers(fwd_hdrs, sid);
                        sh_hdrs.push(("Content-Type".into(), "text/plain".into()));
                        let res = send_with_safe_failover(
                            state,
                            &eps,
                            "POST",
                            "/",
                            body.as_bytes(),
                            &sh_hdrs,
                            false,
                            state.max_fanin_bytes,
                        );
                        (sid, res)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        (
                            0,
                            Err(DbError::Http(
                                "ClickHouse custom-table insert worker panicked".into(),
                            )),
                        )
                    })
                })
                .collect()
        });
        let mut committed_shards = Vec::new();
        let mut failed_shards = Vec::new();
        let mut first_err_code = 502u16;
        let mut first_raw_body: Option<Vec<u8>> = None;
        for (sid, res) in outcomes {
            match res {
                Ok((200..=299, _)) => committed_shards.push(sid),
                Ok((code, body)) => {
                    if failed_shards.is_empty() {
                        first_err_code = code;
                        first_raw_body = Some(body.clone());
                    }
                    failed_shards.push((
                        sid,
                        format!("HTTP {code}: {}", String::from_utf8_lossy(&body)),
                    ));
                }
                Err(e) => failed_shards.push((sid, e.to_string())),
            }
        }
        if !failed_shards.is_empty() {
            if committed_shards.is_empty()
                && first_err_code == 400
                && let Some(raw_b) = first_raw_body
                && String::from_utf8_lossy(&raw_b).contains("Code: 60")
            {
                return HttpResponse::bytes(400, "text/plain; charset=utf-8", raw_b);
            }
            return build_multi_shard_insert_error_response(
                first_err_code,
                &committed_shards,
                &failed_shards,
            );
        }
        state
            .routed_writes
            .fetch_add(count as u64, Ordering::Relaxed);
        return HttpResponse::bytes(
            200,
            "text/plain; charset=utf-8",
            format!("OK {count}\n").into_bytes(),
        );
    }

    if is_span_target {
        let mut parsed_spans = Vec::with_capacity(count);
        for v in &rows_json {
            match Span::from_json(v) {
                Ok(sp) => parsed_spans.push(sp),
                Err(e) => {
                    return HttpResponse::bytes(
                        400,
                        "text/plain; charset=utf-8",
                        format!("Code: 62. DB::Exception: {e}\n").into_bytes(),
                    );
                }
            }
        }
        // Enforce Coordinator `can_write` + tenant write-scope isolation BEFORE Multi-Raft quorum or HTTP!
        if let Err((code, msg)) = state.enforce_span_write_policy(req, &mut parsed_spans) {
            return HttpResponse::bytes(
                code,
                "text/plain; charset=utf-8",
                format!("Code: 497. DB::Exception: {msg}\n").into_bytes(),
            );
        }
        let mut by_shard: BTreeMap<u32, (Vec<String>, bool, Vec<Span>)> = BTreeMap::new();
        for sp in parsed_spans {
            let key = canonical_shard_key(&sp.trace_id.to_hex());
            let primary_sg = match ring.route(&key) {
                Some(sg) => sg,
                None => {
                    return HttpResponse::bytes(
                        500,
                        "text/plain; charset=utf-8",
                        b"Code: 62. DB::Exception: empty shard ring\n".to_vec(),
                    );
                }
            };
            if let Some((new_sid, ref new_eps, ref t_ring)) = dual_write_target
                && t_ring.route(&key).map(|s| s.shard_id) == Some(new_sid)
                && primary_sg.shard_id != new_sid
            {
                by_shard
                    .entry(new_sid)
                    .or_insert_with(|| (new_eps.clone(), true, Vec::new()))
                    .2
                    .push(sp.clone());
            }
            by_shard
                .entry(primary_sg.shard_id)
                .or_insert_with(|| (primary_sg.endpoints.clone(), false, Vec::new()))
                .2
                .push(sp);
        }

        type ChShardInsertOutcome = (u32, bool, Result<(u16, Vec<u8>)>);
        let jobs: Vec<(u32, Vec<String>, bool, Vec<Span>)> = by_shard
            .into_iter()
            .map(|(sid, (eps, is_dual, batch))| (sid, eps, is_dual, batch))
            .collect();
        let outcomes: Vec<ChShardInsertOutcome> = thread::scope(|scope| {
            let handles: Vec<_> = jobs
                .into_iter()
                .map(|(sid, eps, is_dual, batch)| {
                    scope.spawn(move || {
                        if let Some(ref router) = state.multi_raft_router
                            && !router.tracker().candidate_replicas(sid).is_empty()
                        {
                            let res = router
                                .propose_span_batch_quorum(sid, batch, Duration::from_secs(10))
                                .map(|_| (201u16, Vec::new()));
                            return (sid, is_dual, res);
                        }
                        let payload = JsonValue::Array(batch.iter().map(|s| s.to_json()).collect())
                            .to_canonical_string()
                            .into_bytes();
                        let sh_hdrs = derive_shard_headers(fwd_hdrs, sid);
                        let path = if is_dual {
                            "/api/v1/spans/batch?dedup_span_id=1"
                        } else {
                            "/api/v1/spans/batch"
                        };
                        let res = send_with_safe_failover(
                            state,
                            &eps,
                            "POST",
                            path,
                            &payload,
                            &sh_hdrs,
                            false,
                            state.max_fanin_bytes,
                        );
                        (sid, is_dual, res)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join().unwrap_or_else(|_| {
                        (
                            0,
                            false,
                            Err(DbError::Http(
                                "ClickHouse span insert shard worker panicked".into(),
                            )),
                        )
                    })
                })
                .collect()
        });

        let mut committed_shards = Vec::new();
        let mut failed_shards = Vec::new();
        let mut first_err_code = 502u16;
        for (sid, _, res) in outcomes {
            match res {
                Ok((200..=299, _)) => {
                    committed_shards.push(sid);
                }
                Ok((code, body)) => {
                    if failed_shards.is_empty() {
                        first_err_code = code;
                    }
                    failed_shards.push((
                        sid,
                        format!("HTTP {code}: {}", String::from_utf8_lossy(&body)),
                    ));
                }
                Err(e) => {
                    failed_shards.push((sid, e.to_string()));
                }
            }
        }
        if !failed_shards.is_empty() {
            return build_multi_shard_insert_error_response(
                first_err_code,
                &committed_shards,
                &failed_shards,
            );
        }
        state
            .routed_writes
            .fetch_add(count as u64, Ordering::Relaxed);
        return HttpResponse::bytes(
            200,
            "text/plain; charset=utf-8",
            format!("OK {count}\n").into_bytes(),
        );
    }

    // Score / evaluation / annotation target routing by `trace_id`!
    // Enforce Coordinator `can_write` + tenant write-scope isolation + trace ownership BEFORE Multi-Raft or HTTP!
    let (caller_role, caller_tenant_scope) =
        match state.enforce_score_write_policy(req, &mut rows_json, &ring, fwd_hdrs) {
            Ok(Some((r, ts))) => (Some(r), ts),
            Ok(None) => (None, None),
            Err((code, msg)) => {
                return HttpResponse::bytes(
                    code,
                    "text/plain; charset=utf-8",
                    format!("Code: 497. DB::Exception: {msg}\n").into_bytes(),
                );
            }
        };
    struct ChScoreShardBatch {
        endpoints: Vec<String>,
        is_dual: bool,
        scores: Vec<EvalScore>,
        jsons: Vec<JsonValue>,
    }
    let req_idem_key = extract_idempotency_key_header(req, fwd_hdrs);
    let mut by_shard: BTreeMap<u32, ChScoreShardBatch> = BTreeMap::new();
    for (row_idx, v) in rows_json.iter().enumerate() {
        let mut sc = match EvalScore::from_json(v) {
            Ok(sc) => sc,
            Err(e) => {
                return HttpResponse::bytes(
                    400,
                    "text/plain; charset=utf-8",
                    format!("Code: 62. DB::Exception: {e}\n").into_bytes(),
                );
            }
        };
        assign_deterministic_score_id(
            &mut sc,
            v,
            req_idem_key.as_deref(),
            row_idx,
            caller_tenant_scope.as_deref(),
        );
        let enriched_json = inject_score_id_into_json(v, &sc.score_id);
        let key = canonical_shard_key(&sc.trace_id.to_hex());
        let primary_sg = match ring.route(&key) {
            Some(sg) => sg,
            None => {
                return HttpResponse::bytes(
                    500,
                    "text/plain; charset=utf-8",
                    b"Code: 62. DB::Exception: empty shard ring\n".to_vec(),
                );
            }
        };
        if let Some((new_sid, ref new_eps, ref t_ring)) = dual_write_target
            && t_ring.route(&key).map(|s| s.shard_id) == Some(new_sid)
            && primary_sg.shard_id != new_sid
        {
            let entry = by_shard.entry(new_sid).or_insert_with(|| ChScoreShardBatch {
                endpoints: new_eps.clone(),
                is_dual: true,
                scores: Vec::new(),
                jsons: Vec::new(),
            });
            entry.scores.push(sc.clone());
            entry.jsons.push(enriched_json.clone());
        }
        let entry = by_shard
            .entry(primary_sg.shard_id)
            .or_insert_with(|| ChScoreShardBatch {
                endpoints: primary_sg.endpoints.clone(),
                is_dual: false,
                scores: Vec::new(),
                jsons: Vec::new(),
            });
        entry.scores.push(sc);
        entry.jsons.push(enriched_json);
    }

    type ChScoreShardInsertOutcome = (u32, bool, Result<(u16, Vec<u8>)>);
    let jobs: Vec<(u32, ChScoreShardBatch)> = by_shard.into_iter().collect();
    let role_ref = caller_role.as_deref();
    let tenant_ref = caller_tenant_scope.as_deref();
    let outcomes: Vec<ChScoreShardInsertOutcome> = thread::scope(|scope| {
        let handles: Vec<_> = jobs
            .into_iter()
            .map(|(sid, item)| {
                scope.spawn(move || {
                    let ChScoreShardBatch {
                        endpoints: eps,
                        is_dual,
                        scores: batch,
                        jsons,
                    } = item;
                    if let Some(ref router) = state.multi_raft_router
                        && !router.tracker().candidate_replicas(sid).is_empty()
                    {
                        let res = router
                            .propose_score_batch_quorum_scoped(
                                sid,
                                batch,
                                role_ref.map(str::to_string),
                                tenant_ref.map(str::to_string),
                                Duration::from_secs(10),
                            )
                            .map(|_| (201u16, Vec::new()));
                        return (sid, is_dual, res);
                    }
                    let payload = JsonValue::Array(jsons).to_canonical_string().into_bytes();
                    let sh_hdrs = derive_shard_headers(fwd_hdrs, sid);
                    let res = send_with_safe_failover(
                        state,
                        &eps,
                        "POST",
                        "/api/v1/scores",
                        &payload,
                        &sh_hdrs,
                        false,
                        state.max_fanin_bytes,
                    );
                    (sid, is_dual, res)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    (
                        0,
                        false,
                        Err(DbError::Http(
                            "ClickHouse score insert shard worker panicked".into(),
                        )),
                    )
                })
            })
            .collect()
    });

    let mut committed_shards = Vec::new();
    let mut failed_shards = Vec::new();
    let mut first_err_code = 502u16;
    for (sid, _, res) in outcomes {
        match res {
            Ok((200..=299, _)) => {
                committed_shards.push(sid);
            }
            Ok((code, body)) => {
                if failed_shards.is_empty() {
                    first_err_code = code;
                }
                failed_shards.push((
                    sid,
                    format!("HTTP {code}: {}", String::from_utf8_lossy(&body)),
                ));
            }
            Err(e) => {
                failed_shards.push((sid, e.to_string()));
            }
        }
    }
    if !failed_shards.is_empty() {
        return build_multi_shard_insert_error_response(
            first_err_code,
            &committed_shards,
            &failed_shards,
        );
    }
    state
        .routed_writes
        .fetch_add(count as u64, Ordering::Relaxed);
    HttpResponse::bytes(
        200,
        "text/plain; charset=utf-8",
        format!("OK {count}\n").into_bytes(),
    )
}

/// ClickHouse-compatible HTTP SQL interface across the distributed cluster (`GET /?query=...` or `POST /`).
/// Supports both streaming `INSERT INTO <table> FORMAT JSONEachRow` shard routing (spans & scores)
/// AND distributed scatter-gather `SELECT ...` queries across all shards!
fn scatter_gather_clickhouse(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let q_param = parse_query_param(&req.query, "query")
        .map(|q| url_decode(&q))
        .unwrap_or_default();

    // Fast-path: ClickHouse `INSERT INTO <table> ... FORMAT JSONEachRow`
    // (supports `?query=INSERT INTO ... FORMAT JSONEachRow` + NDJSON body, multi-line body, OR inline body!)
    if req.method == "POST" {
        let body_str = match std::str::from_utf8(&req.body) {
            Ok(s) => s,
            Err(_) => {
                return HttpResponse::bytes(
                    400,
                    "text/plain; charset=utf-8",
                    b"Code: 27. DB::Exception: invalid UTF-8 request body\n".to_vec(),
                );
            }
        };
        let (header_part, body_ndjson) = if !q_param.trim().is_empty() {
            (q_param.trim(), body_str.trim())
        } else if let Some((first, rest)) = body_str.split_once('\n') {
            (first.trim(), rest.trim())
        } else {
            (body_str.trim(), "")
        };
        let hdr_up = header_part.to_ascii_uppercase();
        if hdr_up.starts_with("INSERT INTO ")
            && let Some(fmt_pos) = hdr_up.find("FORMAT JSONEACHROW")
        {
            if !state.check_coord_auth(req) {
                return HttpResponse::bytes(
                    401,
                    "text/plain; charset=utf-8",
                    b"Code: 516. DB::Exception: Authentication failed: valid API key required\n"
                        .to_vec(),
                );
            }
            let trailing = header_part[fmt_pos + "FORMAT JSONEACHROW".len()..]
                .trim()
                .trim_start_matches(';')
                .trim();
            let combined_ndjson: std::borrow::Cow<'_, str> = if trailing.is_empty() {
                std::borrow::Cow::Borrowed(body_ndjson)
            } else if body_ndjson.is_empty() {
                std::borrow::Cow::Borrowed(trailing)
            } else {
                std::borrow::Cow::Owned(format!("{trailing}\n{body_ndjson}"))
            };
            return route_clickhouse_jsoneachrow_insert(
                state,
                req,
                header_part,
                combined_ndjson.as_ref(),
                fwd_hdrs,
            );
        }
    }

    let mut sql = q_param;
    if !req.body.is_empty()
        && let Ok(b) = std::str::from_utf8(&req.body)
    {
        let trimmed = b.trim();
        if !trimmed.is_empty() {
            if sql.is_empty() {
                sql = trimmed.to_string();
            } else {
                sql.push(' ');
                sql.push_str(trimmed);
            }
        }
    }
    let mut format = parse_query_param(&req.query, "default_format")
        .map(|f| url_decode(&f))
        .or_else(|| req.headers.get("x-clickhouse-format").cloned())
        .unwrap_or_else(|| "TabSeparated".into());

    // Strip optional trailing `FORMAT <fmt>` ClickHouse clause BEFORE substituting parameter values!
    let (stripped_sql, trailing_fmt) = strip_trailing_clickhouse_format(&sql);
    sql = stripped_sql;
    if let Some(tf) = trailing_fmt {
        format = tf;
    }

    // Substitute ClickHouse HTTP `?param_<name>=<val>` into `{name:Type}` and `%(name)s` safely!
    let ch_params = extract_clickhouse_query_params(&req.query);
    if !ch_params.is_empty() || sql.contains('{') || sql.contains("%(") {
        sql = match substitute_clickhouse_params(&sql, &ch_params) {
            Ok(s) => s,
            Err(msg) => {
                return HttpResponse::bytes(
                    400,
                    "text/plain; charset=utf-8",
                    format!("Code: 456. DB::Exception: {msg}\n").into_bytes(),
                );
            }
        };
    }
    if sql.trim().is_empty() {
        return HttpResponse::error_json(400, "empty ClickHouse HTTP query");
    }

    if is_cluster_broadcast_ddl(&sql) {
        if !state.check_coord_auth(req) {
            return HttpResponse::bytes(
                401,
                "text/plain; charset=utf-8",
                b"Code: 516. DB::Exception: Authentication failed: valid API key required\n"
                    .to_vec(),
            );
        }
        return match broadcast_cluster_ddl(state, req, &sql, fwd_hdrs) {
            Ok((applied, _)) => HttpResponse::bytes(
                200,
                "text/plain; charset=utf-8",
                format!("OK {applied}\n").into_bytes(),
            ),
            Err(resp) => resp,
        };
    }

    let merged = match execute_scatter_gather_sql(state, &sql, None, fwd_hdrs) {
        Ok(m) => m,
        Err((code, msg)) => {
            return HttpResponse::bytes(
                code,
                "text/plain; charset=utf-8",
                format!("Code: 62. DB::Exception: {msg}\n").into_bytes(),
            );
        }
    };

    let rows_pos = merged.rows_as_positional();
    match format.trim().to_ascii_uppercase().as_str() {
        "JSON" => {
            let mut m = BTreeMap::new();
            m.insert(
                "meta".into(),
                JsonValue::Array(
                    merged
                        .columns
                        .iter()
                        .map(|c| {
                            let mut cm = BTreeMap::new();
                            cm.insert("name".into(), JsonValue::String(c.clone()));
                            cm.insert("type".into(), JsonValue::String("String".into()));
                            JsonValue::Object(cm)
                        })
                        .collect(),
                ),
            );
            m.insert(
                "data".into(),
                JsonValue::Array(
                    rows_pos
                        .iter()
                        .map(|r| {
                            let mut rm = BTreeMap::new();
                            for (c, v) in merged.columns.iter().zip(r.iter()) {
                                rm.insert(c.clone(), v.clone());
                            }
                            JsonValue::Object(rm)
                        })
                        .collect(),
                ),
            );
            m.insert("rows".into(), JsonValue::Int(rows_pos.len() as i64));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        "JSONCOMPACT" => {
            let mut m = BTreeMap::new();
            m.insert(
                "meta".into(),
                JsonValue::Array(
                    merged
                        .columns
                        .iter()
                        .map(|c| {
                            let mut cm = BTreeMap::new();
                            cm.insert("name".into(), JsonValue::String(c.clone()));
                            cm.insert("type".into(), JsonValue::String("String".into()));
                            JsonValue::Object(cm)
                        })
                        .collect(),
                ),
            );
            m.insert(
                "data".into(),
                JsonValue::Array(rows_pos.into_iter().map(JsonValue::Array).collect()),
            );
            m.insert("rows".into(), JsonValue::Int(merged.rows.len() as i64));
            HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
        }
        "JSONEACHROW" | "NDJSON" => {
            let cols = merged.columns;
            let mut rows_iter = rows_pos.into_iter();
            let stream = std::iter::from_fn(move || {
                let mut buf = String::new();
                let mut n = 0usize;
                for r in rows_iter.by_ref() {
                    let mut rm = BTreeMap::new();
                    for (c, v) in cols.iter().zip(r) {
                        rm.insert(c.clone(), v);
                    }
                    buf.push_str(&JsonValue::Object(rm).to_canonical_string());
                    buf.push('\n');
                    n += 1;
                    if n >= 256 {
                        break;
                    }
                }
                if buf.is_empty() {
                    None
                } else {
                    Some(Ok(buf.into_bytes()))
                }
            });
            HttpResponse::chunked(200, "application/x-ndjson; charset=utf-8", Box::new(stream))
        }
        "CSV" | "CSVWITHNAMES" => {
            let mut out = String::new();
            if format.eq_ignore_ascii_case("CSVWithNames") {
                out.push_str(
                    &merged
                        .columns
                        .iter()
                        .map(|c| crate::security::escape_csv_cell(&JsonValue::String(c.clone())))
                        .collect::<Vec<_>>()
                        .join(","),
                );
                out.push('\n');
            }
            for r in &rows_pos {
                out.push_str(
                    &r.iter()
                        .map(crate::security::escape_csv_cell)
                        .collect::<Vec<_>>()
                        .join(","),
                );
                out.push('\n');
            }
            HttpResponse::bytes(200, "text/csv; charset=utf-8", out.into_bytes())
        }
        _ => {
            let mut out = String::new();
            for r in &rows_pos {
                let line: Vec<String> = r
                    .iter()
                    .map(|v| match v {
                        JsonValue::Null => "\\N".into(),
                        JsonValue::String(s) => s.replace(['\t', '\n'], " "),
                        JsonValue::Int(i) => i.to_string(),
                        JsonValue::Float(f) => format!("{f}"),
                        JsonValue::Bool(b) => b.to_string(),
                        other => other.to_canonical_string(),
                    })
                    .collect();
                out.push_str(&line.join("\t"));
                out.push('\n');
            }
            HttpResponse::bytes(
                200,
                "text/tab-separated-values; charset=utf-8",
                out.into_bytes(),
            )
        }
    }
}

/// Parallel scatter-gather cluster stats across all shards!
fn scatter_gather_stats(
    state: &CoordinatorState,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let shards: Vec<Vec<String>> = {
        let Ok(ring) = state.ring.read() else {
            return HttpResponse::error_json(500, "shard ring lock poisoned");
        };
        ring.all_shards()
            .into_iter()
            .map(|s| s.endpoints.clone())
            .collect()
    };

    let outcomes: Vec<(usize, Option<JsonValue>)> = thread::scope(|scope| {
        let handles: Vec<_> = shards
            .iter()
            .enumerate()
            .map(|(idx, eps)| {
                scope.spawn(move || {
                    match send_with_safe_failover(
                        state,
                        eps,
                        "GET",
                        "/api/v1/stats",
                        &[],
                        fwd_hdrs,
                        true,
                        4 * 1024 * 1024,
                    ) {
                        Ok((200, body)) => (idx, json::parse(&String::from_utf8_lossy(&body)).ok()),
                        _ => (idx, None),
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .enumerate()
            .map(|(i, h)| h.join().unwrap_or((i, None)))
            .collect()
    });

    let mut total_spans = 0i64;
    let mut total_traces = 0i64;
    let mut total_scores = 0i64;
    let mut failed_shards = 0usize;
    let mut per_shard = Vec::new();
    for (idx, maybe_v) in outcomes {
        if let Some(v) = maybe_v {
            total_spans += v.get("total_spans").and_then(|x| x.as_i64()).unwrap_or(0);
            total_traces += v.get("total_traces").and_then(|x| x.as_i64()).unwrap_or(0);
            total_scores += v
                .get("eval_scores_count")
                .and_then(|x| x.as_i64())
                .unwrap_or(0);
            let mut sm = BTreeMap::new();
            sm.insert("shard_id".into(), JsonValue::Int(idx as i64));
            sm.insert("stats".into(), v);
            per_shard.push(JsonValue::Object(sm));
        } else {
            failed_shards += 1;
        }
    }
    let mut m = BTreeMap::new();
    m.insert("role".into(), JsonValue::String("coordinator".into()));
    m.insert("shard_count".into(), JsonValue::Int(shards.len() as i64));
    m.insert("failed_shards".into(), JsonValue::Int(failed_shards as i64));
    m.insert("total_spans".into(), JsonValue::Int(total_spans));
    m.insert("total_traces".into(), JsonValue::Int(total_traces));
    m.insert("eval_scores_count".into(), JsonValue::Int(total_scores));
    m.insert("shards".into(), JsonValue::Array(per_shard));
    let status = if failed_shards == shards.len() && !shards.is_empty() {
        503
    } else {
        200
    };
    HttpResponse::json(status, JsonValue::Object(m).to_canonical_string())
}

fn broadcast_admin(
    state: &CoordinatorState,
    path: &str,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let shards: Vec<Vec<String>> = {
        let Ok(ring) = state.ring.read() else {
            return HttpResponse::error_json(500, "shard ring lock poisoned");
        };
        ring.all_shards()
            .into_iter()
            .map(|s| s.endpoints.clone())
            .collect()
    };
    let ok = thread::scope(|scope| {
        let handles: Vec<_> = shards
            .iter()
            .map(|eps| {
                scope.spawn(move || {
                    matches!(
                        send_with_safe_failover(
                            state,
                            eps,
                            "POST",
                            path,
                            b"{}",
                            fwd_hdrs,
                            false,
                            1024 * 1024,
                        ),
                        Ok((200..=299, _))
                    )
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or(false))
            .filter(|&ok| ok)
            .count()
    });
    let status = if ok == shards.len() { 200 } else { 502 };
    HttpResponse::json(
        status,
        format!(r#"{{"shards_acked":{ok},"total_shards":{}}}"#, shards.len()),
    )
}

enum ShardCallError {
    /// Failed before any request bytes reached the shard (TCP connect refused/unreachable/timeout) -> ALWAYS safe to fail over!
    ConnectFailed(DbError),
    /// Failed after bytes were sent (read timeout / broken pipe) -> ONLY safe to retry for idempotent ops!
    InFlightFailed(DbError),
    /// Response exceeded fan-in byte limit (413) — do NOT failover!
    PayloadTooLarge(DbError),
}

#[allow(clippy::too_many_arguments)]
fn send_with_safe_failover(
    state: &CoordinatorState,
    endpoints: &[String],
    method: &str,
    path: &str,
    body: &[u8],
    fwd_hdrs: &[(String, String)],
    allow_in_flight_retry: bool,
    max_resp_bytes: usize,
) -> Result<(u16, Vec<u8>)> {
    send_with_safe_failover_budgeted(
        state,
        endpoints,
        method,
        path,
        body,
        fwd_hdrs,
        allow_in_flight_retry,
        max_resp_bytes,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn send_with_safe_failover_budgeted(
    state: &CoordinatorState,
    endpoints: &[String],
    method: &str,
    path: &str,
    body: &[u8],
    fwd_hdrs: &[(String, String)],
    allow_in_flight_retry: bool,
    max_resp_bytes: usize,
    shared_fanin: Option<(&AtomicU64, u64)>,
) -> Result<(u16, Vec<u8>)> {
    let has_idemp_key = fwd_hdrs.iter().any(|(k, v)| {
        let t = v.trim();
        k.eq_ignore_ascii_case("idempotency-key") && !t.is_empty() && t.len() <= 256
    });
    // Cross-replica in-flight failover is ONLY safe for read-only requests (`GET`/`HEAD`/`allow_in_flight_retry`).
    // Mutating writes NEVER fail over mid-flight to a DIFFERENT replica (even with Idempotency-Key, since
    // distinct replicas maintain independent local idempotency caches — we retry the SAME endpoint at most once!).
    let is_read_idempotent =
        method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD") || allow_in_flight_retry;
    let primary = endpoints.first().map(|s| s.as_str());
    let ordered = state.health.order_endpoints(endpoints);
    let mut last_err = DbError::Http("no shard endpoints".into());

    for ep in &ordered {
        match http_call_pooled_budgeted(
            state,
            ep,
            method,
            path,
            body,
            fwd_hdrs,
            max_resp_bytes,
            shared_fanin,
            is_read_idempotent || has_idemp_key,
        ) {
            Ok(resp) => {
                state.health.record_success(ep);
                if primary.is_some_and(|p| p != ep.as_str()) {
                    state.replica_failovers.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(resp);
            }
            Err(ShardCallError::ConnectFailed(e)) => {
                state.health.record_failure(ep, true);
                last_err = e;
            }
            Err(ShardCallError::PayloadTooLarge(e)) => {
                return Err(e);
            }
            Err(ShardCallError::InFlightFailed(e)) => {
                // If this write carries an `Idempotency-Key`, safely retry ONCE against the SAME endpoint
                // (which enforces server-side IdempotencyStore deduplication!), NEVER failing over to another replica!
                if !is_read_idempotent && has_idemp_key
                    && let Ok(resp) = http_call_pooled_budgeted(
                        state,
                        ep,
                        method,
                        path,
                        body,
                        fwd_hdrs,
                        max_resp_bytes,
                        shared_fanin,
                        true,
                    ) {
                        state.health.record_success(ep);
                        if primary.is_some_and(|p| p != ep.as_str()) {
                            state.replica_failovers.fetch_add(1, Ordering::Relaxed);
                        }
                        return Ok(resp);
                    }
                state.health.record_failure(ep, false);
                last_err = e;
                if !is_read_idempotent {
                    return Err(last_err);
                }
            }
        }
    }
    Err(last_err)
}

fn probe_shard_health(state: &CoordinatorState, endpoint: &str) -> Result<bool> {
    let (mut stream, host_port) = state
        .pool
        .connect_fresh(
            endpoint,
            state.effective_client_tls(),
            Some(Duration::from_millis(500)),
        )
        .map_err(|_| DbError::Http("probe connect failed".into()))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
    let req = format!(
        "GET /health HTTP/1.1\r\nHost: {host_port}\r\nConnection: close\r\n\r\n"
    );
    stream.write_all(req.as_bytes())?;
    stream.flush()?;
    let (status, _, _) = read_http_response_from_stream(&mut stream, 64 * 1024, Duration::from_secs(1))
        .map_err(|_| DbError::Http("probe read failed".into()))?;
    Ok((200..300).contains(&status))
}

/// Strict case-insensitive HTTP/HTTPS endpoint URL parser shared by BOTH the Raft topology filter
/// and the outbound HTTP/TLS dialer. Validates non-empty host, valid port, and IPv6 `[host]:port`
/// syntax, returning `(use_tls, host_port_with_port, sni_host)`.
fn parse_endpoint_url(endpoint: &str) -> Option<(bool, String, String)> {
    let trimmed = endpoint.trim();
    let raw_bytes = trimmed.as_bytes();
    // Byte-safe ASCII prefix match (NEVER slices multi-byte UTF-8 chars like `https:/éx`!)
    let (use_tls, rest) = if raw_bytes
        .get(..8)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"https://"))
    {
        (true, &trimmed[8..])
    } else if raw_bytes
        .get(..7)
        .is_some_and(|b| b.eq_ignore_ascii_case(b"http://"))
    {
        (false, &trimmed[7..])
    } else {
        return None;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || authority.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let default_port: u16 = if use_tls { 443 } else { 80 };
    let (host, port) = if let Some(after_lb) = authority.strip_prefix('[') {
        // Bracketed IPv6 literal: `[::1]:4318` or `[::1]`
        let (h, tail) = after_lb.split_once(']')?;
        if h.is_empty() || h.parse::<std::net::Ipv6Addr>().is_err() {
            return None;
        }
        let p = if tail.is_empty() {
            default_port
        } else {
            let ps = tail.strip_prefix(':')?;
            let pn = ps.parse::<u16>().ok()?;
            if pn == 0 {
                return None;
            }
            pn
        };
        (format!("[{h}]"), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        if h.is_empty() || h.contains(':') {
            return None;
        }
        let pn = ps.parse::<u16>().ok()?;
        if pn == 0 {
            return None;
        }
        (h.to_string(), pn)
    } else {
        (authority.to_string(), default_port)
    };
    let sni_host = host.trim_matches(['[', ']']).to_string();
    if sni_host.is_empty()
        || !sni_host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'))
    {
        return None;
    }
    Some((use_tls, format!("{host}:{port}"), sni_host))
}

/// Validate and canonicalize an endpoint URL (`https://host:port` / `http://host:port`), rejecting
/// malformed URLs, empty hosts, invalid ports, and plaintext `http://` when `require_https` is true.
fn normalize_valid_endpoint(endpoint: &str, require_https: bool) -> Option<String> {
    let (use_tls, host_port, _) = parse_endpoint_url(endpoint)?;
    if require_https && !use_tls {
        return None;
    }
    let scheme = if use_tls { "https" } else { "http" };
    Some(format!("{scheme}://{host_port}"))
}

/// Pooled HTTP/1.1 Keep-Alive shard RPC with safe stale-socket recovery, global fan-in byte
/// budgeting, and full `Content-Length` + `Transfer-Encoding: chunked` response decoding!
#[allow(clippy::too_many_arguments)]
fn http_call_pooled_budgeted(
    state: &CoordinatorState,
    endpoint: &str,
    method: &str,
    path: &str,
    body: &[u8],
    fwd_hdrs: &[(String, String)],
    max_resp_bytes: usize,
    shared_fanin: Option<(&AtomicU64, u64)>,
    allow_stale_read_retry: bool,
) -> std::result::Result<(u16, Vec<u8>), ShardCallError> {
    http_call_pooled_with_tls(
        state,
        endpoint,
        method,
        path,
        body,
        fwd_hdrs,
        max_resp_bytes,
        shared_fanin,
        allow_stale_read_retry,
        state.effective_client_tls(),
    )
}

#[allow(clippy::too_many_arguments)]
fn http_call_pooled_with_tls(
    state: &CoordinatorState,
    endpoint: &str,
    method: &str,
    path: &str,
    body: &[u8],
    fwd_hdrs: &[(String, String)],
    max_resp_bytes: usize,
    shared_fanin: Option<(&AtomicU64, u64)>,
    allow_stale_read_retry: bool,
    tls_override: Option<&TlsClientConfig>,
) -> std::result::Result<(u16, Vec<u8>), ShardCallError> {
    let (_, host_port, _) = parse_endpoint_url(endpoint).ok_or_else(|| {
        ShardCallError::ConnectFailed(DbError::InvalidArgument(format!(
            "invalid endpoint URL: '{endpoint}'"
        )))
    })?;
    let mut extra = String::new();
    let mut has_ct = false;
    for (k, v) in fwd_hdrs {
        if k.eq_ignore_ascii_case("content-type") {
            has_ct = true;
        }
        let clean_k: String = k.chars().filter(|&c| c != '\r' && c != '\n').collect();
        let clean_v: String = v.chars().filter(|&c| c != '\r' && c != '\n').collect();
        extra.push_str(&format!("{clean_k}: {clean_v}\r\n"));
    }
    let ct_hdr = if has_ct {
        ""
    } else {
        "Content-Type: application/json\r\n"
    };
    let req_head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {host_port}\r\n{ct_hdr}{extra}Content-Length: {}\r\nConnection: keep-alive\r\n\r\n",
        body.len()
    );

    // Attempt 1: try pooled Keep-Alive connection if available; NEVER resend non-idempotent writes
    // if EOF occurs AFTER request bytes were already written (`allow_stale_read_retry == false`)!
    if let Some(mut pooled) = state.pool.take_idle(endpoint) {
        match send_and_read_on_stream(
            &mut pooled,
            req_head.as_bytes(),
            body,
            max_resp_bytes,
            shared_fanin,
            allow_stale_read_retry,
        ) {
            Ok((status, resp_body, can_reuse)) => {
                state.pooled_reuses.fetch_add(1, Ordering::Relaxed);
                if can_reuse {
                    state.pool.return_idle(endpoint, pooled);
                }
                return Ok((status, resp_body));
            }
            Err(StreamIoErr::StaleSocket) => {
                // Safe to open fresh socket (either write_all failed with BrokenPipe before peer
                // read, OR request is idempotent / carries Idempotency-Key!)
            }
            Err(StreamIoErr::PayloadTooLarge(e)) => {
                return Err(ShardCallError::PayloadTooLarge(e));
            }
            Err(StreamIoErr::InFlight(e)) => {
                return Err(ShardCallError::InFlightFailed(e));
            }
        }
    }

    // Attempt 2: fresh TCP (+ TLS) connection with strict connect_timeout!
    let (mut stream, _) = state
        .pool
        .connect_fresh(endpoint, tls_override, None)?;
    match send_and_read_on_stream(
        &mut stream,
        req_head.as_bytes(),
        body,
        max_resp_bytes,
        shared_fanin,
        false,
    ) {
        Ok((status, resp_body, can_reuse)) => {
            if can_reuse {
                state.pool.return_idle(endpoint, stream);
            }
            Ok((status, resp_body))
        }
        Err(StreamIoErr::PayloadTooLarge(e)) => Err(ShardCallError::PayloadTooLarge(e)),
        Err(StreamIoErr::StaleSocket) => Err(ShardCallError::InFlightFailed(DbError::Http(
            "shard closed fresh connection before sending response".into(),
        ))),
        Err(StreamIoErr::InFlight(e)) => Err(ShardCallError::InFlightFailed(e)),
    }
}

enum StreamIoErr {
    StaleSocket,
    PayloadTooLarge(DbError),
    InFlight(DbError),
}

fn reserve_fanin(shared: Option<(&AtomicU64, u64)>, add: usize) -> std::result::Result<(), StreamIoErr> {
    if let Some((counter, cap)) = shared {
        let prev = counter.fetch_add(add as u64, Ordering::Relaxed);
        if prev.saturating_add(add as u64) > cap {
            return Err(StreamIoErr::PayloadTooLarge(DbError::Http(format!(
                "413 global scatter-gather fan-in exceeded {} MiB cap",
                cap / (1024 * 1024)
            ))));
        }
    }
    Ok(())
}

fn send_and_read_on_stream(
    stream: &mut MaybeTlsStream,
    req_head: &[u8],
    body: &[u8],
    max_resp_bytes: usize,
    shared_fanin: Option<(&AtomicU64, u64)>,
    allow_stale_read_retry: bool,
) -> std::result::Result<(u16, Vec<u8>, bool), StreamIoErr> {
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));
    if let Err(e) = stream.write_all(req_head) {
        return match e.kind() {
            std::io::ErrorKind::BrokenPipe
            | std::io::ErrorKind::ConnectionReset
            | std::io::ErrorKind::ConnectionAborted => Err(StreamIoErr::StaleSocket),
            _ => Err(StreamIoErr::InFlight(DbError::Io(e))),
        };
    }
    if !body.is_empty()
        && let Err(e) = stream.write_all(body)
    {
        return Err(StreamIoErr::InFlight(DbError::Io(e)));
    }
    if let Err(e) = stream.flush() {
        return Err(StreamIoErr::InFlight(DbError::Io(e)));
    }
    read_http_response_from_stream_budgeted(
        stream,
        max_resp_bytes,
        Duration::from_secs(30),
        shared_fanin,
        allow_stale_read_retry,
    )
}

fn read_http_response_from_stream(
    stream: &mut MaybeTlsStream,
    max_resp_bytes: usize,
    timeout: Duration,
) -> std::result::Result<(u16, Vec<u8>, bool), StreamIoErr> {
    read_http_response_from_stream_budgeted(stream, max_resp_bytes, timeout, None, false)
}

/// Real HTTP/1.1 response parser handling `Content-Length`, `Transfer-Encoding: chunked`,
/// and close-delimited EOF bodies with strict global + per-shard byte caps (413)!
fn read_http_response_from_stream_budgeted(
    stream: &mut MaybeTlsStream,
    max_resp_bytes: usize,
    timeout: Duration,
    shared_fanin: Option<(&AtomicU64, u64)>,
    allow_stale_read_retry: bool,
) -> std::result::Result<(u16, Vec<u8>, bool), StreamIoErr> {
    let deadline = Instant::now() + timeout;
    let mut reader = BufReader::with_capacity(16 * 1024, stream);

    let status_line = match read_bounded_line(&mut reader, 16 * 1024, deadline) {
        Ok(l) => l,
        Err(e)
            if allow_stale_read_retry
                && matches!(
                    e.kind(),
                    std::io::ErrorKind::UnexpectedEof
                        | std::io::ErrorKind::ConnectionReset
                        | std::io::ErrorKind::BrokenPipe
                ) =>
        {
            return Err(StreamIoErr::StaleSocket);
        }
        Err(e) => return Err(StreamIoErr::InFlight(DbError::Io(e))),
    };
    if status_line.is_empty() {
        return if allow_stale_read_retry {
            Err(StreamIoErr::StaleSocket)
        } else {
            Err(StreamIoErr::InFlight(DbError::Http(
                "shard closed connection before sending response".into(),
            )))
        };
    }
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .ok_or_else(|| {
            StreamIoErr::InFlight(DbError::Http(format!(
                "malformed shard HTTP status line: {}",
                status_line.trim()
            )))
        })?;

    let mut headers: HashMap<String, String> = HashMap::new();
    for _ in 0..128 {
        let line = read_bounded_line(&mut reader, 16 * 1024, deadline)
            .map_err(|e| StreamIoErr::InFlight(DbError::Io(e)))?;
        if line.is_empty() || line == "\r\n" || line == "\n" {
            break;
        }
        if let Some((k, v)) = line.split_once(':') {
            headers
                .entry(k.trim().to_ascii_lowercase())
                .and_modify(|e| {
                    e.push_str(", ");
                    e.push_str(v.trim());
                })
                .or_insert_with(|| v.trim().to_string());
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|v| v.to_ascii_lowercase().contains("chunked"));
    let content_length = headers
        .get("content-length")
        .and_then(|v| v.trim().parse::<usize>().ok());
    let server_wants_close = headers
        .get("connection")
        .is_some_and(|v| v.to_ascii_lowercase().contains("close"));

    let mut body = Vec::new();
    let can_reuse;

    if is_chunked {
        loop {
            let sz_line = read_bounded_line(&mut reader, 1024, deadline)
                .map_err(|e| StreamIoErr::InFlight(DbError::Io(e)))?;
            let sz_hex = sz_line.trim().split(';').next().unwrap_or("");
            let sz = usize::from_str_radix(sz_hex, 16).map_err(|_| {
                StreamIoErr::InFlight(DbError::Http(format!(
                    "malformed shard chunked size: {sz_hex:?}"
                )))
            })?;
            if sz == 0 {
                // Consume trailers up to empty line
                for _ in 0..32 {
                    let tline = read_bounded_line(&mut reader, 4096, deadline)
                        .map_err(|e| StreamIoErr::InFlight(DbError::Io(e)))?;
                    if tline.is_empty() || tline == "\r\n" || tline == "\n" {
                        break;
                    }
                }
                break;
            }
            if body.len().saturating_add(sz) > max_resp_bytes {
                return Err(StreamIoErr::PayloadTooLarge(DbError::Http(format!(
                    "413 shard chunked response exceeded {} byte cap",
                    max_resp_bytes
                ))));
            }
            reserve_fanin(shared_fanin, sz)?;
            let start_pos = body.len();
            body.resize(start_pos + sz, 0);
            let mut pos = 0;
            while pos < sz {
                update_socket_deadline(reader.get_ref(), deadline)
                    .map_err(|e| StreamIoErr::InFlight(DbError::Io(e)))?;
                let n = reader
                    .read(&mut body[start_pos + pos..start_pos + sz])
                    .map_err(|e| StreamIoErr::InFlight(DbError::Io(e)))?;
                if n == 0 {
                    return Err(StreamIoErr::InFlight(DbError::Http(
                        "unexpected EOF reading shard chunked body".into(),
                    )));
                }
                pos += n;
            }
            let mut crlf = [0u8; 2];
            update_socket_deadline(reader.get_ref(), deadline)
                .map_err(|e| StreamIoErr::InFlight(DbError::Io(e)))?;
            reader
                .read_exact(&mut crlf)
                .map_err(|e| StreamIoErr::InFlight(DbError::Io(e)))?;
            if &crlf != b"\r\n" {
                return Err(StreamIoErr::InFlight(DbError::Http(
                    "malformed CRLF terminator in shard chunked response".into(),
                )));
            }
        }
        can_reuse = !server_wants_close && reader.buffer().is_empty();
    } else if let Some(cl) = content_length {
        if cl > max_resp_bytes {
            return Err(StreamIoErr::PayloadTooLarge(DbError::Http(format!(
                "413 shard response Content-Length {cl} exceeds {max_resp_bytes} byte cap"
            ))));
        }
        reserve_fanin(shared_fanin, cl)?;
        body.resize(cl, 0);
        let mut pos = 0;
        while pos < cl {
            update_socket_deadline(reader.get_ref(), deadline)
                .map_err(|e| StreamIoErr::InFlight(DbError::Io(e)))?;
            let n = reader
                .read(&mut body[pos..cl])
                .map_err(|e| StreamIoErr::InFlight(DbError::Io(e)))?;
            if n == 0 {
                return Err(StreamIoErr::InFlight(DbError::Http(
                    "unexpected EOF reading shard Content-Length body".into(),
                )));
            }
            pos += n;
        }
        can_reuse = !server_wants_close && reader.buffer().is_empty();
    } else {
        // Close-delimited fallback (e.g., HTTP/1.0): bounded read until EOF; tolerate TLS missing close_notify!
        let mut buf = [0u8; 8192];
        loop {
            update_socket_deadline(reader.get_ref(), deadline)
                .map_err(|e| StreamIoErr::InFlight(DbError::Io(e)))?;
            match reader.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if body.len().saturating_add(n) > max_resp_bytes {
                        return Err(StreamIoErr::PayloadTooLarge(DbError::Http(format!(
                            "413 shard response exceeded {max_resp_bytes} byte cap"
                        ))));
                    }
                    reserve_fanin(shared_fanin, n)?;
                    body.extend_from_slice(&buf[..n]);
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::UnexpectedEof => break,
                Err(e) => return Err(StreamIoErr::InFlight(DbError::Io(e))),
            }
        }
        can_reuse = false;
    }

    Ok((status, body, can_reuse))
}

/// Parallel multi-trace OTLP JSON & Protobuf router: splits spans per `trace_id`, writes shards in parallel
/// with deterministic per-shard `Idempotency-Key`, and reports OTLP `partialSuccess.rejectedSpans`!
fn route_otlp_write(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let ct = req
        .headers
        .get("content-type")
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();
    let parsed_spans = if ct.contains("protobuf") || ct.contains("octet-stream") {
        crate::ingest::otlp::parse_otlp_protobuf(&req.body)
    } else {
        std::str::from_utf8(&req.body)
            .map_err(|_| DbError::Http("invalid utf8 OTLP body".into()))
            .and_then(crate::ingest::otlp::parse_otlp_json)
    };
    let spans = match parsed_spans {
        Ok(s) if !s.is_empty() => s,
        Ok(_) => return HttpResponse::json(200, r#"{"partialSuccess":{}}"#.into()),
        Err(e) => return HttpResponse::error_json(400, &e.to_string()),
    };

    let (_write_guard, ring, dual_write_target) = match state.enter_write_snapshot() {
        Ok(s) => s,
        Err(e) => return HttpResponse::error_json(500, &e),
    };

    let mut by_shard: BTreeMap<u32, (Vec<String>, bool, Vec<JsonValue>)> = BTreeMap::new();
    {
        for sp in spans {
            let key = sp.trace_id.to_hex();
            let sp_json = sp.to_json();
            if let Some((new_sid, ref new_eps, ref t_ring)) = dual_write_target
                && t_ring.route(&key).map(|s| s.shard_id) == Some(new_sid)
                && ring.route(&key).map(|s| s.shard_id) != Some(new_sid)
            {
                by_shard
                    .entry(new_sid)
                    .or_insert_with(|| (new_eps.clone(), true, Vec::new()))
                    .2
                    .push(sp_json.clone());
            }
            if let Some(shard) = ring.route(&key) {
                let entry = by_shard
                    .entry(shard.shard_id)
                    .or_insert_with(|| (shard.endpoints.clone(), false, Vec::new()));
                entry.2.push(sp_json);
            }
        }
    }

    type ShardWriteJob = (u32, Vec<String>, bool, usize, Vec<u8>);
    let shard_jobs: Vec<ShardWriteJob> = by_shard
        .into_iter()
        .map(|(sid, (eps, is_dual, items))| {
            let cnt = items.len();
            let payload = JsonValue::Array(items).to_canonical_string().into_bytes();
            (sid, eps, is_dual, cnt, payload)
        })
        .collect();

    type ShardWriteOutcome = (u32, bool, usize, Result<(u16, Vec<u8>)>);
    let outcomes: Vec<ShardWriteOutcome> = thread::scope(|scope| {
        let handles: Vec<_> = shard_jobs
            .iter()
            .map(|(sid, eps, is_dual, cnt, payload)| {
                let sid = *sid;
                let is_dual = *is_dual;
                let cnt = *cnt;
                scope.spawn(move || {
                    let sh_hdrs = derive_shard_headers(fwd_hdrs, sid);
                    let path = if is_dual {
                        "/api/v1/spans/batch?dedup_span_id=1"
                    } else {
                        "/api/v1/spans/batch"
                    };
                    let res = send_with_safe_failover(
                        state,
                        eps,
                        "POST",
                        path,
                        payload,
                        &sh_hdrs,
                        false,
                        state.max_fanin_bytes,
                    );
                    (sid, is_dual, cnt, res)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join().unwrap_or_else(|_| {
                    (
                        0,
                        false,
                        0,
                        Err(DbError::Http("otlp shard worker panicked".into())),
                    )
                })
            })
            .collect()
    });

    let mut accepted = 0usize;
    let mut rejected = 0usize;
    let mut errors = Vec::new();
    for (sid, is_dual, cnt, res) in outcomes {
        match res {
            Ok((code, _)) if (200..300).contains(&code) => {
                if !is_dual {
                    accepted += cnt;
                    state
                        .routed_writes
                        .fetch_add(cnt as u64, Ordering::Relaxed);
                }
            }
            Ok((code, b)) => {
                if !is_dual {
                    rejected += cnt;
                }
                errors.push(format!("shard {sid} HTTP {code}: {}", String::from_utf8_lossy(&b)));
            }
            Err(e) => {
                if !is_dual {
                    rejected += cnt;
                }
                errors.push(format!("shard {sid}: {e}"));
            }
        }
    }

    if rejected == 0 {
        HttpResponse::json(
            200,
            format!(r#"{{"accepted_spans":{accepted},"partialSuccess":{{}}}}"#),
        )
    } else {
        let mut ps = BTreeMap::new();
        ps.insert("rejectedSpans".into(), JsonValue::Int(rejected as i64));
        ps.insert("errorMessage".into(), JsonValue::String(errors.join("; ")));
        let mut out = BTreeMap::new();
        out.insert("accepted_spans".into(), JsonValue::Int(accepted as i64));
        out.insert("partialSuccess".into(), JsonValue::Object(ps));
        // Per OTLP/HTTP spec: partial success returns HTTP 200 with rejectedSpans when >0 succeeded, 502 if all failed!
        let status = if accepted > 0 { 200 } else { 502 };
        HttpResponse::json(status, JsonValue::Object(out).to_canonical_string())
    }
}

fn parse_query_param(query: &str, key: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=')
            && k == key
        {
            return Some(v.to_string());
        }
    }
    None
}

fn url_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3])
                    && let Ok(val) = u8::from_str_radix(hex_str, 16)
                {
                    out.push(val);
                    i += 3;
                    continue;
                }
                out.push(b'%');
                i += 1;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// AST-based cross-shard safety check (replaces all fragile substring heuristics!).
/// Allows associative `COUNT`/`SUM`/`MIN`/`MAX`, Dremel-rewritten `AVG`/`COUNT_IF`/`SUM_IF`/`AVG_IF`,
/// `COUNT(DISTINCT)`/`UNIQ` (via `HllSketch`), `P25..P99`/`MEDIAN`/`QUANTILE` (via `DdSketch`),
/// post-aggregate arithmetic (`error_rate`), and post-reduce `HAVING`; rejects cross-shard `JOIN`/`WINDOW`/`SUBQUERY`/`DISTINCT`.
fn expr_has_unmergeable_agg(e: &crate::query::ast::Expr) -> bool {
    use crate::query::ast::Expr;
    match e {
        Expr::Window { .. }
        | Expr::InSubquery { .. }
        | Expr::NotInSubquery { .. }
        | Expr::Exists(_) => true,
        Expr::CountDistinct(inner) => expr_has_unmergeable_agg(inner) || expr_contains_any_agg(inner),
        Expr::Function { name, args } => {
            matches!(
                name.as_str(),
                "STDDEV"
                    | "VAR"
                    | "VARIANCE"
                    | "GROUP_ARRAY"
                    | "ARRAY_AGG"
                    | "STRING_AGG"
                    | "TOP_K"
                    | "TOPK"
                    | "ARG_MAX"
                    | "ARG_MIN"
                    | "ARGMAX"
                    | "ARGMIN"
                    | "PASS_AT_K"
                    | "PASS_POW_K"
            ) || args.iter().any(expr_has_unmergeable_agg)
        }
        Expr::Binary { left, right, .. } => {
            expr_has_unmergeable_agg(left) || expr_has_unmergeable_agg(right)
        }
        Expr::UnaryNeg(x) | Expr::Not(x) | Expr::Cast { expr: x, .. } | Expr::IsNull { expr: x, .. } => {
            expr_has_unmergeable_agg(x)
        }
        Expr::Between { expr, low, high, .. } => {
            expr_has_unmergeable_agg(expr)
                || expr_has_unmergeable_agg(low)
                || expr_has_unmergeable_agg(high)
        }
        Expr::Case { branches, else_expr } => {
            branches
                .iter()
                .any(|(c, v)| expr_has_unmergeable_agg(c) || expr_has_unmergeable_agg(v))
                || else_expr.as_deref().is_some_and(expr_has_unmergeable_agg)
        }
        _ => false,
    }
}

fn having_expr_supported(e: &crate::query::ast::Expr) -> bool {
    use crate::query::ast::{BinOp, Expr};
    match e {
        Expr::Literal(_) | Expr::Column(_) => true,
        Expr::CountDistinct(inner) => !expr_contains_any_agg(inner) && format_expr_sql(inner).is_some(),
        Expr::Function { name, args } => {
            matches!(
                name.as_str(),
                "COUNT"
                    | "SUM"
                    | "MIN"
                    | "MAX"
                    | "AVG"
                    | "COUNT_IF"
                    | "COUNTIF"
                    | "SUM_IF"
                    | "SUMIF"
                    | "AVG_IF"
                    | "AVGIF"
                    | "UNIQ"
                    | "UNIQEXACT"
                    | "P25"
                    | "P50"
                    | "P75"
                    | "P90"
                    | "P95"
                    | "P99"
                    | "MEDIAN"
                    | "QUANTILE"
                    | "QUANTILEEXACT"
            ) && args.iter().all(|a| !expr_contains_any_agg(a) && format_expr_sql(a).is_some())
        }
        Expr::Binary { left, op, right } => {
            matches!(
                op,
                BinOp::Eq
                    | BinOp::Neq
                    | BinOp::Lt
                    | BinOp::Le
                    | BinOp::Gt
                    | BinOp::Ge
                    | BinOp::And
                    | BinOp::Or
                    | BinOp::Add
                    | BinOp::Sub
                    | BinOp::Mul
                    | BinOp::Div
            ) && having_expr_supported(left)
                && having_expr_supported(right)
        }
        Expr::Not(x) | Expr::UnaryNeg(x) | Expr::IsNull { expr: x, .. } => having_expr_supported(x),
        _ => false,
    }
}

/// Returns true if `e` contains ANY aggregate function (even associative ones like COUNT/SUM/MIN/MAX).
fn expr_contains_any_agg(e: &crate::query::ast::Expr) -> bool {
    use crate::query::ast::Expr;
    match e {
        Expr::CountDistinct(_) | Expr::Window { .. } => true,
        Expr::Function { name, args } => {
            matches!(
                name.as_str(),
                "COUNT"
                    | "SUM"
                    | "MIN"
                    | "MAX"
                    | "AVG"
                    | "COUNT_IF"
                    | "COUNTIF"
                    | "SUM_IF"
                    | "SUMIF"
                    | "AVG_IF"
                    | "AVGIF"
                    | "UNIQ"
                    | "UNIQEXACT"
                    | "HLL_SKETCH"
                    | "DDSKETCH"
                    | "PERCENTILE"
                    | "QUANTILE"
                    | "QUANTILEEXACT"
                    | "P25"
                    | "P50"
                    | "P75"
                    | "P90"
                    | "P95"
                    | "P99"
                    | "MEDIAN"
                    | "STDDEV"
                    | "VAR"
                    | "VARIANCE"
                    | "GROUP_ARRAY"
                    | "ARRAY_AGG"
                    | "STRING_AGG"
                    | "TOP_K"
                    | "TOPK"
                    | "ARG_MAX"
                    | "ARG_MIN"
                    | "ARGMAX"
                    | "ARGMIN"
                    | "PASS_AT_K"
                    | "PASS_POW_K"
            ) || args.iter().any(expr_contains_any_agg)
        }
        Expr::Binary { left, right, .. } => {
            expr_contains_any_agg(left) || expr_contains_any_agg(right)
        }
        Expr::UnaryNeg(x)
        | Expr::Not(x)
        | Expr::Cast { expr: x, .. }
        | Expr::IsNull { expr: x, .. } => expr_contains_any_agg(x),
        Expr::Between {
            expr, low, high, ..
        } => expr_contains_any_agg(expr) || expr_contains_any_agg(low) || expr_contains_any_agg(high),
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .any(|(c, v)| expr_contains_any_agg(c) || expr_contains_any_agg(v))
                || else_expr.as_deref().is_some_and(expr_contains_any_agg)
        }
        _ => false,
    }
}

fn projection_output_name(p: &crate::query::ast::SelectItem) -> Option<String> {
    use crate::query::ast::{Expr, SelectItem};
    match p {
        SelectItem::Wildcard => None,
        SelectItem::Expr { alias: Some(a), .. } => Some(a.clone()),
        SelectItem::Expr {
            expr: Expr::Column(c),
            alias: None,
        } => Some(c.clone()),
        SelectItem::Expr { expr, alias: None } => format_expr_sql(expr),
    }
}

fn select_has_unmergeable_cross_shard_ops(sel: &crate::query::ast::SelectStmt) -> bool {
    if !sel.joins.is_empty()
        || !sel.ctes.is_empty()
        || sel.distinct
        || sel.with_rollup
        || matches!(sel.from, crate::query::ast::TableRef::Subquery(_))
    {
        return true;
    }
    if let Some(ref hav) = sel.having
        && !having_expr_supported(hav)
    {
        return true;
    }
    if sel
        .where_clause
        .as_ref()
        .is_some_and(expr_has_unmergeable_agg)
    {
        return true;
    }
    let has_star = sel
        .projections
        .iter()
        .any(|p| matches!(p, crate::query::ast::SelectItem::Wildcard));
    let mut projected_names: Vec<String> = Vec::new();
    for p in &sel.projections {
        if let Some(n) = projection_output_name(p) {
            projected_names.push(n);
        }
        if let crate::query::ast::SelectItem::Expr { expr, .. } = p {
            if expr_has_unmergeable_agg(expr) {
                return true;
            }
            if expr_contains_any_agg(expr) && !dremel_expr_supported(expr) {
                return true;
            }
        }
    }
    if !has_star && !sel.order_by.is_empty() {
        for ob in &sel.order_by {
            if let Some(crate::query::ast::Expr::Literal(crate::query::ast::Literal::Int(ord))) =
                &ob.expr
                && *ord >= 1
                && (*ord as usize) <= sel.projections.len()
            {
                continue;
            }
            if !projected_names
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&ob.column))
            {
                return true;
            }
        }
    }
    false
}

fn dremel_expr_supported(e: &crate::query::ast::Expr) -> bool {
    use crate::query::ast::{BinOp, Expr};
    match e {
        Expr::Literal(_) | Expr::Column(_) | Expr::JsonExtract { .. } => true,
        Expr::CountDistinct(inner) => {
            !expr_contains_any_agg(inner) && format_expr_sql(inner).is_some()
        }
        Expr::Function { name, args } => {
            if matches!(
                name.as_str(),
                "COUNT"
                    | "SUM"
                    | "MIN"
                    | "MAX"
                    | "AVG"
                    | "COUNT_IF"
                    | "COUNTIF"
                    | "SUM_IF"
                    | "SUMIF"
                    | "AVG_IF"
                    | "AVGIF"
                    | "UNIQ"
                    | "UNIQEXACT"
                    | "P25"
                    | "P50"
                    | "P75"
                    | "P90"
                    | "P95"
                    | "P99"
                    | "MEDIAN"
                    | "QUANTILE"
                    | "QUANTILEEXACT"
            ) {
                args.iter()
                    .all(|a| !expr_contains_any_agg(a) && format_expr_sql(a).is_some())
            } else {
                !expr_contains_any_agg(e) && format_expr_sql(e).is_some()
            }
        }
        Expr::Binary { left, op, right } => {
            matches!(
                op,
                BinOp::Add
                    | BinOp::Sub
                    | BinOp::Mul
                    | BinOp::Div
                    | BinOp::Eq
                    | BinOp::Neq
                    | BinOp::Lt
                    | BinOp::Le
                    | BinOp::Gt
                    | BinOp::Ge
                    | BinOp::And
                    | BinOp::Or
            ) && dremel_expr_supported(left)
                && dremel_expr_supported(right)
        }
        Expr::UnaryNeg(x) | Expr::Not(x) | Expr::IsNull { expr: x, .. } => {
            dremel_expr_supported(x)
        }
        _ => false,
    }
}

/// Strip top-level trailing `LIMIT ...` and/or `OFFSET ...` clauses (ignoring quoted literals and
/// nested parentheses) so individual shards never truncate partial GROUP BY/ORDER BY results before
/// the coordinator performs the global merge!
fn strip_trailing_limit_offset(sql: &str) -> String {
    let trimmed = sql.trim().trim_end_matches(';');
    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut depth = 0usize;
    let mut cut_at: Option<usize> = None;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                let prev_ws = i == 0 || bytes[i - 1].is_ascii_whitespace();
                if prev_ws {
                    let rem = &trimmed[i..];
                    if (rem.len() >= 6
                        && rem[..5].eq_ignore_ascii_case("LIMIT")
                        && rem.as_bytes()[5].is_ascii_whitespace())
                        || (rem.len() >= 7
                            && rem[..6].eq_ignore_ascii_case("OFFSET")
                            && rem.as_bytes()[6].is_ascii_whitespace())
                    {
                        cut_at = Some(i);
                        break;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    match cut_at {
        Some(pos) => trimmed[..pos].trim_end().to_string(),
        None => trimmed.to_string(),
    }
}

// ── BigQuery / Dremel Multi-Level Distributed MapReduce Engine V2 ──────────────────────────────
// Supports associative COUNT/SUM/MIN/MAX/COUNT_IF/SUM_IF, two-phase AVG/AVG_IF,
// HyperLogLog++ COUNT(DISTINCT)/UNIQ, DdSketch P25..P99/MEDIAN/QUANTILE, post-aggregate
// arithmetic expressions (e.g. `COUNT_IF(status='ERROR') * 100.0 / COUNT(*)`), and HAVING!

#[derive(Clone, Copy)]
enum DremelAggKind {
    GroupKey,
    Count,
    Sum,
    Min,
    Max,
    Hll,
    DdSketch,
}

enum DremelAcc {
    Cell(JsonValue),
    Hll(HllSketch),
    Dd(DdSketch),
}

impl DremelAcc {
    fn from_cell(kind: DremelAggKind, v: JsonValue) -> Self {
        match kind {
            DremelAggKind::Hll => {
                let sk = v
                    .as_str()
                    .and_then(|s| HllSketch::from_wire_b64(s).ok())
                    .unwrap_or_default();
                DremelAcc::Hll(sk)
            }
            DremelAggKind::DdSketch => {
                let sk = v
                    .as_str()
                    .and_then(|s| DdSketch::from_wire_b64(s).ok())
                    .unwrap_or_else(|| DdSketch::new(0.01));
                DremelAcc::Dd(sk)
            }
            _ => DremelAcc::Cell(v),
        }
    }

    fn as_cell(&self) -> &JsonValue {
        match self {
            DremelAcc::Cell(v) => v,
            _ => &JsonValue::Null,
        }
    }

    fn into_json(self) -> JsonValue {
        match self {
            DremelAcc::Cell(v) => v,
            DremelAcc::Hll(h) => JsonValue::String(h.to_wire_b64()),
            DremelAcc::Dd(d) => JsonValue::String(d.to_wire_b64()),
        }
    }
}

#[derive(Clone)]
enum FinalColSpec {
    Direct {
        name: String,
        map_idx: usize,
    },
    Avg {
        name: String,
        sum_idx: usize,
        cnt_idx: usize,
    },
    HllCount {
        name: String,
        map_idx: usize,
    },
    Quantile {
        name: String,
        map_idx: usize,
        q_pct: f64,
    },
    PostExpr {
        name: String,
        expr: crate::query::ast::Expr,
    },
}

impl FinalColSpec {
    fn name(&self) -> &str {
        match self {
            FinalColSpec::Direct { name, .. }
            | FinalColSpec::Avg { name, .. }
            | FinalColSpec::HllCount { name, .. }
            | FinalColSpec::Quantile { name, .. }
            | FinalColSpec::PostExpr { name, .. } => name,
        }
    }
}

struct DremelPlan {
    map_sql: String,
    map_kinds: Vec<DremelAggKind>,
    final_specs: Vec<FinalColSpec>,
    having: Option<crate::query::ast::Expr>,
    /// Lookup from normalized aggregate key (`COUNT(*)`, `AVG(cost_usd)`, `P95(duration_ms)`, `COUNT_DISTINCT(user_id)`) -> spec.
    having_aggs: Vec<(String, FinalColSpec)>,
}

fn format_expr_sql(e: &crate::query::ast::Expr) -> Option<String> {
    use crate::query::ast::{BinOp, Expr, Literal};
    match e {
        Expr::Column(c) => Some(c.clone()),
        Expr::Literal(lit) => Some(match lit {
            Literal::Null => "NULL".into(),
            Literal::Bool(b) => if *b { "TRUE" } else { "FALSE" }.into(),
            Literal::Int(i) => i.to_string(),
            Literal::Float(f) => format!("{f}"),
            Literal::Str(s) => format!("'{}'", s.replace('\'', "''")),
        }),
        Expr::JsonExtract { column, path } => {
            Some(format!("{column}->'{}'", path.replace('\'', "''")))
        }
        Expr::CountDistinct(inner) => Some(format!("COUNT(DISTINCT {})", format_expr_sql(inner)?)),
        Expr::Function { name, args } => {
            let mut parts = Vec::with_capacity(args.len());
            for a in args {
                parts.push(format_expr_sql(a)?);
            }
            Some(format!("{name}({})", parts.join(", ")))
        }
        Expr::UnaryNeg(inner) => Some(format!("-({})", format_expr_sql(inner)?)),
        Expr::Not(inner) => Some(format!("NOT ({})", format_expr_sql(inner)?)),
        Expr::IsNull { expr, negated } => Some(if *negated {
            format!("({} IS NOT NULL)", format_expr_sql(expr)?)
        } else {
            format!("({} IS NULL)", format_expr_sql(expr)?)
        }),
        Expr::Cast { expr, target_type } => {
            Some(format!("CAST({} AS {target_type})", format_expr_sql(expr)?))
        }
        Expr::Binary { left, op, right } => {
            let op_s = match op {
                BinOp::Eq => "=",
                BinOp::Neq => "!=",
                BinOp::Lt => "<",
                BinOp::Le => "<=",
                BinOp::Gt => ">",
                BinOp::Ge => ">=",
                BinOp::And => "AND",
                BinOp::Or => "OR",
                BinOp::Add => "+",
                BinOp::Sub => "-",
                BinOp::Mul => "*",
                BinOp::Div => "/",
                BinOp::Mod => "%",
                BinOp::Concat => "||",
                BinOp::Like => "LIKE",
                BinOp::ILike => "ILIKE",
                BinOp::NotLike => "NOT LIKE",
                BinOp::NotILike => "NOT ILIKE",
                BinOp::Regex => "~",
                BinOp::IRegex => "~*",
                BinOp::NotRegex => "!~",
                BinOp::NotIRegex => "!~*",
            };
            Some(format!(
                "({} {op_s} {})",
                format_expr_sql(left)?,
                format_expr_sql(right)?
            ))
        }
        _ => None,
    }
}

fn normalize_agg_key(name: &str, args: &[crate::query::ast::Expr]) -> Option<String> {
    if args.is_empty() {
        return Some(format!("{}(*)", name.to_ascii_uppercase()));
    }
    let mut parts = Vec::with_capacity(args.len());
    for a in args {
        parts.push(format_expr_sql(a)?.to_ascii_lowercase());
    }
    Some(format!("{}({})", name.to_ascii_uppercase(), parts.join(",")))
}

/// Extract the exact `FROM ... [WHERE ...]` slice of a SQL statement, stopping BEFORE any
/// top-level `GROUP BY`, `HAVING`, `ORDER BY`, `LIMIT`, or `OFFSET` clause so `build_dremel_plan`
/// can rebuild `GROUP BY` with expanded expressions (preventing shifted ordinal bugs!).
fn extract_from_to_where_slice(sql: &str) -> Option<String> {
    let trimmed = sql.trim().trim_end_matches(';');
    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut depth = 0usize;
    let mut from_pos: Option<usize> = None;
    let mut end_pos = trimmed.len();
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                let prev_ws = i == 0 || bytes[i - 1].is_ascii_whitespace();
                if prev_ws {
                    let rem = &trimmed[i..];
                    let kw_match = |kw: &str| {
                        rem.len() > kw.len()
                            && rem[..kw.len()].eq_ignore_ascii_case(kw)
                            && rem.as_bytes()[kw.len()].is_ascii_whitespace()
                    };
                    if from_pos.is_none() && kw_match("FROM") {
                        from_pos = Some(i);
                    } else if from_pos.is_some()
                        && (kw_match("GROUP")
                            || kw_match("HAVING")
                            || kw_match("ORDER")
                            || kw_match("LIMIT")
                            || kw_match("OFFSET"))
                    {
                        end_pos = i;
                        break;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    let start = from_pos?;
    Some(trimmed[start..end_pos].trim_end().to_string())
}

/// Register one leaf aggregate (`COUNT`, `SUM`, `MIN`, `MAX`, `AVG`, `COUNT_IF`, `SUM_IF`,
/// `AVG_IF`, `COUNT(DISTINCT)`, `UNIQ`, `P25..P99`, `MEDIAN`, `QUANTILE`) into the Dremel map SQL!
fn register_dremel_leaf_agg(
    expr: &crate::query::ast::Expr,
    col_name: String,
    alias_opt: Option<&str>,
    map_items: &mut Vec<String>,
    map_kinds: &mut Vec<DremelAggKind>,
    having_aggs: &mut Vec<(String, FinalColSpec)>,
) -> Option<FinalColSpec> {
    use crate::query::ast::{Expr, Literal};
    let seq = map_items.len();
    match expr {
        Expr::CountDistinct(inner) => {
            let arg_sql = format_expr_sql(inner)?;
            let map_idx = map_items.len();
            map_items.push(format!("HLL_SKETCH({arg_sql}) AS __tdb_hll_{seq}"));
            map_kinds.push(DremelAggKind::Hll);
            let spec = FinalColSpec::HllCount {
                name: col_name,
                map_idx,
            };
            let key = format!("COUNT_DISTINCT({})", arg_sql.to_ascii_lowercase());
            if !having_aggs.iter().any(|(k, _)| k == &key) {
                having_aggs.push((key, spec.clone()));
            }
            Some(spec)
        }
        Expr::Function { name, args } => match name.as_str() {
            "UNIQ" | "UNIQEXACT" => {
                let arg_sql = format_expr_sql(args.first()?)?;
                let map_idx = map_items.len();
                map_items.push(format!("HLL_SKETCH({arg_sql}) AS __tdb_hll_{seq}"));
                map_kinds.push(DremelAggKind::Hll);
                let spec = FinalColSpec::HllCount {
                    name: col_name,
                    map_idx,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "P25" | "P50" | "P75" | "P90" | "P95" | "P99" | "MEDIAN" => {
                let arg_sql = format_expr_sql(args.first()?)?;
                let q_pct = match name.as_str() {
                    "P25" => 25.0,
                    "P50" | "MEDIAN" => 50.0,
                    "P75" => 75.0,
                    "P90" => 90.0,
                    "P95" => 95.0,
                    _ => 99.0,
                };
                let map_idx = map_items.len();
                map_items.push(format!("DDSKETCH({arg_sql}) AS __tdb_dds_{seq}"));
                map_kinds.push(DremelAggKind::DdSketch);
                let spec = FinalColSpec::Quantile {
                    name: col_name,
                    map_idx,
                    q_pct,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "QUANTILE" | "QUANTILEEXACT" if args.len() >= 2 => {
                let q_raw = match &args[0] {
                    Expr::Literal(Literal::Float(f)) => *f,
                    Expr::Literal(Literal::Int(i)) => *i as f64,
                    _ => return None,
                };
                let q_pct = if q_raw <= 1.0 { q_raw * 100.0 } else { q_raw };
                let arg_sql = format_expr_sql(&args[1])?;
                let map_idx = map_items.len();
                map_items.push(format!("DDSKETCH({arg_sql}) AS __tdb_dds_{seq}"));
                map_kinds.push(DremelAggKind::DdSketch);
                let spec = FinalColSpec::Quantile {
                    name: col_name,
                    map_idx,
                    q_pct,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "AVG" => {
                let arg_sql = format_expr_sql(args.first()?)?;
                let sum_idx = map_items.len();
                map_items.push(format!("SUM({arg_sql}) AS __tdb_avg_sum_{seq}"));
                map_kinds.push(DremelAggKind::Sum);
                let cnt_idx = map_items.len();
                map_items.push(format!("COUNT({arg_sql}) AS __tdb_avg_cnt_{seq}"));
                map_kinds.push(DremelAggKind::Count);
                let spec = FinalColSpec::Avg {
                    name: col_name,
                    sum_idx,
                    cnt_idx,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "AVG_IF" | "AVGIF" if args.len() >= 2 => {
                let val_sql = format_expr_sql(&args[0])?;
                let cond_sql = format_expr_sql(&args[1])?;
                let sum_idx = map_items.len();
                map_items.push(format!(
                    "SUM_IF({val_sql}, {cond_sql}) AS __tdb_aif_sum_{seq}"
                ));
                map_kinds.push(DremelAggKind::Sum);
                let cnt_idx = map_items.len();
                map_items.push(format!(
                    "COUNT_IF(({cond_sql}) AND ({val_sql} IS NOT NULL)) AS __tdb_aif_cnt_{seq}"
                ));
                map_kinds.push(DremelAggKind::Count);
                let spec = FinalColSpec::Avg {
                    name: col_name,
                    sum_idx,
                    cnt_idx,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "COUNT" | "SUM" | "MIN" | "MAX" | "COUNT_IF" | "COUNTIF" | "SUM_IF" | "SUMIF" => {
                let expr_sql = format_expr_sql(expr)?;
                let map_idx = map_items.len();
                if let Some(al) = alias_opt {
                    map_items.push(format!("{expr_sql} AS {al}"));
                } else {
                    map_items.push(format!("{expr_sql} AS __tdb_agg_{seq}"));
                }
                let kind = match name.as_str() {
                    "COUNT" | "COUNT_IF" | "COUNTIF" => DremelAggKind::Count,
                    "SUM" | "SUM_IF" | "SUMIF" => DremelAggKind::Sum,
                    "MIN" => DremelAggKind::Min,
                    _ => DremelAggKind::Max,
                };
                map_kinds.push(kind);
                let spec = FinalColSpec::Direct {
                    name: col_name,
                    map_idx,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            _ => None,
        },
        _ => None,
    }
}

fn collect_dremel_expr_leaves(
    e: &crate::query::ast::Expr,
    map_items: &mut Vec<String>,
    map_kinds: &mut Vec<DremelAggKind>,
    having_aggs: &mut Vec<(String, FinalColSpec)>,
) -> Option<()> {
    use crate::query::ast::Expr;
    match e {
        Expr::CountDistinct(inner) => {
            let key = format!(
                "COUNT_DISTINCT({})",
                format_expr_sql(inner)?.to_ascii_lowercase()
            );
            if !having_aggs.iter().any(|(k, _)| k == &key) {
                register_dremel_leaf_agg(e, key, None, map_items, map_kinds, having_aggs)?;
            }
            Some(())
        }
        Expr::Function { name, args }
            if matches!(
                name.as_str(),
                "COUNT"
                    | "SUM"
                    | "MIN"
                    | "MAX"
                    | "AVG"
                    | "COUNT_IF"
                    | "COUNTIF"
                    | "SUM_IF"
                    | "SUMIF"
                    | "AVG_IF"
                    | "AVGIF"
                    | "UNIQ"
                    | "UNIQEXACT"
                    | "P25"
                    | "P50"
                    | "P75"
                    | "P90"
                    | "P95"
                    | "P99"
                    | "MEDIAN"
                    | "QUANTILE"
                    | "QUANTILEEXACT"
            ) =>
        {
            let key = normalize_agg_key(name, args)?;
            if !having_aggs.iter().any(|(k, _)| k == &key) {
                register_dremel_leaf_agg(e, key, None, map_items, map_kinds, having_aggs)?;
            }
            Some(())
        }
        Expr::Binary { left, right, .. } => {
            collect_dremel_expr_leaves(left, map_items, map_kinds, having_aggs)?;
            collect_dremel_expr_leaves(right, map_items, map_kinds, having_aggs)
        }
        Expr::Not(x) | Expr::UnaryNeg(x) | Expr::IsNull { expr: x, .. } => {
            collect_dremel_expr_leaves(x, map_items, map_kinds, having_aggs)
        }
        _ => Some(()),
    }
}

fn build_dremel_plan(sql_text: &str, sel: &crate::query::ast::SelectStmt) -> Option<DremelPlan> {
    use crate::query::ast::{Expr, SelectItem};
    let needs_dremel = sel.having.is_some()
        || sel.projections.iter().any(|p| match p {
            SelectItem::Expr { expr, .. } => match expr {
                Expr::CountDistinct(_) => true,
                Expr::Function { name, .. } => matches!(
                    name.as_str(),
                    "AVG"
                        | "COUNT_IF"
                        | "COUNTIF"
                        | "SUM_IF"
                        | "SUMIF"
                        | "AVG_IF"
                        | "AVGIF"
                        | "UNIQ"
                        | "UNIQEXACT"
                        | "P25"
                        | "P50"
                        | "P75"
                        | "P90"
                        | "P95"
                        | "P99"
                        | "MEDIAN"
                        | "QUANTILE"
                        | "QUANTILEEXACT"
                ),
                other => expr_contains_any_agg(other),
            },
            _ => false,
        });
    if !needs_dremel {
        return None;
    }
    let from_where_slice = extract_from_to_where_slice(sql_text)?;
    let mut map_items: Vec<String> = Vec::new();
    let mut map_kinds: Vec<DremelAggKind> = Vec::new();
    let mut final_specs: Vec<FinalColSpec> = Vec::new();
    let mut having_aggs: Vec<(String, FinalColSpec)> = Vec::new();
    let mut projected_gb_sqls: Vec<String> = Vec::new();

    for proj in &sel.projections {
        let SelectItem::Expr { expr, alias } = proj else {
            return None;
        };
        let col_name = alias
            .clone()
            .or_else(|| format_expr_sql(expr))
            .unwrap_or_else(|| "expr".into());
        if let Some(spec) = register_dremel_leaf_agg(
            expr,
            col_name.clone(),
            alias.as_deref(),
            &mut map_items,
            &mut map_kinds,
            &mut having_aggs,
        ) {
            final_specs.push(spec);
        } else if expr_contains_any_agg(expr) {
            // Post-aggregate expression (e.g. `COUNT_IF(status='ERROR') * 100.0 / COUNT(*) AS error_rate`)
            collect_dremel_expr_leaves(expr, &mut map_items, &mut map_kinds, &mut having_aggs)?;
            final_specs.push(FinalColSpec::PostExpr {
                name: col_name,
                expr: expr.clone(),
            });
        } else {
            let expr_sql = format_expr_sql(expr)?;
            let map_idx = map_items.len();
            if let Some(al) = alias {
                map_items.push(format!("{expr_sql} AS {al}"));
            } else {
                map_items.push(expr_sql.clone());
            }
            projected_gb_sqls.push(expr_sql.to_ascii_lowercase());
            map_kinds.push(DremelAggKind::GroupKey);
            final_specs.push(FinalColSpec::Direct {
                name: col_name,
                map_idx,
            });
        }
    }

    // Expand `GROUP BY` ordinals & aliases to their actual SQL expressions so expanded Dremel
    // map columns (e.g. `AVG -> SUM, COUNT`) NEVER shift ordinal indices!
    let mut gb_sql_items: Vec<String> = Vec::new();
    let raw_gb_exprs: Vec<Expr> = if !sel.group_by_exprs.is_empty() {
        sel.group_by_exprs.clone()
    } else {
        sel.group_by
            .iter()
            .map(|g| Expr::Column(g.clone()))
            .collect()
    };
    for ge in &raw_gb_exprs {
        let resolved: Expr = match ge {
            Expr::Literal(crate::query::ast::Literal::Int(ord)) if *ord >= 1 => {
                match sel.projections.get((*ord - 1) as usize) {
                    Some(SelectItem::Expr { expr, .. }) if !expr_contains_any_agg(expr) => {
                        expr.clone()
                    }
                    _ => return None,
                }
            }
            Expr::Column(name) => {
                let mut found = None;
                for p in &sel.projections {
                    if let SelectItem::Expr {
                        expr,
                        alias: Some(al),
                    } = p
                        && al.eq_ignore_ascii_case(name)
                    {
                        if expr_contains_any_agg(expr) {
                            return None;
                        }
                        found = Some(expr.clone());
                        break;
                    }
                }
                found.unwrap_or_else(|| ge.clone())
            }
            other => other.clone(),
        };
        let gb_sql = format_expr_sql(&resolved)?;
        let gb_low = gb_sql.to_ascii_lowercase();
        if !projected_gb_sqls.contains(&gb_low) {
            let seq = map_items.len();
            map_items.push(format!("{gb_sql} AS __tdb_gb_{seq}"));
            map_kinds.push(DremelAggKind::GroupKey);
            projected_gb_sqls.push(gb_low);
        }
        gb_sql_items.push(gb_sql);
    }

    if let Some(ref hav) = sel.having {
        collect_dremel_expr_leaves(hav, &mut map_items, &mut map_kinds, &mut having_aggs)?;
    }

    let gb_clause = if gb_sql_items.is_empty() {
        String::new()
    } else {
        format!(" GROUP BY {}", gb_sql_items.join(", "))
    };
    let map_sql = format!("SELECT {} {from_where_slice}{gb_clause}", map_items.join(", "));
    Some(DremelPlan {
        map_sql,
        map_kinds,
        final_specs,
        having: sel.having.clone(),
        having_aggs,
    })
}

fn reduce_map_rows(
    columns: &[String],
    merged_rows: &[JsonValue],
    col_kinds: &[DremelAggKind],
) -> BTreeMap<Vec<String>, Vec<DremelAcc>> {
    let mut groups: BTreeMap<Vec<String>, Vec<DremelAcc>> = BTreeMap::new();
    for row in merged_rows {
        let mut gkey = Vec::new();
        for (ci, k) in col_kinds.iter().enumerate() {
            if matches!(k, DremelAggKind::GroupKey) {
                let s = row_cell(row, ci, &columns[ci])
                    .map(|v| v.to_canonical_string())
                    .unwrap_or_default();
                gkey.push(s);
            }
        }
        if let Some(acc) = groups.get_mut(&gkey) {
            for (ci, k) in col_kinds.iter().enumerate() {
                let incoming = row_cell(row, ci, &columns[ci])
                    .cloned()
                    .unwrap_or(JsonValue::Null);
                match k {
                    DremelAggKind::GroupKey => {}
                    DremelAggKind::Count => {
                        let a = acc[ci].as_cell().as_i64().unwrap_or(0);
                        let b = incoming.as_i64().unwrap_or(0);
                        acc[ci] = DremelAcc::Cell(JsonValue::Int(a + b));
                    }
                    DremelAggKind::Sum => {
                        if matches!(incoming, JsonValue::Null) {
                            continue;
                        }
                        if matches!(acc[ci].as_cell(), JsonValue::Null) {
                            acc[ci] = DremelAcc::Cell(incoming);
                        } else {
                            let a = acc[ci].as_cell().as_f64().unwrap_or(0.0);
                            let b = incoming.as_f64().unwrap_or(0.0);
                            acc[ci] = DremelAcc::Cell(JsonValue::Float(a + b));
                        }
                    }
                    DremelAggKind::Min => {
                        if matches!(acc[ci].as_cell(), JsonValue::Null) {
                            acc[ci] = DremelAcc::Cell(incoming);
                        } else if !matches!(incoming, JsonValue::Null) {
                            match (acc[ci].as_cell(), &incoming) {
                                (JsonValue::Int(a), JsonValue::Int(b)) => {
                                    acc[ci] = DremelAcc::Cell(JsonValue::Int((*a).min(*b)));
                                }
                                (JsonValue::String(a), JsonValue::String(b)) => {
                                    if b < a {
                                        acc[ci] = DremelAcc::Cell(JsonValue::String(b.clone()));
                                    }
                                }
                                (JsonValue::Bool(a), JsonValue::Bool(b)) => {
                                    acc[ci] = DremelAcc::Cell(JsonValue::Bool(*a && *b));
                                }
                                _ => {
                                    if let (Some(a), Some(b)) =
                                        (acc[ci].as_cell().as_f64(), incoming.as_f64())
                                    {
                                        acc[ci] = DremelAcc::Cell(JsonValue::Float(a.min(b)));
                                    }
                                }
                            }
                        }
                    }
                    DremelAggKind::Max => {
                        if matches!(acc[ci].as_cell(), JsonValue::Null) {
                            acc[ci] = DremelAcc::Cell(incoming);
                        } else if !matches!(incoming, JsonValue::Null) {
                            match (acc[ci].as_cell(), &incoming) {
                                (JsonValue::Int(a), JsonValue::Int(b)) => {
                                    acc[ci] = DremelAcc::Cell(JsonValue::Int((*a).max(*b)));
                                }
                                (JsonValue::String(a), JsonValue::String(b)) => {
                                    if b > a {
                                        acc[ci] = DremelAcc::Cell(JsonValue::String(b.clone()));
                                    }
                                }
                                (JsonValue::Bool(a), JsonValue::Bool(b)) => {
                                    acc[ci] = DremelAcc::Cell(JsonValue::Bool(*a || *b));
                                }
                                _ => {
                                    if let (Some(a), Some(b)) =
                                        (acc[ci].as_cell().as_f64(), incoming.as_f64())
                                    {
                                        acc[ci] = DremelAcc::Cell(JsonValue::Float(a.max(b)));
                                    }
                                }
                            }
                        }
                    }
                    DremelAggKind::Hll => {
                        if let DremelAcc::Hll(ref mut dst) = acc[ci]
                            && let Some(s) = incoming.as_str()
                            && let Ok(src) = HllSketch::from_wire_b64(s)
                        {
                            dst.merge(&src);
                        }
                    }
                    DremelAggKind::DdSketch => {
                        if let DremelAcc::Dd(ref mut dst) = acc[ci]
                            && let Some(s) = incoming.as_str()
                            && let Ok(src) = DdSketch::from_wire_b64(s)
                        {
                            dst.merge(&src);
                        }
                    }
                }
            }
        } else {
            let seed: Vec<DremelAcc> = columns
                .iter()
                .enumerate()
                .map(|(ci, cname)| {
                    let v = row_cell(row, ci, cname).cloned().unwrap_or(JsonValue::Null);
                    DremelAcc::from_cell(col_kinds[ci], v)
                })
                .collect();
            groups.insert(gkey, seed);
        }
    }
    groups
}

fn eval_final_spec_guarded(
    spec_idx: Option<usize>,
    spec: &FinalColSpec,
    acc: &[DremelAcc],
    plan: &DremelPlan,
    active_specs: &mut std::collections::HashSet<usize>,
    depth: usize,
) -> JsonValue {
    if depth > 64 {
        return JsonValue::Null;
    }
    if let Some(idx) = spec_idx
        && !active_specs.insert(idx)
    {
        return JsonValue::Null;
    }
    let out = match spec {
        FinalColSpec::Direct { map_idx, .. } => acc
            .get(*map_idx)
            .map(|a| a.as_cell().clone())
            .unwrap_or(JsonValue::Null),
        FinalColSpec::Avg {
            sum_idx, cnt_idx, ..
        } => {
            let cnt = acc
                .get(*cnt_idx)
                .and_then(|a| a.as_cell().as_i64())
                .unwrap_or(0);
            if cnt <= 0 {
                JsonValue::Null
            } else {
                let sum = acc
                    .get(*sum_idx)
                    .and_then(|a| a.as_cell().as_f64())
                    .unwrap_or(0.0);
                JsonValue::Float(sum / (cnt as f64))
            }
        }
        FinalColSpec::HllCount { map_idx, .. } => match acc.get(*map_idx) {
            Some(DremelAcc::Hll(h)) => JsonValue::Int(h.estimate() as i64),
            _ => JsonValue::Int(0),
        },
        FinalColSpec::Quantile { map_idx, q_pct, .. } => match acc.get(*map_idx) {
            Some(DremelAcc::Dd(d)) if !d.is_empty() => {
                JsonValue::Float(d.quantile((*q_pct / 100.0).clamp(0.0, 1.0)))
            }
            _ => JsonValue::Null,
        },
        FinalColSpec::PostExpr { expr, .. } => {
            eval_having_val_guarded(expr, acc, plan, active_specs, depth + 1)
        }
    };
    if let Some(idx) = spec_idx {
        active_specs.remove(&idx);
    }
    out
}

fn eval_having_val_guarded(
    e: &crate::query::ast::Expr,
    acc: &[DremelAcc],
    plan: &DremelPlan,
    active_specs: &mut std::collections::HashSet<usize>,
    depth: usize,
) -> JsonValue {
    use crate::query::ast::{BinOp, Expr, Literal};
    if depth > 64 {
        return JsonValue::Null;
    }
    match e {
        Expr::Literal(lit) => match lit {
            Literal::Null => JsonValue::Null,
            Literal::Bool(b) => JsonValue::Bool(*b),
            Literal::Int(i) => JsonValue::Int(*i),
            Literal::Float(f) => JsonValue::Float(*f),
            Literal::Str(s) => JsonValue::String(s.clone()),
        },
        Expr::Column(c) => plan
            .final_specs
            .iter()
            .enumerate()
            .find(|(_, sp)| sp.name().eq_ignore_ascii_case(c))
            .map(|(idx, sp)| {
                eval_final_spec_guarded(Some(idx), sp, acc, plan, active_specs, depth + 1)
            })
            .unwrap_or(JsonValue::Null),
        Expr::CountDistinct(inner) => format_expr_sql(inner)
            .and_then(|s| {
                let key = format!("COUNT_DISTINCT({})", s.to_ascii_lowercase());
                plan.having_aggs
                    .iter()
                    .find(|(k, _)| k == &key)
                    .map(|(_, sp)| {
                        eval_final_spec_guarded(None, sp, acc, plan, active_specs, depth + 1)
                    })
            })
            .unwrap_or(JsonValue::Null),
        Expr::Function { name, args } => normalize_agg_key(name, args)
            .and_then(|key| {
                plan.having_aggs
                    .iter()
                    .find(|(k, _)| k == &key)
                    .map(|(_, sp)| {
                        eval_final_spec_guarded(None, sp, acc, plan, active_specs, depth + 1)
                    })
            })
            .unwrap_or(JsonValue::Null),
        Expr::UnaryNeg(x) => match eval_having_val_guarded(x, acc, plan, active_specs, depth + 1) {
            JsonValue::Int(i) => JsonValue::Int(-i),
            JsonValue::Float(f) => JsonValue::Float(-f),
            _ => JsonValue::Null,
        },
        Expr::Not(x) => match eval_having_val_guarded(x, acc, plan, active_specs, depth + 1) {
            JsonValue::Bool(b) => JsonValue::Bool(!b),
            _ => JsonValue::Null,
        },
        Expr::IsNull { expr, negated } => {
            let is_n = matches!(
                eval_having_val_guarded(expr, acc, plan, active_specs, depth + 1),
                JsonValue::Null
            );
            JsonValue::Bool(if *negated { !is_n } else { is_n })
        }
        Expr::Binary { left, op, right } => {
            let lv = eval_having_val_guarded(left, acc, plan, active_specs, depth + 1);
            let rv = eval_having_val_guarded(right, acc, plan, active_specs, depth + 1);
            match op {
                BinOp::And => {
                    if matches!(lv, JsonValue::Bool(false)) || matches!(rv, JsonValue::Bool(false))
                    {
                        JsonValue::Bool(false)
                    } else if matches!(lv, JsonValue::Null) || matches!(rv, JsonValue::Null) {
                        JsonValue::Null
                    } else {
                        JsonValue::Bool(
                            lv.as_bool().unwrap_or(false) && rv.as_bool().unwrap_or(false),
                        )
                    }
                }
                BinOp::Or => {
                    if matches!(lv, JsonValue::Bool(true)) || matches!(rv, JsonValue::Bool(true)) {
                        JsonValue::Bool(true)
                    } else if matches!(lv, JsonValue::Null) || matches!(rv, JsonValue::Null) {
                        JsonValue::Null
                    } else {
                        JsonValue::Bool(false)
                    }
                }
                BinOp::Eq | BinOp::Neq | BinOp::Lt | BinOp::Le | BinOp::Gt | BinOp::Ge => {
                    if matches!(lv, JsonValue::Null) || matches!(rv, JsonValue::Null) {
                        return JsonValue::Null;
                    }
                    let ord = cell_sort_cmp(&lv, &rv);
                    let res = match op {
                        BinOp::Eq => ord == std::cmp::Ordering::Equal,
                        BinOp::Neq => ord != std::cmp::Ordering::Equal,
                        BinOp::Lt => ord == std::cmp::Ordering::Less,
                        BinOp::Le => ord != std::cmp::Ordering::Greater,
                        BinOp::Gt => ord == std::cmp::Ordering::Greater,
                        BinOp::Ge => ord != std::cmp::Ordering::Less,
                        _ => false,
                    };
                    JsonValue::Bool(res)
                }
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div => {
                    let (Some(a), Some(b)) = (lv.as_f64(), rv.as_f64()) else {
                        return JsonValue::Null;
                    };
                    match op {
                        BinOp::Add => JsonValue::Float(a + b),
                        BinOp::Sub => JsonValue::Float(a - b),
                        BinOp::Mul => JsonValue::Float(a * b),
                        BinOp::Div if b != 0.0 => JsonValue::Float(a / b),
                        _ => JsonValue::Null,
                    }
                }
                _ => JsonValue::Null,
            }
        }
        _ => JsonValue::Null,
    }
}

fn eval_dremel_having(
    e: &crate::query::ast::Expr,
    acc: &[DremelAcc],
    plan: &DremelPlan,
) -> bool {
    let mut active = std::collections::HashSet::new();
    eval_having_val_guarded(e, acc, plan, &mut active, 0)
        .as_bool()
        .unwrap_or(false)
}

// ── Scatter-Gather Handlers for Attributes Values, Autocomplete, Clustering & Annotations ──────

fn collect_all_shard_endpoints(state: &CoordinatorState) -> std::result::Result<Vec<Vec<String>>, HttpResponse> {
    let Ok(ring) = state.ring.read() else {
        return Err(HttpResponse::error_json(500, "coordinator ring lock poisoned"));
    };
    let shards: Vec<Vec<String>> = ring
        .all_shards()
        .into_iter()
        .map(|s| s.endpoints.clone())
        .collect();
    if shards.is_empty() {
        return Err(HttpResponse::error_json(503, "coordinator has no shards configured"));
    }
    Ok(shards)
}

fn fanout_json_get_or_post(
    state: &CoordinatorState,
    shards: &[Vec<String>],
    method: &str,
    path: &str,
    body: &[u8],
    fwd_hdrs: &[(String, String)],
) -> std::result::Result<Vec<JsonValue>, HttpResponse> {
    let worker_count = shards.len().clamp(1, MAX_FANOUT_WORKERS);
    let next_idx = AtomicUsize::new(0);
    let per_shard_cap = state.max_fanin_bytes;
    let fanin_bytes = AtomicU64::new(0);
    let max_fanin = state.max_fanin_bytes as u64;

    let batches: Vec<Vec<std::result::Result<JsonValue, (u16, String)>>> = thread::scope(|scope| {
        let handles: Vec<_> = (0..worker_count)
            .map(|_| {
                let next_ref = &next_idx;
                let fb = &fanin_bytes;
                scope.spawn(move || {
                    let mut local = Vec::new();
                    loop {
                        let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                        if idx >= shards.len() {
                            break;
                        }
                        let eps = &shards[idx];
                        let res = (|| {
                            let (code, rbody) = send_with_safe_failover_budgeted(
                                state,
                                eps,
                                method,
                                path,
                                body,
                                fwd_hdrs,
                                true,
                                per_shard_cap,
                                Some((fb, max_fanin)),
                            )
                            .map_err(|e| (502u16, e.to_string()))?;
                            if !(200..300).contains(&code) {
                                return Err((
                                    code,
                                    format!(
                                        "shard HTTP {code}: {}",
                                        String::from_utf8_lossy(&rbody)
                                    ),
                                ));
                            }
                            json::parse(&String::from_utf8_lossy(&rbody))
                                .map_err(|e| (502u16, e.to_string()))
                        })();
                        local.push(res);
                    }
                    local
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| {
                h.join()
                    .unwrap_or_else(|_| vec![Err((500, "fanout worker panicked".into()))])
            })
            .collect()
    });
    let mut out = Vec::new();
    for res in batches.into_iter().flatten() {
        match res {
            Ok(v) => out.push(v),
            Err((code, msg)) => return Err(HttpResponse::error_json(code, &msg)),
        }
    }
    Ok(out)
}

fn scatter_gather_annotations(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    if let Some(tid_raw) = parse_query_param(&req.query, "trace_id")
        && !tid_raw.trim().is_empty()
    {
        let key = canonical_shard_key(&url_decode(&tid_raw));
        return forward_to_key_shard(
            state,
            &key,
            "GET",
            &full_target_path(req),
            &[],
            fwd_hdrs,
        );
    }
    let shards = match collect_all_shard_endpoints(state) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let responses = match fanout_json_get_or_post(
        state,
        &shards,
        "GET",
        &full_target_path(req),
        &[],
        fwd_hdrs,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let limit = parse_query_param(&req.query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(100)
        .clamp(1, 2000);
    let mut all = Vec::new();
    for v in responses {
        if let Some(arr) = v.as_array() {
            all.extend(arr.iter().cloned());
        }
    }
    all.sort_by(|a, b| {
        let ta = a.get("created_ns").and_then(|v| v.as_i64()).unwrap_or(0);
        let tb = b.get("created_ns").and_then(|v| v.as_i64()).unwrap_or(0);
        tb.cmp(&ta)
    });
    all.truncate(limit);
    HttpResponse::json(200, JsonValue::Array(all).to_canonical_string())
}

fn scatter_gather_attribute_values(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let shards = match collect_all_shard_endpoints(state) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let responses = match fanout_json_get_or_post(
        state,
        &shards,
        "GET",
        &full_target_path(req),
        &[],
        fwd_hdrs,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    let key = parse_query_param(&req.query, "key")
        .or_else(|| parse_query_param(&req.query, "column"))
        .map(|s| url_decode(&s))
        .unwrap_or_default();
    let prefix = parse_query_param(&req.query, "prefix")
        .map(|s| url_decode(&s))
        .unwrap_or_default();
    let limit = parse_query_param(&req.query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(50)
        .clamp(1, 500);
    let mut union: BTreeSet<String> = BTreeSet::new();
    for v in responses {
        if let Some(arr) = v.get("values").and_then(|x| x.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    union.insert(s.to_string());
                }
            }
        }
    }
    let vals: Vec<JsonValue> = union
        .into_iter()
        .take(limit)
        .map(JsonValue::String)
        .collect();
    let mut m = BTreeMap::new();
    m.insert("key".into(), JsonValue::String(key));
    m.insert("prefix".into(), JsonValue::String(prefix));
    m.insert("values".into(), JsonValue::Array(vals));
    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
}

fn scatter_gather_autocomplete(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let shards = match collect_all_shard_endpoints(state) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let responses = match fanout_json_get_or_post(
        state,
        &shards,
        "GET",
        &full_target_path(req),
        &[],
        fwd_hdrs,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if responses.len() == 1 {
        return HttpResponse::json(200, responses[0].to_canonical_string());
    }
    let limit = parse_query_param(&req.query, "limit")
        .and_then(|s| s.parse::<usize>().ok())
        .unwrap_or(20)
        .clamp(1, 100);
    let mut base = responses
        .first()
        .and_then(|v| match v {
            JsonValue::Object(m) => Some(m.clone()),
            _ => None,
        })
        .unwrap_or_default();
    let mut vals: BTreeSet<String> = BTreeSet::new();
    let mut attrs_map: BTreeMap<String, (String, i64)> = BTreeMap::new();
    for v in &responses {
        if let Some(arr) = v.get("values").and_then(|x| x.as_array()) {
            for item in arr {
                if let Some(s) = item.as_str() {
                    vals.insert(s.to_string());
                }
            }
        }
        if let Some(arr) = v.get("attributes").and_then(|x| x.as_array()) {
            for item in arr {
                if let Some(k) = item.get("key").and_then(|x| x.as_str()) {
                    let ty = item
                        .get("type")
                        .and_then(|x| x.as_str())
                        .unwrap_or("STRING")
                        .to_string();
                    let nn = item
                        .get("non_null_rows")
                        .and_then(|x| x.as_i64())
                        .unwrap_or(0);
                    let entry = attrs_map.entry(k.to_string()).or_insert((ty, 0));
                    entry.1 += nn;
                }
            }
        }
    }
    base.insert(
        "values".into(),
        JsonValue::Array(vals.into_iter().take(limit).map(JsonValue::String).collect()),
    );
    base.insert(
        "attributes".into(),
        JsonValue::Array(
            attrs_map
                .into_iter()
                .take(limit)
                .map(|(k, (ty, nn))| {
                    let mut am = BTreeMap::new();
                    am.insert("key".into(), JsonValue::String(k));
                    am.insert("type".into(), JsonValue::String(ty));
                    am.insert("non_null_rows".into(), JsonValue::Int(nn));
                    JsonValue::Object(am)
                })
                .collect(),
        ),
    );
    HttpResponse::json(200, JsonValue::Object(base).to_canonical_string())
}

fn scatter_gather_cluster(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let shards = match collect_all_shard_endpoints(state) {
        Ok(s) => s,
        Err(resp) => return resp,
    };
    let responses = match fanout_json_get_or_post(
        state,
        &shards,
        "POST",
        &full_target_path(req),
        &req.body,
        fwd_hdrs,
    ) {
        Ok(v) => v,
        Err(resp) => return resp,
    };
    if responses.len() == 1 {
        return HttpResponse::json(200, responses[0].to_canonical_string());
    }
    let is_wrapped = req.path == "/api/v1/cluster";
    let k = std::str::from_utf8(&req.body)
        .ok()
        .and_then(|s| json::parse(s).ok())
        .and_then(|v| v.get("k").and_then(|x| x.as_u64()))
        .unwrap_or(6) as usize;
    let entity = std::str::from_utf8(&req.body)
        .ok()
        .and_then(|s| json::parse(s).ok())
        .and_then(|v| v.get("entity").and_then(|x| x.as_str()).map(|s| s.to_string()))
        .unwrap_or_else(|| "spans".into());

    let mut merged: Vec<JsonValue> = Vec::new();
    for v in responses {
        let arr_opt = if is_wrapped {
            v.get("clusters").and_then(|x| x.as_array())
        } else {
            v.as_array()
        };
        if let Some(arr) = arr_opt {
            merged.extend(arr.iter().cloned());
        }
    }
    merged.sort_by(|a, b| {
        let ca = a.get("count").and_then(|x| x.as_i64()).unwrap_or(0);
        let cb = b.get("count").and_then(|x| x.as_i64()).unwrap_or(0);
        cb.cmp(&ca)
    });
    merged.truncate(k.max(1));
    for (idx, item) in merged.iter_mut().enumerate() {
        if let JsonValue::Object(m) = item {
            m.insert("cluster_id".into(), JsonValue::Int(idx as i64));
        }
    }
    if is_wrapped {
        let mut out = BTreeMap::new();
        out.insert("entity".into(), JsonValue::String(entity));
        out.insert("clusters".into(), JsonValue::Array(merged));
        HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
    } else {
        HttpResponse::json(200, JsonValue::Array(merged).to_canonical_string())
    }
}

// ── Distributed Model Context Protocol (MCP) JSON-RPC 2.0 Router (`POST /mcp`) ──────────────────

fn coord_mcp_ok(id: JsonValue, result: JsonValue) -> HttpResponse {
    let mut m = BTreeMap::new();
    m.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    m.insert("id".into(), id);
    m.insert("result".into(), result);
    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
}

fn coord_mcp_err(id: JsonValue, code: i64, message: &str) -> HttpResponse {
    let mut err = BTreeMap::new();
    err.insert("code".into(), JsonValue::Int(code));
    err.insert("message".into(), JsonValue::String(message.into()));
    let mut m = BTreeMap::new();
    m.insert("jsonrpc".into(), JsonValue::String("2.0".into()));
    m.insert("id".into(), id);
    m.insert("error".into(), JsonValue::Object(err));
    HttpResponse::json(200, JsonValue::Object(m).to_canonical_string())
}

fn coord_mcp_tool_text(id: JsonValue, text: String, is_error: bool) -> HttpResponse {
    let mut item = BTreeMap::new();
    item.insert("type".into(), JsonValue::String("text".into()));
    item.insert("text".into(), JsonValue::String(text));
    let mut res = BTreeMap::new();
    res.insert("content".into(), JsonValue::Array(vec![JsonValue::Object(item)]));
    res.insert("isError".into(), JsonValue::Bool(is_error));
    coord_mcp_ok(id, JsonValue::Object(res))
}

fn handle_coordinator_mcp(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    if !state.check_coord_auth(req) {
        return HttpResponse::error_json(401, "unauthorized: valid API key required for /mcp");
    }
    let Ok(s) = std::str::from_utf8(&req.body) else {
        return coord_mcp_err(JsonValue::Null, -32700, "invalid utf8");
    };
    let Ok(val) = json::parse(s) else {
        return coord_mcp_err(JsonValue::Null, -32700, "parse error: invalid JSON");
    };
    let id = val.get("id").cloned().unwrap_or(JsonValue::Null);
    let method = val.get("method").and_then(|v| v.as_str()).unwrap_or("");
    match method {
        "initialize" => coord_mcp_ok(id, crate::server::routes::mcp_initialize_result_json()),
        "notifications/initialized" => HttpResponse::json(202, r#"{"ok":true}"#.into()),
        "ping" => coord_mcp_ok(id, JsonValue::Object(BTreeMap::new())),
        "tools/list" => coord_mcp_ok(id, crate::server::routes::mcp_tools_manifest_json()),
        "tools/call" => {
            let params = val.get("params").cloned().unwrap_or(JsonValue::Null);
            let tool = params.get("name").and_then(|v| v.as_str()).unwrap_or("");
            let args = params.get("arguments").cloned().unwrap_or(JsonValue::Null);
            match tool {
                "trajectdb_query_sql" => {
                    let sql = args.get("query").and_then(|v| v.as_str()).unwrap_or("");
                    if sql.trim().is_empty() {
                        return coord_mcp_tool_text(id, "missing 'query' argument".into(), true);
                    }
                    match execute_scatter_gather_sql(state, sql, None, fwd_hdrs) {
                        Ok(m) => {
                            let mut out = BTreeMap::new();
                            out.insert(
                                "columns".into(),
                                JsonValue::Array(
                                    m.columns.into_iter().map(JsonValue::String).collect(),
                                ),
                            );
                            out.insert("row_count".into(), JsonValue::Int(m.rows.len() as i64));
                            out.insert("rows".into(), JsonValue::Array(m.rows));
                            out.insert("shards_queried".into(), JsonValue::Int(m.shards_queried as i64));
                            coord_mcp_tool_text(id, JsonValue::Object(out).to_canonical_string(), false)
                        }
                        Err((_, msg)) => coord_mcp_tool_text(id, msg, true),
                    }
                }
                "trajectdb_mcp_tool_analytics" => {
                    let min_calls = args.get("min_calls").and_then(|v| v.as_u64()).unwrap_or(1).max(1);
                    let limit = args.get("limit").and_then(|v| v.as_u64()).unwrap_or(25).clamp(1, 500);
                    let sql = format!(
                        "SELECT tool_name, COUNT(*) AS calls, AVG(duration_ms) AS avg_duration_ms, SUM(cost_usd) AS total_cost_usd \
                         FROM spans WHERE kind = 'MCP' OR kind = 'TOOL' GROUP BY tool_name HAVING COUNT(*) >= {min_calls} \
                         ORDER BY calls DESC LIMIT {limit}"
                    );
                    match execute_scatter_gather_sql(state, &sql, None, fwd_hdrs) {
                        Ok(m) => {
                            let mut out = BTreeMap::new();
                            out.insert(
                                "columns".into(),
                                JsonValue::Array(
                                    m.columns.into_iter().map(JsonValue::String).collect(),
                                ),
                            );
                            out.insert("rows".into(), JsonValue::Array(m.rows));
                            coord_mcp_tool_text(id, JsonValue::Object(out).to_canonical_string(), false)
                        }
                        Err((_, msg)) => coord_mcp_tool_text(id, msg, true),
                    }
                }
                "trajectdb_store_memory" | "trajectdb_recall_memory" => {
                    let uid = args
                        .get("user_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("default");
                    let path = if tool == "trajectdb_store_memory" {
                        "/api/v1/memories"
                    } else {
                        "/api/v1/memories/recall"
                    };
                    let payload = args.to_canonical_string().into_bytes();
                    let resp = forward_to_key_shard(
                        state,
                        &canonical_shard_key(uid),
                        "POST",
                        path,
                        &payload,
                        fwd_hdrs,
                    );
                    let body_str = String::from_utf8_lossy(&resp.body).into_owned();
                    coord_mcp_tool_text(id, body_str, !(200..300).contains(&resp.status))
                }
                "trajectdb_mine_rl" => {
                    let mode = args.get("mode").and_then(|v| v.as_str()).unwrap_or("dpo");
                    let path = if mode.eq_ignore_ascii_case("grpo") {
                        "/api/v1/rl/mine/grpo"
                    } else {
                        "/api/v1/rl/mine/dpo"
                    };
                    let payload = args.to_canonical_string().into_bytes();
                    let shards: Vec<Vec<String>> = match state.ring.read() {
                        Ok(r) => r.all_shards().into_iter().map(|s| s.endpoints.clone()).collect(),
                        Err(_) => return coord_mcp_tool_text(id, "ring lock poisoned".into(), true),
                    };
                    let mut combined = Vec::new();
                    for eps in &shards {
                        if let Ok((200..=299, b)) = send_with_safe_failover(
                            state,
                            eps,
                            "POST",
                            path,
                            &payload,
                            fwd_hdrs,
                            true,
                            state.max_fanin_bytes,
                        ) && let Ok(JsonValue::Array(arr)) = json::parse(&String::from_utf8_lossy(&b))
                        {
                            combined.extend(arr);
                        }
                    }
                    coord_mcp_tool_text(id, JsonValue::Array(combined).to_canonical_string(), false)
                }
                other => coord_mcp_err(id, -32601, &format!("unknown MCP tool '{other}'")),
            }
        }
        other => coord_mcp_err(id, -32601, &format!("method not found: '{other}'")),
    }
}

/// Live Zero-Downtime 4-Phase Online Shard Rebalancing & Splitting (`POST /api/v1/cluster/rebalance`):
/// 1. **Preparing:** Validates target shard endpoints & `/healthz`, activates synchronous dual-write
///    for all migrating keys, and drains pre-migration in-flight writes via RCU generation barrier.
/// 2. **Backfilling:** Streams paginated hydrated spans from all existing source shards into the new
///    shard via idempotent `/api/v1/internal/shard/import` (deduped by `span_id`).
/// 3. **Verifying:** Flushes target shard WAL/segments and commits `RegisterShard` to Raft when attached.
/// 4. **Committed:** Atomically swaps `state.ring = target_ring`, disables dual-write, drains all
///    remaining dual-write writers via RCU generation barrier, performs a final idempotent delta pass,
///    and prunes migrated traces from old source shards so distributed `COUNT(*)`/`SUM(...)` stays 100% exact!
fn handle_cluster_rebalance(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let Ok(body_str) = std::str::from_utf8(&req.body) else {
        return HttpResponse::error_json(400, "invalid utf8 body");
    };
    let Ok(val) = json::parse(body_str) else {
        return HttpResponse::error_json(400, "invalid JSON body");
    };
    let Some(new_shard_id_i64) = val.get("shard_id").and_then(|v| v.as_i64()) else {
        return HttpResponse::error_json(400, "missing integer 'shard_id'");
    };
    let Ok(new_shard_id) = u32::try_from(new_shard_id_i64) else {
        return HttpResponse::error_json(400, "invalid 'shard_id': must be 0..=u32::MAX");
    };
    let Some(raw_eps) = val.get("endpoints").and_then(|v| v.as_array()) else {
        return HttpResponse::error_json(400, "missing non-empty 'endpoints' array");
    };
    let prune_source = val
        .get("prune_source")
        .and_then(|v| v.as_bool())
        .unwrap_or(true);

    let require_https_shards = state.client_tls.is_some() || state.server_tls_enabled;
    let mut norm_eps = Vec::with_capacity(raw_eps.len());
    for item in raw_eps {
        let Some(raw) = item.as_str() else {
            return HttpResponse::error_json(400, "all 'endpoints' entries must be strings");
        };
        let Some(norm) = normalize_valid_endpoint(raw, require_https_shards) else {
            return HttpResponse::error_json(
                400,
                &if require_https_shards {
                    format!(
                        "refusing invalid or plaintext shard endpoint '{raw}' while coordinator TLS is enabled"
                    )
                } else {
                    format!("invalid shard endpoint URL '{raw}'")
                },
            );
        };
        norm_eps.push(norm);
    }
    if norm_eps.is_empty() {
        return HttpResponse::error_json(400, "'endpoints' array must not be empty");
    }

    // P1-4: Polling-only multi-coordinator mode cannot atomically commit topology changes across
    // sibling coordinators — require embedded Raft control plane or standalone single-coordinator mode!
    if !state.raft_http_endpoints.is_empty() && state.control_plane.is_none() {
        return HttpResponse::error_json(
            400,
            "live rebalance is disabled in polling-only Raft mode; run rebalance on a coordinator with an embedded Raft control plane so all sibling coordinators converge atomically",
        );
    }

    // Internal rebalance headers: preserve caller auth & epoch, strip idempotency-key so paginated
    // backfill requests never collide on a client-supplied rebalance Idempotency-Key!
    let internal_hdrs: Vec<(String, String)> = fwd_hdrs
        .iter()
        .filter(|(k, _)| !k.eq_ignore_ascii_case("idempotency-key"))
        .cloned()
        .collect();

    // P1-7: Verify caller holds admin privileges against an existing trusted source shard BEFORE
    // dialing any candidate target endpoint or mutating migration state!
    let preflight_source: Option<(u32, Vec<String>)> = state
        .ring
        .read()
        .ok()
        .and_then(|r| r.all_shards().first().map(|s| (s.shard_id, s.endpoints.clone())));
    if let Some((src_sid, src_eps)) = preflight_source {
        match send_with_safe_failover(
            state,
            &src_eps,
            "GET",
            "/api/v1/internal/shard/export?offset=0&limit=1",
            &[],
            &internal_hdrs,
            true,
            state.max_fanin_bytes,
        ) {
            Ok((200..=299, _)) => {}
            Ok((code @ (401 | 403), body)) => {
                return HttpResponse::error_json(
                    code,
                    &format!(
                        "rebalance requires admin authorization (source shard {src_sid} HTTP {code}: {})",
                        String::from_utf8_lossy(&body)
                    ),
                );
            }
            Ok((code, body)) => {
                return HttpResponse::error_json(
                    502,
                    &format!(
                        "source shard {src_sid} pre-flight failed HTTP {code}: {}",
                        String::from_utf8_lossy(&body)
                    ),
                );
            }
            Err(e) => {
                return HttpResponse::error_json(
                    502,
                    &format!("source shard {src_sid} unreachable: {e}"),
                );
            }
        }
    }

    // P1-8: Pre-flight health probe on target shard with ZERO auth headers (never leak credentials
    // to an unverified endpoint before health check!), after verifying shard_id & endpoint uniqueness.
    {
        let Ok(ring) = state.ring.read() else {
            return HttpResponse::error_json(500, "coordinator ring lock poisoned");
        };
        if ring.all_shards().iter().any(|s| s.shard_id == new_shard_id) {
            return HttpResponse::error_json(
                409,
                &format!("shard_id {new_shard_id} already exists in cluster ring"),
            );
        }
        let existing_eps: HashSet<&str> = ring
            .all_shards()
            .into_iter()
            .flat_map(|s| s.endpoints.iter().map(|e| e.as_str()))
            .collect();
        if let Some(dup_ep) = norm_eps.iter().find(|e| existing_eps.contains(e.as_str())) {
            return HttpResponse::error_json(
                409,
                &format!(
                    "target endpoint '{dup_ep}' already belongs to an existing shard; refusing overlapping target that could self-prune"
                ),
            );
        }
    }

    match send_with_safe_failover(
        state,
        &norm_eps,
        "GET",
        "/healthz",
        &[],
        &[],
        true,
        state.max_fanin_bytes,
    ) {
        Ok((200..=299, _)) => {}
        Ok((code, body)) => {
            return HttpResponse::error_json(
                502,
                &format!(
                    "target shard {new_shard_id} /healthz returned HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
            );
        }
        Err(e) => {
            return HttpResponse::error_json(
                502,
                &format!("target shard {new_shard_id} unreachable: {e}"),
            );
        }
    }

    // Phase 1 (PREPARING): Acquire `route_epoch` write lock FIRST so claiming the exclusive
    // migration slot, snapshotting `source_shards`/`target_ring` (zero stale-ring race!),
    // enabling synchronous dual-writes, and bumping `route_epoch` happen in ONE atomic step!
    let (source_shards, target_ring, dual_write_epoch) = {
        let Ok(mut ep_w) = state.route_epoch.write() else {
            return HttpResponse::error_json(500, "route epoch lock poisoned");
        };
        let Ok(mut guard) = state.active_migration.write() else {
            return HttpResponse::error_json(500, "rebalance lock poisoned");
        };
        if let Some(ref existing) = *guard
            && matches!(
                existing.phase,
                RebalancePhase::Preparing
                    | RebalancePhase::Backfilling
                    | RebalancePhase::Verifying
            )
        {
            return HttpResponse::error_json(
                409,
                &format!(
                    "another shard rebalance ({}) is already in progress",
                    existing.migration_id
                ),
            );
        }
        let Ok(ring) = state.ring.read() else {
            return HttpResponse::error_json(500, "coordinator ring lock poisoned");
        };
        if ring.all_shards().iter().any(|s| s.shard_id == new_shard_id) {
            return HttpResponse::error_json(
                409,
                &format!("shard_id {new_shard_id} already exists in cluster ring"),
            );
        }
        let existing_eps: HashSet<&str> = ring
            .all_shards()
            .into_iter()
            .flat_map(|s| s.endpoints.iter().map(|e| e.as_str()))
            .collect();
        if let Some(dup_ep) = norm_eps.iter().find(|e| existing_eps.contains(e.as_str())) {
            return HttpResponse::error_json(
                409,
                &format!(
                    "target endpoint '{dup_ep}' already belongs to an existing shard; refusing overlapping target"
                ),
            );
        }
        let sources: Vec<(u32, Vec<String>)> = ring
            .all_shards()
            .into_iter()
            .map(|s| (s.shard_id, s.endpoints.clone()))
            .collect();
        let mut t_ring = ring.clone();
        t_ring.add_shard(new_shard_id, norm_eps.clone());
        let new_mig = ActiveMigration::new(new_shard_id, norm_eps.clone(), t_ring.clone());
        state.persist_migration_snapshot(Some(&new_mig));
        *guard = Some(new_mig);
        *ep_w += 1;
        (sources, t_ring, *ep_w)
    };

    let abort_migration = |reason: String, status_code: u16| -> HttpResponse {
        if let Ok(mut ep_w) = state.route_epoch.write() {
            if let Ok(mut guard) = state.active_migration.write()
                && let Some(ref mut mig) = *guard
            {
                mig.dual_write_active = false;
                mig.phase = RebalancePhase::Aborted(reason.clone());
                mig.completed_ns = Some(now_unix_nanos());
                state.persist_migration_snapshot(Some(mig));
            }
            *ep_w += 1;
        }
        HttpResponse::error_json(status_code, &reason)
    };

    // Wait for EVERY writer registered under any epoch `< dual_write_epoch` (pre-dual-write!) to complete!
    if !state.drain_epochs_before(dual_write_epoch, Duration::from_secs(15)) {
        return abort_migration(
            "timed out waiting for pre-migration write quiescence before backfill".into(),
            503,
        );
    }

    // Phase 2 (BACKFILLING): Stream all spans & eval scores whose trace_id routes to new_shard_id in target_ring
    if let Ok(mut guard) = state.active_migration.write()
        && let Some(ref mut mig) = *guard
    {
        mig.phase = RebalancePhase::Backfilling;
        state.persist_migration_snapshot(Some(mig));
    }

    let mut migrated_by_source: HashMap<u32, HashSet<String>> = HashMap::new();
    let mut total_spans_migrated = 0u64;
    match backfill_pass_for_migration(
        state,
        &source_shards,
        new_shard_id,
        &norm_eps,
        &target_ring,
        &internal_hdrs,
        &mut migrated_by_source,
    ) {
        Ok(cnt) => total_spans_migrated += cnt,
        Err((code, msg)) => return abort_migration(msg, code),
    }

    // Phase 3 (VERIFYING): Flush target shard & register in Raft control plane (if attached)
    if let Ok(mut guard) = state.active_migration.write()
        && let Some(ref mut mig) = *guard
    {
        mig.phase = RebalancePhase::Verifying;
        mig.spans_migrated = total_spans_migrated;
        state.persist_migration_snapshot(Some(mig));
    }

    match send_with_safe_failover(
        state,
        &norm_eps,
        "POST",
        "/api/v1/admin/flush",
        b"{}",
        &internal_hdrs,
        false,
        state.max_fanin_bytes,
    ) {
        Ok((200..=299, _)) => {}
        Ok((code, body)) => {
            return abort_migration(
                format!(
                    "target shard {new_shard_id} flush failed HTTP {code}: {}",
                    String::from_utf8_lossy(&body)
                ),
                if code == 401 || code == 403 { code } else { 502 },
            );
        }
        Err(e) => {
            return abort_migration(
                format!("target shard {new_shard_id} flush error: {e}"),
                502,
            );
        }
    }

    if let Some(ref cp) = state.control_plane {
        let cmd = ClusterCatalogCommand::RegisterShard {
            shard_id: new_shard_id,
            endpoints: norm_eps.clone(),
        };
        if let Err(e) = cp.propose_and_wait(&cmd, Duration::from_secs(10)) {
            return abort_migration(
                format!("Raft control-plane RegisterShard failed: {e}"),
                503,
            );
        }
    }

    // Phase 4 (COMMITTED — ATOMIC CUTOVER):
    // 1. Hold `route_epoch` write lock while atomically swapping `ring = target_ring`, disabling
    //    `dual_write_active`, and bumping `route_epoch`! Every writer registered under `< cutover_epoch`
    //    was already inserted into `in_flight_by_epoch` BEFORE this write lock began!
    let cutover_epoch = {
        let Ok(mut ep_w) = state.route_epoch.write() else {
            return abort_migration("route epoch lock poisoned".into(), 500);
        };
        let Ok(mut ring_w) = state.ring.write() else {
            return abort_migration("coordinator ring lock poisoned".into(), 500);
        };
        *ring_w = target_ring.clone();
        if let Ok(mut mig_w) = state.active_migration.write()
            && let Some(ref mut mig) = *mig_w
        {
            mig.dual_write_active = false;
            state.persist_migration_snapshot(Some(mig));
        }
        *ep_w += 1;
        *ep_w
    };

    // 2. Wait for TRUE quiescence of EVERY in-flight writer that saw any epoch `< cutover_epoch`!
    //    If quiescence is not achieved within 15s (>10s shard socket timeout), REFUSE to prune sources!
    if !state.drain_epochs_before(cutover_epoch, Duration::from_secs(15)) {
        return abort_migration(
            "ring cutover succeeded, but post-cutover write quiescence timed out; skipping source prune to preserve 100% durability".into(),
            503,
        );
    }

    // 3. Final idempotent delta backfill pass catches ANY straggler trace/score written concurrently
    //    to a source shard before cutover AND completes `migrated_by_source` for 100% clean prune!
    //    NEVER ignore errors here — abort before pruning if final delta or flush fails!
    match backfill_pass_for_migration(
        state,
        &source_shards,
        new_shard_id,
        &norm_eps,
        &target_ring,
        &internal_hdrs,
        &mut migrated_by_source,
    ) {
        Ok(delta_cnt) => total_spans_migrated += delta_cnt,
        Err((code, msg)) => {
            return abort_migration(
                format!("final delta backfill failed before source prune: {msg}"),
                code,
            );
        }
    }
    match send_with_safe_failover(
        state,
        &norm_eps,
        "POST",
        "/api/v1/admin/flush",
        b"{}",
        &internal_hdrs,
        false,
        state.max_fanin_bytes,
    ) {
        Ok((200..=299, _)) => {}
        Ok((code, body)) => {
            return abort_migration(
                format!(
                    "final target shard {new_shard_id} flush failed HTTP {code} before source prune: {}",
                    String::from_utf8_lossy(&body)
                ),
                if code == 401 || code == 403 { code } else { 502 },
            );
        }
        Err(e) => {
            return abort_migration(
                format!("final target shard {new_shard_id} flush error before source prune: {e}"),
                502,
            );
        }
    }

    // 4. Prune migrated trace SPANS (preserving eval_lsm scores/memories!) from old source shards
    //    so distributed COUNT(*)/SUM stays exact; fail loudly if any source prune fails!
    let mut total_pruned = 0u64;
    if prune_source {
        for (src_sid, src_eps) in &source_shards {
            if let Some(tids) = migrated_by_source.get(src_sid)
                && !tids.is_empty()
            {
                let mut body_map = BTreeMap::new();
                body_map.insert(
                    "trace_ids".into(),
                    JsonValue::Array(tids.iter().cloned().map(JsonValue::String).collect()),
                );
                let payload = JsonValue::Object(body_map).to_canonical_string().into_bytes();
                match send_with_safe_failover(
                    state,
                    src_eps,
                    "POST",
                    "/api/v1/internal/shard/prune_traces",
                    &payload,
                    &internal_hdrs,
                    false,
                    state.max_fanin_bytes,
                ) {
                    Ok((200..=299, resp_bytes)) => {
                        let got = json::parse(&String::from_utf8_lossy(&resp_bytes))
                            .ok()
                            .and_then(|v| v.get("pruned_traces").and_then(|x| x.as_u64()))
                            .unwrap_or(0);
                        let expected = tids.len() as u64;
                        if got != expected {
                            return abort_migration(
                                format!(
                                    "source shard {src_sid} partial prune: pruned {got}/{expected} traces"
                                ),
                                502,
                            );
                        }
                        total_pruned += got;
                    }
                    Ok((code, body)) => {
                        return abort_migration(
                            format!(
                                "source shard {src_sid} prune_traces returned HTTP {code}: {}",
                                String::from_utf8_lossy(&body)
                            ),
                            if code == 401 || code == 403 { code } else { 502 },
                        );
                    }
                    Err(e) => {
                        return abort_migration(
                            format!("source shard {src_sid} prune_traces error: {e}"),
                            502,
                        );
                    }
                }
            }
        }
    }

    let total_traces_migrated: u64 = migrated_by_source
        .values()
        .map(|set| set.len() as u64)
        .sum();
    let report_json = {
        let Ok(mut guard) = state.active_migration.write() else {
            return HttpResponse::error_json(500, "rebalance lock poisoned");
        };
        if let Some(ref mut mig) = *guard {
            mig.dual_write_active = false;
            mig.phase = RebalancePhase::Committed;
            mig.spans_migrated = total_spans_migrated;
            mig.traces_migrated = total_traces_migrated;
            mig.source_traces_pruned = total_pruned;
            mig.completed_ns = Some(now_unix_nanos());
            state.persist_migration_snapshot(Some(mig));
            mig.to_json()
        } else {
            JsonValue::Object(BTreeMap::new())
        }
    };
    HttpResponse::json(200, report_json.to_canonical_string())
}

/// Paginate hydrated spans AND eval scores from every source shard, select records owned by
/// `new_shard_id` in `target_ring`, and push idempotent batches to `/api/v1/internal/shard/import`
/// (spans) and `/api/v1/scores` (scores) so eval scores are NEVER orphaned on shard migration!
fn backfill_pass_for_migration(
    state: &CoordinatorState,
    source_shards: &[(u32, Vec<String>)],
    new_shard_id: u32,
    new_eps: &[String],
    target_ring: &ConsistentHashRing,
    internal_hdrs: &[(String, String)],
    migrated_by_source: &mut HashMap<u32, HashSet<String>>,
) -> std::result::Result<u64, (u16, String)> {
    const PAGE_LIMIT: usize = 2_000;
    let mut imported_count = 0u64;

    for (src_sid, src_eps) in source_shards {
        let mut offset = 0usize;
        loop {
            let path = format!("/api/v1/internal/shard/export?offset={offset}&limit={PAGE_LIMIT}");
            let (code, body) = send_with_safe_failover(
                state,
                src_eps,
                "GET",
                &path,
                &[],
                internal_hdrs,
                true,
                state.max_fanin_bytes,
            )
            .map_err(|e| (502, format!("export from shard {src_sid} failed: {e}")))?;

            if !(200..300).contains(&code) {
                let err_code = if code == 401 || code == 403 { code } else { 502 };
                return Err((
                    err_code,
                    format!(
                        "export from shard {src_sid} HTTP {code}: {}",
                        String::from_utf8_lossy(&body)
                    ),
                ));
            }
            let val = json::parse(&String::from_utf8_lossy(&body)).map_err(|e| {
                (
                    502,
                    format!("invalid JSON from shard {src_sid} export: {e}"),
                )
            })?;
            let spans = val
                .get("spans")
                .and_then(|v| v.as_array())
                .map(|s| s.to_vec())
                .unwrap_or_default();
            let page_len = spans.len();
            if page_len == 0 {
                break;
            }

            let mut to_transfer = Vec::new();
            for sp in spans {
                if let Some(tid_raw) = sp.get("trace_id").and_then(|v| v.as_str()) {
                    let key = canonical_shard_key(tid_raw);
                    if target_ring.route(&key).map(|s| s.shard_id) == Some(new_shard_id) {
                        migrated_by_source
                            .entry(*src_sid)
                            .or_default()
                            .insert(tid_raw.to_string());
                        to_transfer.push(sp);
                    }
                }
            }

            if !to_transfer.is_empty() {
                let payload = JsonValue::Array(to_transfer)
                    .to_canonical_string()
                    .into_bytes();
                let (imp_code, imp_body) = send_with_safe_failover(
                    state,
                    new_eps,
                    "POST",
                    "/api/v1/internal/shard/import",
                    &payload,
                    internal_hdrs,
                    false,
                    state.max_fanin_bytes,
                )
                .map_err(|e| {
                    (
                        502,
                        format!("import into new shard {new_shard_id} failed: {e}"),
                    )
                })?;
                if !(200..300).contains(&imp_code) {
                    let err_code = if imp_code == 401 || imp_code == 403 {
                        imp_code
                    } else {
                        502
                    };
                    return Err((
                        err_code,
                        format!(
                            "import into new shard {new_shard_id} HTTP {imp_code}: {}",
                            String::from_utf8_lossy(&imp_body)
                        ),
                    ));
                }
                if let Ok(iv) = json::parse(&String::from_utf8_lossy(&imp_body)) {
                    imported_count += iv.get("ingested").and_then(|x| x.as_u64()).unwrap_or(0);
                }
            }

            offset += page_len;
            if page_len < PAGE_LIMIT {
                break;
            }
        }

        // Also export & migrate eval scores belonging to traces routed to `new_shard_id`
        // so scores & annotations are NEVER orphaned when traces move to the new shard!
        let score_query = br#"{"query":"SELECT score_id, trace_id, span_id, name, value_num, value_bool, value_cat, source, evaluator_version, rationale, experiment_id, dataset_item_id, created_ns FROM scores"}"#;
        let (sc_code, sc_body) = send_with_safe_failover(
            state,
            src_eps,
            "POST",
            "/api/v1/query",
            score_query,
            internal_hdrs,
            true,
            state.max_fanin_bytes,
        )
        .map_err(|e| (502, format!("score export from shard {src_sid} failed: {e}")))?;
        if !(200..300).contains(&sc_code) {
            let err_code = if sc_code == 401 || sc_code == 403 {
                sc_code
            } else {
                502
            };
            return Err((
                err_code,
                format!(
                    "score export from shard {src_sid} HTTP {sc_code}: {}",
                    String::from_utf8_lossy(&sc_body)
                ),
            ));
        }
        let sc_val = json::parse(&String::from_utf8_lossy(&sc_body)).map_err(|e| {
            (
                502,
                format!("invalid JSON from shard {src_sid} score export: {e}"),
            )
        })?;
        let mut scores_to_transfer = Vec::new();
        if let Some(rows) = sc_val.get("rows").and_then(|v| v.as_array()) {
            for row in rows {
                if let Some(tid_raw) = row.get("trace_id").and_then(|v| v.as_str()) {
                    let key = canonical_shard_key(tid_raw);
                    if target_ring.route(&key).map(|s| s.shard_id) == Some(new_shard_id)
                        && let Ok(sc) = EvalScore::from_json(row)
                    {
                        scores_to_transfer.push(sc.to_json());
                    }
                }
            }
        }
        for chunk in scores_to_transfer.chunks(1_000) {
            let payload = JsonValue::Array(chunk.to_vec())
                .to_canonical_string()
                .into_bytes();
            let (imp_code, imp_body) = send_with_safe_failover(
                state,
                new_eps,
                "POST",
                "/api/v1/scores",
                &payload,
                internal_hdrs,
                false,
                state.max_fanin_bytes,
            )
            .map_err(|e| {
                (
                    502,
                    format!("score import into new shard {new_shard_id} failed: {e}"),
                )
            })?;
            if !(200..300).contains(&imp_code) {
                let err_code = if imp_code == 401 || imp_code == 403 {
                    imp_code
                } else {
                    502
                };
                return Err((
                    err_code,
                    format!(
                        "score import into new shard {new_shard_id} HTTP {imp_code}: {}",
                        String::from_utf8_lossy(&imp_body)
                    ),
                ));
            }
        }
    }
    Ok(imported_count)
}

/// Crash-atomic persistence of `ActiveMigration` state to `<state_dir>/active_migration.json`.
fn persist_active_migration_atomic(dir: &Path, mig: Option<&ActiveMigration>) -> Result<()> {
    fs::create_dir_all(dir)?;
    let path = dir.join("active_migration.json");
    let Some(m) = mig else {
        if path.exists() {
            let _ = fs::remove_file(&path);
        }
        return Ok(());
    };
    let mut root = BTreeMap::new();
    root.insert("migration_id".into(), JsonValue::String(m.migration_id.clone()));
    root.insert("new_shard_id".into(), JsonValue::Int(m.new_shard_id as i64));
    root.insert(
        "new_endpoints".into(),
        JsonValue::Array(
            m.new_endpoints
                .iter()
                .map(|e| JsonValue::String(e.clone()))
                .collect(),
        ),
    );
    root.insert("target_ring".into(), m.target_ring.to_json());
    root.insert("dual_write_active".into(), JsonValue::Bool(m.dual_write_active));
    root.insert("phase".into(), JsonValue::String(m.phase.as_str().into()));
    if let RebalancePhase::Aborted(ref reason) = m.phase {
        root.insert("error".into(), JsonValue::String(reason.clone()));
    }
    root.insert("spans_migrated".into(), JsonValue::Int(m.spans_migrated as i64));
    root.insert("traces_migrated".into(), JsonValue::Int(m.traces_migrated as i64));
    root.insert(
        "source_traces_pruned".into(),
        JsonValue::Int(m.source_traces_pruned as i64),
    );
    root.insert("started_ns".into(), JsonValue::Int(m.started_ns as i64));
    if let Some(done) = m.completed_ns {
        root.insert("completed_ns".into(), JsonValue::Int(done as i64));
    }

    let bytes = JsonValue::Object(root).to_canonical_string().into_bytes();
    let tmp = dir.join("active_migration.json.tmp");
    {
        let mut f = OpenOptions::new()
            .create(true)
            .truncate(true)
            .write(true)
            .open(&tmp)?;
        f.write_all(&bytes)?;
        f.sync_data()?;
    }
    fs::rename(&tmp, &path)?;
    File::open(dir)?.sync_all()?;
    Ok(())
}

/// Recover persisted `ActiveMigration` state from `<state_dir>/active_migration.json` on startup.
fn load_active_migration_from_dir(dir: &Path) -> Result<Option<ActiveMigration>> {
    let path = dir.join("active_migration.json");
    if !path.exists() {
        return Ok(None);
    }
    let text = fs::read_to_string(&path)?;
    if text.trim().is_empty() {
        return Ok(None);
    }
    let v = json::parse(&text)?;
    let migration_id = v
        .get("migration_id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| DbError::Corruption("active_migration.json missing migration_id".into()))?
        .to_string();
    let new_shard_id = v
        .get("new_shard_id")
        .and_then(|x| x.as_u64())
        .ok_or_else(|| DbError::Corruption("active_migration.json missing new_shard_id".into()))?
        as u32;
    let new_endpoints: Vec<String> = v
        .get("new_endpoints")
        .and_then(|x| x.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|e| e.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();

    let vnodes = v
        .get("target_ring")
        .and_then(|r| r.get("vnodes_per_shard"))
        .and_then(|x| x.as_u64())
        .unwrap_or(128) as u32;
    let mut target_ring = ConsistentHashRing::new(vnodes);
    if let Some(shards) = v
        .get("target_ring")
        .and_then(|r| r.get("shards"))
        .and_then(|x| x.as_array())
    {
        for sg in shards {
            if let Some(sid) = sg.get("shard_id").and_then(|x| x.as_u64()) {
                let eps: Vec<String> = sg
                    .get("endpoints")
                    .and_then(|x| x.as_array())
                    .map(|a| {
                        a.iter()
                            .filter_map(|e| e.as_str().map(|s| s.to_string()))
                            .collect()
                    })
                    .unwrap_or_default();
                if !eps.is_empty() {
                    target_ring.add_shard(sid as u32, eps);
                }
            }
        }
    }
    let dual_write_active = v
        .get("dual_write_active")
        .and_then(|x| x.as_bool())
        .unwrap_or(false);
    let phase = match v.get("phase").and_then(|x| x.as_str()).unwrap_or("ABORTED") {
        "PREPARING" => RebalancePhase::Preparing,
        "BACKFILLING" => RebalancePhase::Backfilling,
        "VERIFYING" => RebalancePhase::Verifying,
        "COMMITTED" => RebalancePhase::Committed,
        _ => RebalancePhase::Aborted(
            v.get("error")
                .and_then(|x| x.as_str())
                .unwrap_or("recovered aborted migration")
                .to_string(),
        ),
    };
    Ok(Some(ActiveMigration {
        migration_id,
        new_shard_id,
        new_endpoints,
        target_ring,
        dual_write_active,
        phase,
        spans_migrated: v.get("spans_migrated").and_then(|x| x.as_u64()).unwrap_or(0),
        traces_migrated: v
            .get("traces_migrated")
            .and_then(|x| x.as_u64())
            .unwrap_or(0),
        source_traces_pruned: v
            .get("source_traces_pruned")
            .and_then(|x| x.as_u64())
            .unwrap_or(0),
        started_ns: v.get("started_ns").and_then(|x| x.as_u64()).unwrap_or(0),
        completed_ns: v.get("completed_ns").and_then(|x| x.as_u64()),
    }))
}

// ── Coordinator Tenant Scope & ClickHouse Parameter Helpers ───────────────────────────────────────

fn extract_span_scope_values(sp: &Span, col: &str) -> Vec<String> {
    let mut vals = Vec::new();
    match col {
        "user_id" if !sp.user_id.trim().is_empty() => vals.push(sp.user_id.clone()),
        "session_id" if !sp.session_id.trim().is_empty() => vals.push(sp.session_id.clone()),
        _ => {}
    }
    let alias = match col {
        "project_id" => Some("tracer_project_id"),
        "org_id" => Some("organization_id"),
        "user_id" => Some("end_user_id"),
        "session_id" => Some("trace_session_id"),
        _ => None,
    };
    for (k, v) in &sp.attributes {
        let kl = k.to_ascii_lowercase();
        if (kl == col || alias.is_some_and(|a| kl == a))
            && let Some(s) = v.as_str().map(str::trim)
            && !s.is_empty()
        {
            vals.push(s.to_string());
        }
    }
    vals
}

fn stamp_span_scope_value(sp: &mut Span, col: &str, value: &str) {
    match col {
        "user_id" => sp.user_id = value.to_string(),
        "session_id" => {
            sp.session_id = value.to_string();
            if sp.conversation_id.is_empty() {
                sp.conversation_id = value.to_string();
            }
        }
        other => {
            sp.attributes
                .insert(other.to_string(), JsonValue::String(value.to_string()));
        }
    }
}

fn extract_json_scope_values(row: &JsonValue, col: &str) -> Vec<String> {
    let mut vals = Vec::new();
    let alias = match col {
        "project_id" => Some("tracer_project_id"),
        "org_id" => Some("organization_id"),
        "user_id" => Some("end_user_id"),
        "session_id" => Some("trace_session_id"),
        _ => None,
    };
    let collect_from_obj = |obj: &BTreeMap<String, JsonValue>, out: &mut Vec<String>| {
        for (k, v) in obj {
            let kl = k.to_ascii_lowercase();
            if (kl == col || alias.is_some_and(|a| kl == a))
                && let Some(s) = v.as_str().map(str::trim)
                && !s.is_empty()
            {
                out.push(s.to_string());
            }
        }
    };
    if let Some(obj) = row.as_object() {
        collect_from_obj(obj, &mut vals);
        for nested in ["metadata", "attributes", "attrs_string"] {
            if let Some(sub) = obj.get(nested).and_then(|x| x.as_object()) {
                collect_from_obj(sub, &mut vals);
            } else if let Some(s) = obj.get(nested).and_then(|x| x.as_str())
                && s.trim_start().starts_with('{')
                && let Ok(parsed) = json::parse(s)
                && let Some(sub) = parsed.as_object()
            {
                collect_from_obj(sub, &mut vals);
            }
        }
    }
    vals
}

fn sql_quote_string_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

fn format_clickhouse_param_value(
    raw: &str,
    ch_type: &str,
    inside_parens: bool,
) -> std::result::Result<String, String> {
    let t = ch_type.trim();
    let t_low = t.to_ascii_lowercase();
    if let Some(inner) = t
        .strip_prefix("Nullable(")
        .or_else(|| t.strip_prefix("nullable("))
        .and_then(|s| s.strip_suffix(')'))
    {
        if raw == "\\N" || raw.eq_ignore_ascii_case("null") {
            return Ok("NULL".into());
        }
        return format_clickhouse_param_value(raw, inner, inside_parens);
    }
    if let Some(inner) = t
        .strip_prefix("LowCardinality(")
        .or_else(|| t.strip_prefix("lowcardinality("))
        .and_then(|s| s.strip_suffix(')'))
    {
        return format_clickhouse_param_value(raw, inner, inside_parens);
    }
    if let Some(inner) = t
        .strip_prefix("Array(")
        .or_else(|| t.strip_prefix("array("))
        .and_then(|s| s.strip_suffix(')'))
    {
        let trimmed = raw.trim();
        let elems: Vec<String> = if trimmed.starts_with('[') && trimmed.ends_with(']') {
            let parsed = json::parse(trimmed)
                .map_err(|e| format!("invalid Array parameter '{raw}': {e}"))?;
            let Some(arr) = parsed.as_array() else {
                return Err(format!("invalid Array parameter '{raw}'"));
            };
            let mut out = Vec::with_capacity(arr.len());
            for it in arr {
                let s = match it {
                    JsonValue::String(s) => s.clone(),
                    JsonValue::Int(i) => i.to_string(),
                    JsonValue::Float(f) => format!("{f}"),
                    JsonValue::Bool(b) => b.to_string(),
                    JsonValue::Null => "\\N".into(),
                    o => o.to_canonical_string(),
                };
                out.push(format_clickhouse_param_value(&s, inner, false)?);
            }
            out
        } else if trimmed.is_empty() {
            Vec::new()
        } else {
            let mut out = Vec::new();
            for part in trimmed.split(',') {
                out.push(format_clickhouse_param_value(part.trim(), inner, false)?);
            }
            out
        };
        let body = elems.join(", ");
        return Ok(if inside_parens {
            body
        } else {
            format!("({body})")
        });
    }
    match t_low.as_str() {
        "int8" | "int16" | "int32" | "int64" | "int128" | "int256" | "int" | "integer"
        | "bigint" => {
            let v = raw
                .trim()
                .parse::<i64>()
                .map_err(|_| format!("invalid integer parameter value '{raw}' for type {ch_type}"))?;
            Ok(v.to_string())
        }
        "uint8" | "uint16" | "uint32" | "uint64" | "uint128" | "uint256" => {
            let v = raw
                .trim()
                .parse::<u64>()
                .map_err(|_| format!("invalid unsigned integer value '{raw}' for type {ch_type}"))?;
            Ok(v.to_string())
        }
        "float32" | "float64" | "float" | "double" => {
            let v = raw
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .ok_or_else(|| format!("invalid float parameter value '{raw}' for type {ch_type}"))?;
            Ok(format!("{v}"))
        }
        "bool" | "boolean" => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "1" => Ok("TRUE".into()),
            "false" | "0" => Ok("FALSE".into()),
            _ => Err(format!("invalid boolean parameter value '{raw}'")),
        },
        "identifier" => {
            let trimmed = raw.trim();
            if trimmed.is_empty()
                || !trimmed
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
            {
                return Err(format!("invalid Identifier parameter value '{raw}'"));
            }
            Ok(trimmed.to_string())
        }
        _ if t_low.starts_with("decimal") => {
            let v = raw
                .trim()
                .parse::<f64>()
                .ok()
                .filter(|f| f.is_finite())
                .ok_or_else(|| format!("invalid decimal parameter value '{raw}'"))?;
            Ok(format!("{v}"))
        }
        _ => Ok(sql_quote_string_literal(raw)),
    }
}

fn extract_clickhouse_query_params(query: &str) -> BTreeMap<String, String> {
    let mut params = BTreeMap::new();
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            let kd = url_decode(k);
            if let Some(name) = kd.strip_prefix("param_")
                && !name.is_empty()
            {
                params.insert(name.to_string(), url_decode(v));
            }
        }
    }
    params
}

/// Safely substitute ClickHouse HTTP `{param:Type}` and `%(param)s` placeholders from `?param_*`
/// query params ONLY outside SQL string literals & line comments (100% SQL-injection safe!).
fn substitute_clickhouse_params(
    sql: &str,
    params: &BTreeMap<String, String>,
) -> std::result::Result<String, String> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len + 64);
    let mut i = 0usize;
    let mut in_single = false;
    let mut in_double = false;

    while i < len {
        let b = bytes[i];
        if in_single {
            if b == b'\'' {
                out.push('\'');
                if i + 1 < len && bytes[i + 1] == b'\'' {
                    out.push('\'');
                    i += 2;
                    continue;
                }
                in_single = false;
                i += 1;
                continue;
            }
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if in_double {
            if b == b'"' {
                out.push('"');
                if i + 1 < len && bytes[i + 1] == b'"' {
                    out.push('"');
                    i += 2;
                    continue;
                }
                in_double = false;
                i += 1;
                continue;
            }
            let ch = sql[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            while i < len && bytes[i] != b'\n' {
                let ch = sql[i..].chars().next().unwrap();
                out.push(ch);
                i += ch.len_utf8();
            }
            continue;
        }
        if b == b'\'' {
            in_single = true;
            out.push('\'');
            i += 1;
            continue;
        }
        if b == b'"' {
            in_double = true;
            out.push('"');
            i += 1;
            continue;
        }
        if b == b'{' {
            let mut j = i + 1;
            while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j > i + 1 && j < len && bytes[j] == b':' {
                let pname = &sql[i + 1..j];
                let type_start = j + 1;
                let mut k = type_start;
                let mut paren_depth = 0usize;
                while k < len {
                    match bytes[k] {
                        b'(' => paren_depth += 1,
                        b')' => paren_depth = paren_depth.saturating_sub(1),
                        b'}' if paren_depth == 0 => break,
                        _ => {}
                    }
                    k += 1;
                }
                if k < len && bytes[k] == b'}' && k > type_start {
                    let ch_type = &sql[type_start..k];
                    let raw = params
                        .get(pname)
                        .ok_or_else(|| format!("Query parameter '{pname}' was not set"))?;
                    let prev_is_lparen = out.trim_end().ends_with('(');
                    let formatted = format_clickhouse_param_value(raw, ch_type, prev_is_lparen)?;
                    out.push_str(&formatted);
                    i = k + 1;
                    continue;
                }
            }
        }
        if b == b'%' && i + 2 < len && bytes[i + 1] == b'(' {
            let mut j = i + 2;
            while j < len && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
                j += 1;
            }
            if j > i + 2
                && j + 1 < len
                && bytes[j] == b')'
                && bytes[j + 1] == b's'
                && (j + 2 == len
                    || !(bytes[j + 2].is_ascii_alphanumeric() || bytes[j + 2] == b'_'))
            {
                let pname = &sql[i + 2..j];
                let raw = params
                    .get(pname)
                    .ok_or_else(|| format!("Query parameter '{pname}' was not set"))?;
                out.push_str(&sql_quote_string_literal(raw));
                i = j + 2;
                continue;
            }
        }
        let ch = sql[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    Ok(out)
}

fn strip_trailing_clickhouse_format(sql: &str) -> (String, Option<String>) {
    let trimmed = sql.trim_end().trim_end_matches(';').trim_end();
    let bytes = trimmed.as_bytes();
    let mut end = bytes.len();
    while end > 0 && !bytes[end - 1].is_ascii_whitespace() {
        end -= 1;
    }
    let fmt_token = &trimmed[end..];
    if fmt_token.is_empty()
        || !fmt_token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return (sql.to_string(), None);
    }
    let before_fmt = trimmed[..end].trim_end();
    let mut kw_start = before_fmt.len();
    let bf_bytes = before_fmt.as_bytes();
    while kw_start > 0 && !bf_bytes[kw_start - 1].is_ascii_whitespace() {
        kw_start -= 1;
    }
    if before_fmt[kw_start..].eq_ignore_ascii_case("FORMAT") && kw_start > 0 {
        return (
            before_fmt[..kw_start].trim_end().to_string(),
            Some(fmt_token.to_string()),
        );
    }
    (sql.to_string(), None)
}
