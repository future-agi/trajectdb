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

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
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
use crate::cluster::rebalancer::{
    ActiveMigration, RebalancePhase, ShardLoadSample, SkewDetector, SkewDetectorConfig, SkewReport,
};
use crate::cluster::sharding::{
    canonical_shard_key, span_partition_key, ConsistentHashRing, DEFAULT_VNODES_PER_SHARD,
};
use crate::cluster::shuffle::{
    choose_distributed_join_strategy, DistributedAggSpec, DistributedJoinPlannerConfig,
    DistributedJoinStrategy, DistributedSpillAggregator, DistributedSpillAggregatorConfig,
    RelationStats, ShuffleExchange, ShuffleJoinKind, DEFAULT_BROADCAST_THRESHOLD_BYTES,
};
use crate::codec::arrow_parquet::{
    stream_arrow_ipc_chunks, stream_merged_arrow_ipc, stream_zstd_parquet_chunks,
};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::KeyRing;
use crate::crypto::blake3;
use crate::crypto::tls::{connect_tls_client, MaybeTlsStream, TlsClientConfig, TlsServerConfig};
use crate::error::{DbError, Result};
use crate::model::eval::EvalScore;
use crate::model::ids::{now_unix_nanos, SpanId, TraceId};
use crate::model::span::Span;
use crate::query::spill::SortSpec;
use crate::server::http::{
    read_http_request_from_reader, update_socket_deadline, wake_blocking_listener,
    write_http_response, HttpRequest, HttpResponse,
};

const MAX_KEEPALIVE_REQUESTS: usize = 1000;
const KEEPALIVE_IDLE_TIMEOUT: Duration = Duration::from_secs(30);
const SHARD_POOL_IDLE_TTL: Duration = Duration::from_secs(25);
const MAX_FANOUT_WORKERS: usize = 32;
const SHARD_POOL_MAX_PER_ENDPOINT: usize = 32;
const SHARD_RPC_TIMEOUT: Duration = Duration::from_secs(60);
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
    /// Working-memory budget in bytes for out-of-core Coordinator spill merges & Grace hash joins
    /// (default `256 MiB`).
    pub coordinator_memory_limit_bytes: usize,
    /// Size threshold in bytes below which the cost-based distributed join planner broadcasts the
    /// smaller relation instead of hash-shuffling both sides (default `16 MiB`).
    pub broadcast_join_threshold_bytes: usize,
    /// Optional KMS `KeyRing` used to encrypt out-of-core Coordinator NVMe spill files (`TAE2`).
    pub spill_key_ring: Option<KeyRing>,
    /// Threshold & anti-oscillation configuration for autonomous hot-shard [`SkewDetector`].
    pub skew_detector_config: SkewDetectorConfig,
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
            coordinator_memory_limit_bytes: 256 * 1024 * 1024,
            broadcast_join_threshold_bytes: DEFAULT_BROADCAST_THRESHOLD_BYTES,
            spill_key_ring: None,
            skew_detector_config: SkewDetectorConfig::default(),
        }
    }

    pub fn with_state_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.state_dir = Some(dir.into());
        self
    }

    pub fn with_coordinator_memory_limit_bytes(mut self, bytes: usize) -> Self {
        self.coordinator_memory_limit_bytes = bytes;
        self
    }

    pub fn with_broadcast_join_threshold_bytes(mut self, bytes: usize) -> Self {
        self.broadcast_join_threshold_bytes = bytes;
        self
    }

    pub fn with_spill_key_ring(mut self, key_ring: KeyRing) -> Self {
        self.spill_key_ring = Some(key_ring);
        self
    }

    pub fn with_skew_detector_config(mut self, cfg: SkewDetectorConfig) -> Self {
        self.skew_detector_config = cfg;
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

    fn clear(&self) {
        if let Ok(mut map) = self.idle.lock() {
            map.clear();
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
            let _ = tls_stream.set_read_timeout(Some(SHARD_RPC_TIMEOUT));
            let _ = tls_stream.set_write_timeout(Some(SHARD_RPC_TIMEOUT));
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
            crate::storage::kernel_io::tune_tcp_stream(&tcp);
            let _ = tcp.set_read_timeout(Some(SHARD_RPC_TIMEOUT));
            let _ = tcp.set_write_timeout(Some(SHARD_RPC_TIMEOUT));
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
    coordinator_memory_limit_bytes: usize,
    broadcast_join_threshold_bytes: usize,
    spill_key_ring: Option<KeyRing>,
    skew_detector: RwLock<SkewDetector>,
    /// Monotonic routing epoch lock: writers hold read lock while registering in `in_flight_by_epoch`
    /// AND snapshotting `(ring, dual_write_target)` atomically; rebalance transitions hold write lock
    /// to update routing & bump epoch -> mathematically eliminates ALL write-quiescence races!
    route_epoch: RwLock<u64>,
    in_flight_by_epoch: Mutex<BTreeMap<u64, usize>>,
    /// Monotonic mutation epoch bumped on EVERY write, DDL, admin flush/compact, or `SYSTEM DROP MARK CACHE`
    /// so the bounded coordinator query cache is 100% linearizable with zero stale reads!
    cache_epoch: AtomicU64,
    query_cache: RwLock<CoordQueryCache>,
}

const COORD_QUERY_CACHE_MAX_ENTRIES: usize = 256;
const COORD_QUERY_CACHE_MAX_BYTES: usize = 32 * 1024 * 1024;
const COORD_QUERY_CACHE_MAX_ENTRY_BYTES: usize = 2 * 1024 * 1024;
const COORD_QUERY_CACHE_TTL: Duration = Duration::from_secs(300);

#[derive(Clone)]
struct CoordQueryCacheEntry {
    epoch: u64,
    inserted_at: Instant,
    approx_bytes: usize,
    result: MergedQueryResult,
}

#[derive(Default)]
struct CoordQueryCache {
    entries: HashMap<String, CoordQueryCacheEntry>,
    order: std::collections::VecDeque<String>,
    total_bytes: usize,
}

impl CoordQueryCache {
    fn clear(&mut self) {
        self.entries.clear();
        self.order.clear();
        self.total_bytes = 0;
    }

    fn insert(&mut self, key: String, entry: CoordQueryCacheEntry) {
        if entry.approx_bytes > COORD_QUERY_CACHE_MAX_ENTRY_BYTES {
            return;
        }
        if let Some(old) = self.entries.remove(&key) {
            self.total_bytes = self.total_bytes.saturating_sub(old.approx_bytes);
        }
        while (self.entries.len() >= COORD_QUERY_CACHE_MAX_ENTRIES
            || self.total_bytes.saturating_add(entry.approx_bytes) > COORD_QUERY_CACHE_MAX_BYTES)
            && let Some(evict_k) = self.order.pop_front()
        {
            if let Some(old) = self.entries.remove(&evict_k) {
                self.total_bytes = self.total_bytes.saturating_sub(old.approx_bytes);
            }
        }
        self.total_bytes = self.total_bytes.saturating_add(entry.approx_bytes);
        self.entries.insert(key.clone(), entry);
        self.order.push_back(key);
    }
}

type DualWriteTarget = (u32, Vec<String>, ConsistentHashRing);

/// Atomic epoch-bound write guard: decrements its exact `in_flight_by_epoch[epoch]` count on drop
/// AND bumps `cache_epoch` on both entry and exit to keep the query cache strictly linearizable.
struct WriteEpochGuard<'a> {
    map: &'a Mutex<BTreeMap<u64, usize>>,
    cache_epoch: &'a AtomicU64,
    epoch: u64,
}

impl Drop for WriteEpochGuard<'_> {
    fn drop(&mut self) {
        self.cache_epoch.fetch_add(1, Ordering::AcqRel);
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

struct CacheInvalidateGuard<'a>(&'a CoordinatorState);

impl Drop for CacheInvalidateGuard<'_> {
    fn drop(&mut self) {
        self.0.invalidate_query_cache();
    }
}

impl CoordinatorState {
    /// Bump mutation epoch and clear the coordinator distributed query cache immediately.
    pub fn invalidate_query_cache(&self) {
        self.cache_epoch.fetch_add(1, Ordering::AcqRel);
        if let Ok(mut c) = self.query_cache.write() {
            c.clear();
        }
    }

    /// Bracket an admin/rebalance operation with cache-epoch bumps on both entry and exit
    /// WITHOUT registering in `in_flight_by_epoch` (so live rebalance cutover never self-deadlocks!).
    fn enter_cache_invalidation_guard(&self) -> CacheInvalidateGuard<'_> {
        self.invalidate_query_cache();
        CacheInvalidateGuard(self)
    }

    #[inline]
    fn current_cache_epoch(&self) -> u64 {
        self.cache_epoch
            .load(Ordering::Acquire)
            .wrapping_add(self.routed_writes.load(Ordering::Acquire).wrapping_mul(1_000_003))
    }

    /// Effective outbound TLS/mTLS client config for inter-shard HTTP & Arrow Shuffle RPCs.
    pub fn effective_client_tls(&self) -> Option<&TlsClientConfig> {
        self.mtls_client.as_ref().or(self.client_tls.as_ref())
    }

    /// Configured Coordinator working-memory budget before NVMe spill engages (default `256 MiB`).
    pub fn coordinator_memory_limit_bytes(&self) -> usize {
        self.coordinator_memory_limit_bytes
    }

    /// Configured broadcast join threshold in bytes (default `16 MiB`).
    pub fn broadcast_join_threshold_bytes(&self) -> usize {
        self.broadcast_join_threshold_bytes
    }

    /// Resolve the base directory for NVMe spill operators (`SpillDir` / `SecureSpillDir` append
    /// `.spill/` internally, so `state_dir` is returned directly without double-appending `.spill`).
    /// Fallback temp spill directories are created with `0700` permissions on Unix.
    fn resolve_spill_base_dir(&self) -> Result<PathBuf> {
        if let Some(ref d) = self.state_dir {
            fs::create_dir_all(d)?;
            return Ok(d.clone());
        }
        let fallback =
            std::env::temp_dir().join(format!("trajectdb-coord-spill-{}", std::process::id()));
        fs::create_dir_all(&fallback)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = fs::set_permissions(&fallback, fs::Permissions::from_mode(0o700));
        }
        Ok(fallback)
    }

    /// Build a [`DistributedJoinPlannerConfig`] reflecting this Coordinator's memory budget,
    /// broadcast join threshold, spill directory, and optional KMS spill `KeyRing`.
    pub fn distributed_join_planner_config(&self) -> DistributedJoinPlannerConfig {
        let spill_dir = Some(self.resolve_spill_base_dir().unwrap_or_else(|_| {
            self.state_dir.clone().unwrap_or_else(|| {
                std::env::temp_dir().join(format!("trajectdb-coord-spill-{}", std::process::id()))
            })
        }));
        DistributedJoinPlannerConfig {
            broadcast_threshold_bytes: self.broadcast_join_threshold_bytes,
            memory_limit_bytes: self.coordinator_memory_limit_bytes,
            spill_dir,
            spill_key_ring: self.spill_key_ring.clone(),
            max_fanin_bytes: self.max_fanin_bytes,
            ..DistributedJoinPlannerConfig::default()
        }
    }

    /// Select between [`DistributedJoinStrategy::BroadcastJoin`] and
    /// [`DistributedJoinStrategy::RepartitionedGraceShuffleJoin`] using this Coordinator's live
    /// `broadcast_join_threshold_bytes` and `coordinator_memory_limit_bytes`.
    pub fn choose_distributed_join_strategy(
        &self,
        left: &RelationStats,
        right: &RelationStats,
        join_kind: ShuffleJoinKind,
    ) -> DistributedJoinStrategy {
        let cfg = self.distributed_join_planner_config();
        choose_distributed_join_strategy(left, right, join_kind, &cfg)
    }

    /// Construct a bounded-RAM [`DistributedSpillAggregator`] wired with this Coordinator's
    /// `coordinator_memory_limit_bytes`, NVMe spill directory, and optional KMS `KeyRing`.
    pub fn new_spill_aggregator(
        &self,
        group_key_col_indices: Vec<usize>,
        group_key_names: Vec<String>,
        aggs: Vec<DistributedAggSpec>,
        order_by: Vec<SortSpec>,
        limit: Option<usize>,
        offset: usize,
    ) -> Result<DistributedSpillAggregator> {
        let spill_dir = self.resolve_spill_base_dir()?;
        let mut cfg = DistributedSpillAggregatorConfig::new(
            spill_dir,
            self.coordinator_memory_limit_bytes,
            group_key_col_indices,
            group_key_names,
            aggs,
        );
        cfg.key_ring = self.spill_key_ring.clone();
        cfg.order_by = order_by;
        cfg.limit = limit;
        cfg.offset = offset;
        cfg.max_fanin_bytes = self.max_fanin_bytes.max(cfg.max_fanin_bytes);
        Ok(DistributedSpillAggregator::new(cfg))
    }

    /// Evaluate per-shard load samples with the Coordinator's [`SkewDetector`] at the current time
    /// and return a full [`SkewReport`] (including any recommended [`SplitPlan`]).
    pub fn evaluate_shard_skew(&self, samples: &[ShardLoadSample]) -> SkewReport {
        self.evaluate_shard_skew_at(samples, now_unix_nanos())
    }

    /// Evaluate per-shard load samples with an explicit timestamp (deterministic testing & replay).
    pub fn evaluate_shard_skew_at(&self, samples: &[ShardLoadSample], now_ns: u64) -> SkewReport {
        match self.skew_detector.read() {
            Ok(det) => det.evaluate(samples, now_ns),
            Err(_) => SkewDetector::new(SkewDetectorConfig::default()).evaluate(samples, now_ns),
        }
    }

    /// Record a completed online shard split so anti-oscillation cooldown engages.
    pub fn record_shard_split_completed(&self, source_shard_id: u32, completed_at_ns: u64) {
        if let Ok(mut det) = self.skew_detector.write() {
            det.record_split_completed(source_shard_id, completed_at_ns);
        }
    }

    /// Replace the Coordinator's [`SkewDetectorConfig`].
    pub fn update_skew_detector_config(&self, cfg: SkewDetectorConfig) {
        if let Ok(mut det) = self.skew_detector.write() {
            *det = SkewDetector::new(cfg);
        }
    }

    /// Atomically register an in-flight writer under the current routing epoch AND snapshot
    /// `(ConsistentHashRing, Option<DualWriteTarget>)` under the same `route_epoch` read lock!
    fn enter_write_snapshot(
        &self,
    ) -> std::result::Result<(WriteEpochGuard<'_>, ConsistentHashRing, Option<DualWriteTarget>), String>
    {
        self.cache_epoch.fetch_add(1, Ordering::AcqRel);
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
            cache_epoch: &self.cache_epoch,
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

    /// Configured Coordinator working-memory budget before NVMe spill engages (default `256 MiB`).
    pub fn coordinator_memory_limit_bytes(&self) -> usize {
        self.state.coordinator_memory_limit_bytes()
    }

    /// Configured broadcast join threshold in bytes (default `16 MiB`).
    pub fn broadcast_join_threshold_bytes(&self) -> usize {
        self.state.broadcast_join_threshold_bytes()
    }

    /// Build a [`DistributedJoinPlannerConfig`] reflecting this Coordinator's configuration.
    pub fn distributed_join_planner_config(&self) -> DistributedJoinPlannerConfig {
        self.state.distributed_join_planner_config()
    }

    /// Cost-based distributed join planner (`BroadcastJoin` vs `RepartitionedGraceShuffleJoin`).
    pub fn choose_distributed_join_strategy(
        &self,
        left: &RelationStats,
        right: &RelationStats,
        join_kind: ShuffleJoinKind,
    ) -> DistributedJoinStrategy {
        self.state
            .choose_distributed_join_strategy(left, right, join_kind)
    }

    /// Construct a bounded-RAM [`DistributedSpillAggregator`] wired with this Coordinator's
    /// `coordinator_memory_limit_bytes` and optional KMS `KeyRing`.
    pub fn new_spill_aggregator(
        &self,
        group_key_col_indices: Vec<usize>,
        group_key_names: Vec<String>,
        aggs: Vec<DistributedAggSpec>,
        order_by: Vec<SortSpec>,
        limit: Option<usize>,
        offset: usize,
    ) -> Result<DistributedSpillAggregator> {
        self.state.new_spill_aggregator(
            group_key_col_indices,
            group_key_names,
            aggs,
            order_by,
            limit,
            offset,
        )
    }

    /// Evaluate per-shard load samples with the Coordinator's [`SkewDetector`].
    pub fn evaluate_shard_skew(&self, samples: &[ShardLoadSample]) -> SkewReport {
        self.state.evaluate_shard_skew(samples)
    }

    /// Evaluate per-shard load samples with an explicit timestamp.
    pub fn evaluate_shard_skew_at(&self, samples: &[ShardLoadSample], now_ns: u64) -> SkewReport {
        self.state.evaluate_shard_skew_at(samples, now_ns)
    }

    /// Record a completed online shard split to engage anti-oscillation cooldown.
    pub fn record_shard_split_completed(&self, source_shard_id: u32, completed_at_ns: u64) {
        self.state
            .record_shard_split_completed(source_shard_id, completed_at_ns);
    }

    /// Update the Coordinator's [`SkewDetectorConfig`].
    pub fn update_skew_detector_config(&self, cfg: SkewDetectorConfig) {
        self.state.update_skew_detector_config(cfg);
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
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        self.state.pool.clear();
        if self.join.is_some() {
            wake_blocking_listener(&self.addr);
        }
        if self.health_join.is_some()
            && let Some(ref ha) = self.health_addr
        {
            wake_blocking_listener(ha);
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

impl Drop for CoordinatorHandle {
    fn drop(&mut self) {
        self.draining.store(true, Ordering::SeqCst);
        self.shutdown.store(true, Ordering::SeqCst);
        self.state.pool.clear();
        if self.join.is_some() {
            wake_blocking_listener(&self.addr);
        }
        if self.health_join.is_some()
            && let Some(ref ha) = self.health_addr
        {
            wake_blocking_listener(ha);
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
        if let Some(j) = self.health_join.take() {
            let _ = j.join();
        }
    }
}

/// Parse `--shards` CLI spec: `"0=http://127.0.0.1:5001|http://127.0.0.1:5002,1=http://127.0.0.1:5003"`.
pub fn parse_shard_spec(spec: &str) -> Result<ConsistentHashRing> {
    let mut ring = ConsistentHashRing::new(DEFAULT_VNODES_PER_SHARD);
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
    listener.set_nonblocking(false)?;

    let health_listener = if let Some(ref ha) = cfg.health_bind_addr {
        let hl = TcpListener::bind(ha)?;
        hl.set_nonblocking(false)?;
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
        coordinator_memory_limit_bytes: cfg.coordinator_memory_limit_bytes.max(32 * 1024),
        broadcast_join_threshold_bytes: cfg.broadcast_join_threshold_bytes,
        spill_key_ring: cfg.spill_key_ring,
        skew_detector: RwLock::new(SkewDetector::new(cfg.skew_detector_config)),
        route_epoch: RwLock::new(1),
        in_flight_by_epoch: Mutex::new(BTreeMap::new()),
        cache_epoch: AtomicU64::new(1),
        query_cache: RwLock::new(CoordQueryCache::default()),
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
                            let _ = s.set_read_timeout(Some(Duration::from_secs(30)));
                            let _ = s.set_write_timeout(Some(Duration::from_secs(30)));
                            let transport = match tls_c {
                                Some(tcfg) => match tcfg.accept_with_deadline(
                                    s,
                                    Instant::now() + Duration::from_secs(30),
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
                                if sd_h.load(Ordering::Acquire) {
                                    drop(s);
                                    break;
                                }
                                crate::storage::kernel_io::tune_tcp_stream(&s);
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
                            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                            Err(e) => {
                                if sd_h.load(Ordering::Acquire) {
                                    break;
                                }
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

    // Main resilient blocking accept loop (zero 5ms polling sleep; woken instantaneously on shutdown!)
    let sd_a = shutdown.clone();
    let join = thread::Builder::new()
        .name("trajectdb-coord-accept".into())
        .spawn(move || {
            while !sd_a.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        if sd_a.load(Ordering::Acquire) {
                            drop(stream);
                            break;
                        }
                        crate::storage::kernel_io::tune_tcp_stream(&stream);
                        if let Err(mpsc::TrySendError::Full(s)) = tx.try_send(stream) {
                            let _ = ov_tx.try_send(s);
                        }
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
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
            && let Ok(mut ep_w) = state.route_epoch.write()
            && let Ok(mut mig_w) = state.active_migration.write()
            && let Ok(mut ring_w) = state.ring.write()
            && cat.epoch > state.synced_catalog_epoch.load(Ordering::Acquire)
        {
            if new_ring.shard_count() > 0 {
                *ring_w = new_ring;
            }
            // Synchronize distributed rebalance dual-write coordination across sibling coordinators!
            if let Some(dw_raw) = cat.metadata.get("rebalance.dual_write")
                && let Ok(dw_val) = json::parse(dw_raw)
            {
                let dw_active = dw_val
                    .get("active")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                if dw_active {
                    if let Some(new_sid) = dw_val.get("shard_id").and_then(|v| v.as_u64())
                        && let Some(raw_eps) = dw_val.get("endpoints").and_then(|v| v.as_array())
                    {
                        let new_sid = new_sid as u32;
                        if !cat.shards.contains_key(&new_sid) {
                            let mut norm_eps = Vec::new();
                            for item in raw_eps {
                                if let Some(raw) = item.as_str()
                                    && let Some(norm) =
                                        normalize_valid_endpoint(raw, require_https_shards)
                                {
                                    norm_eps.push(norm);
                                }
                            }
                            if !norm_eps.is_empty() {
                                let already_same = mig_w.as_ref().is_some_and(|m| {
                                    m.dual_write_active && m.new_shard_id == new_sid
                                });
                                if !already_same {
                                    let mut t_ring = ring_w.clone();
                                    t_ring.add_shard(new_sid, norm_eps.clone());
                                    *mig_w = Some(ActiveMigration::new(new_sid, norm_eps, t_ring));
                                }
                            }
                        }
                    }
                } else if let Some(ref mut mig) = *mig_w
                    && mig.dual_write_active
                {
                    mig.dual_write_active = false;
                }
            } else if let Some(ref mut mig) = *mig_w
                && mig.dual_write_active
                && cat.shards.contains_key(&mig.new_shard_id)
            {
                mig.dual_write_active = false;
            }
            *ep_w = ep_w.saturating_add(1);
            state.cache_epoch.fetch_add(1, Ordering::AcqRel);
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

fn extract_span_json_partition_key(sp: &JsonValue) -> String {
    let tid = sp.get("trace_id").and_then(|v| v.as_str());
    let pid = sp
        .get("project_id")
        .and_then(|v| v.as_str())
        .or_else(|| {
            sp.get("attributes")
                .and_then(|a| {
                    a.get("project_id")
                        .or_else(|| a.get("org_id"))
                        .or_else(|| a.get("workspace_id"))
                })
                .and_then(|v| v.as_str())
        });
    span_partition_key(tid, pid).unwrap_or_else(|| TraceId::new_random().to_hex())
}

fn extract_span_partition_key(sp: &Span) -> String {
    let tid = if sp.trace_id != TraceId::ZERO {
        Some(sp.trace_id.to_hex())
    } else {
        None
    };
    let pid = sp
        .attributes
        .get("project_id")
        .or_else(|| sp.attributes.get("org_id"))
        .or_else(|| sp.attributes.get("workspace_id"))
        .and_then(|v| v.as_str());
    span_partition_key(tid.as_deref(), pid).unwrap_or_else(|| TraceId::new_random().to_hex())
}

fn shard_has_physical_custom_table(
    state: &CoordinatorState,
    shard_eps: &[String],
    table_lower: &str,
    fwd_hdrs: &[(String, String)],
) -> bool {
    if table_lower.is_empty()
        || !table_lower
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_')
    {
        return false;
    }
    let mut payload = BTreeMap::new();
    payload.insert(
        "sql".into(),
        JsonValue::String(format!(
            "SELECT name FROM system.tables WHERE name = '{table_lower}'"
        )),
    );
    let body = JsonValue::Object(payload).to_canonical_string();
    let mut hdrs = fwd_hdrs.to_vec();
    hdrs.push(("Content-Type".into(), "application/json".into()));
    if let Ok((200, resp_bytes)) = send_with_safe_failover(
        state,
        shard_eps,
        "POST",
        "/api/v1/query",
        body.as_bytes(),
        &hdrs,
        true,
        64 * 1024,
    ) && let Ok(resp_str) = std::str::from_utf8(&resp_bytes)
        && let Ok(v) = json::parse(resp_str)
        && let Some(rows) = v.get("rows").and_then(|r| r.as_array())
    {
        return !rows.is_empty();
    }
    false
}

fn custom_table_row_shard_key(target_lower: &str, row: &JsonValue) -> Option<String> {
    if let Some(tid) = row
        .get("trace_id")
        .and_then(|v| v.as_str())
        .filter(|s| !s.trim().is_empty())
    {
        return Some(canonical_shard_key(tid));
    }
    match target_lower {
        "traces" => row
            .get("id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(canonical_shard_key),
        "trace_sessions" => row
            .get("trace_session_id")
            .or_else(|| row.get("id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(canonical_shard_key),
        "end_users" => row
            .get("end_user_id")
            .or_else(|| row.get("id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(canonical_shard_key),
        "trajectory_items" => row
            .get("item_hash")
            .or_else(|| row.get("scope_id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(canonical_shard_key),
        "model_hub_cell" | "usage_apicalllog" => row
            .get("id")
            .or_else(|| row.get("project_id"))
            .and_then(|v| v.as_str())
            .filter(|s| !s.trim().is_empty())
            .map(canonical_shard_key),
        _ => None,
    }
}

/// Evaluate a constant SQL literal expression inside `INSERT INTO ... VALUES (...)`.
fn eval_const_insert_expr(expr: &crate::query::ast::Expr) -> Option<JsonValue> {
    use crate::query::ast::{Expr, Literal};
    match expr {
        Expr::Literal(Literal::Null) => Some(JsonValue::Null),
        Expr::Literal(Literal::Bool(b)) => Some(JsonValue::Bool(*b)),
        Expr::Literal(Literal::Int(i)) => Some(JsonValue::Int(*i)),
        Expr::Literal(Literal::Float(f)) => Some(JsonValue::Float(*f)),
        Expr::Literal(Literal::Str(s)) => Some(JsonValue::String(s.clone())),
        Expr::UnaryNeg(inner) => match eval_const_insert_expr(inner)? {
            JsonValue::Int(i) => Some(JsonValue::Int(i.saturating_neg())),
            JsonValue::Float(f) => Some(JsonValue::Float(-f)),
            _ => None,
        },
        Expr::Function { name, args }
            if matches!(name.as_str(), "TOUUID" | "TOSTRING") && args.len() == 1 =>
        {
            eval_const_insert_expr(&args[0])
        }
        Expr::Function { name, args } if name == "ARRAY" => {
            let mut elems = Vec::with_capacity(args.len());
            for a in args {
                elems.push(eval_const_insert_expr(a)?);
            }
            Some(JsonValue::Array(elems))
        }
        _ => None,
    }
}

/// Route a SQL `INSERT INTO <table> [(cols...)] VALUES (...), (...)` statement across shards via
/// consistent hashing (`trace_id` / `project_id` / table shard key) so SQL `INSERT INTO` works
/// seamlessly on multi-shard Coordinator clusters over HTTP, ClickHouse HTTP, and Native TCP!
fn try_route_sql_insert(
    state: &CoordinatorState,
    req: &HttpRequest,
    sql_text: &str,
    fwd_hdrs: &[(String, String)],
) -> Option<HttpResponse> {
    let Ok(crate::query::ast::Statement::InsertInto {
        table,
        columns,
        values,
    }) = crate::query::parser::parse_query(sql_text)
    else {
        return None;
    };
    if values.is_empty() {
        return Some(HttpResponse::json(
            200,
            r#"{"columns":["status","affected_rows"],"row_count":1,"rows":[["INSERT",0]]}"#
                .into(),
        ));
    }
    let col_names: Vec<String> = if !columns.is_empty() {
        columns
    } else {
        let safe_table = table
            .rsplit('.')
            .next()
            .unwrap_or(&table)
            .trim_matches(|c| c == '`' || c == '"');
        let desc_sql = format!("DESCRIBE TABLE {safe_table}");
        match execute_scatter_gather_sql(state, &desc_sql, None, fwd_hdrs) {
            Ok(merged) => MergedQueryResult::take_positional_rows(&merged.columns, merged.rows)
                .into_iter()
                .filter_map(|r| r.first().and_then(|v| v.as_str()).map(|s| s.to_string()))
                .collect(),
            Err((code, msg)) => return Some(HttpResponse::error_json(code, &msg)),
        }
    };
    let mut rows_ndjson = String::new();
    for val_row in &values {
        if val_row.len() != col_names.len() {
            return Some(HttpResponse::error_json(
                400,
                &format!(
                    "INSERT column count ({}) does not match VALUES count ({})",
                    col_names.len(),
                    val_row.len()
                ),
            ));
        }
        let mut obj = BTreeMap::new();
        for (col, expr) in col_names.iter().zip(val_row.iter()) {
            let Some(jv) = eval_const_insert_expr(expr) else {
                // Fallback: non-constant expression -> acquire write-epoch snapshot so
                // `CoordQueryCache` is invalidated and rebalance cutover/dual-write is respected!
                let (_write_guard, ring, dual) = match state.enter_write_snapshot() {
                    Ok(v) => v,
                    Err(e) => return Some(HttpResponse::error_json(500, &e)),
                };
                let mut shards: Vec<(u32, Vec<String>)> = ring
                    .all_shards()
                    .into_iter()
                    .map(|s| (s.shard_id, s.endpoints.clone()))
                    .collect();
                shards.sort_by_key(|(sid, _)| *sid);
                if shards.is_empty() {
                    return Some(HttpResponse::error_json(
                        503,
                        "no shards configured in coordinator",
                    ));
                }
                let primary_sid = shards[0].0;
                let primary_eps = &shards[0].1;
                let mut q_obj = BTreeMap::new();
                q_obj.insert("query".into(), JsonValue::String(sql_text.to_string()));
                let q_body = JsonValue::Object(q_obj).to_canonical_string().into_bytes();
                let sh_hdrs = derive_shard_headers(fwd_hdrs, primary_sid);
                return Some(
                    match send_with_safe_failover(
                        state,
                        primary_eps,
                        "POST",
                        "/api/v1/query",
                        &q_body,
                        &sh_hdrs,
                        false,
                        state.max_fanin_bytes,
                    ) {
                        Ok((st, b)) => {
                            if (200..300).contains(&st) {
                                state.routed_writes.fetch_add(1, Ordering::Relaxed);
                                // If a live rebalance dual-write is active and a constant trace_id
                                // routes to the target shard, dual-write to the target shard too!
                                if let Some((new_sid, new_eps, target_ring)) = dual
                                    && new_sid != primary_sid
                                {
                                    let target_low = table
                                        .rsplit('.')
                                        .next()
                                        .unwrap_or(&table)
                                        .trim_matches(|c| c == '`' || c == '"')
                                        .to_ascii_lowercase();
                                    let is_migrated_table = matches!(
                                        target_low.as_str(),
                                        "spans"
                                            | "observations"
                                            | "tracer_observation_span"
                                            | "tracer_observation_span_v2"
                                            | "scores"
                                            | "annotations"
                                    );
                                    if is_migrated_table {
                                        let routes_to_new = values.iter().any(|row| {
                                            col_names.iter().zip(row.iter()).any(|(c, e)| {
                                                c.eq_ignore_ascii_case("trace_id")
                                                    && eval_const_insert_expr(e)
                                                        .and_then(|v| v.as_str().map(str::to_string))
                                                        .is_some_and(|tid| {
                                                            let k = canonical_shard_key(&tid);
                                                            target_ring
                                                                .route(&k)
                                                                .map(|s| s.shard_id)
                                                                == Some(new_sid)
                                                        })
                                            })
                                        });
                                        if routes_to_new {
                                            let dual_hdrs = derive_shard_headers(fwd_hdrs, new_sid);
                                            if let Err(e) = send_with_safe_failover(
                                                state,
                                                &new_eps,
                                                "POST",
                                                "/api/v1/query",
                                                &q_body,
                                                &dual_hdrs,
                                                false,
                                                state.max_fanin_bytes,
                                            ) {
                                                return Some(HttpResponse::error_json(
                                                    502,
                                                    &format!(
                                                        "rebalance dual-write SQL INSERT failed: {e}"
                                                    ),
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                            HttpResponse::bytes(st, "application/json; charset=utf-8", b)
                        }
                        Err(e) => HttpResponse::error_json(502, &e.to_string()),
                    },
                );
            };
            obj.insert(col.clone(), jv);
        }
        rows_ndjson.push_str(&JsonValue::Object(obj).to_canonical_string());
        rows_ndjson.push('\n');
    }
    let header_part = format!("INSERT INTO {table} FORMAT JSONEachRow");
    let resp = route_clickhouse_jsoneachrow_insert(state, req, &header_part, &rows_ndjson, fwd_hdrs);
    if resp.status == 200 {
        let mut out = BTreeMap::new();
        out.insert(
            "columns".into(),
            JsonValue::Array(vec![
                JsonValue::String("status".into()),
                JsonValue::String("affected_rows".into()),
            ]),
        );
        out.insert("row_count".into(), JsonValue::Int(1));
        out.insert(
            "rows".into(),
            JsonValue::Array(vec![JsonValue::Array(vec![
                JsonValue::String("INSERT".into()),
                JsonValue::Int(values.len() as i64),
            ])]),
        );
        Some(HttpResponse::json(
            200,
            JsonValue::Object(out).to_canonical_string(),
        ))
    } else {
        Some(resp)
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
        | Statement::DiffTrajectoryFailureCluster { .. }
        | Statement::AnalyzeCache { .. }
        | Statement::AnalyzeKvCache { .. }
        | Statement::DetectAgentLoops { .. }
        | Statement::AnalyzeVoice { .. }
        | Statement::SyncMultimodal { .. }
        | Statement::ClusterFailures { .. }
        | Statement::MineDpo { .. }
        | Statement::MineGrpo { .. }
        | Statement::VerifyIntegrity
        | Statement::VerifyCompliance
        | Statement::ShowExternalTables
        | Statement::ShowRollupViews { .. }
        | Statement::ShowStreamSources { .. }
        | Statement::ShowCdcSinks { .. }
        | Statement::ShowGeoResidencyPolicies
        | Statement::ShowReplicationStatus => true,
        Statement::SetOp { left, right, .. } => {
            is_sql_readonly_statement(left) && is_sql_readonly_statement(right)
        }
        Statement::Explain(inner)
        | Statement::ExplainAnalyze(inner)
        | Statement::ExplainEstimate(inner) => is_sql_readonly_statement(inner),
        // All DDL, DML, RBAC/RLS mutations, admin mutations, mutating EXPLAIN ANALYZE, and tx
        // commands are treated as writes so Raft quorum fencing ALWAYS blocks them on quorum loss!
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
            let _cg = state.enter_cache_invalidation_guard();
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
        ("POST", "/api/v1/vectors/search") => scatter_gather_vector_search(state, req, &fwd_hdrs),
        ("GET", "/api/v1/vectors/summary") => scatter_gather_vector_summary(state, &fwd_hdrs),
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
        ("GET", "/api/v1/admin/migrations") | ("GET", "/api/v1/admin/doctor") => {
            if !state.check_coord_auth(req) {
                return HttpResponse::error_json(401, "unauthorized: valid API key required");
            }
            forward_admin_get_shard0(state, &full_target_path(req), &fwd_hdrs)
        }
        ("POST", "/api/v1/admin/migrations/record") => {
            if !state.check_coord_auth(req) {
                return HttpResponse::error_json(401, "unauthorized: valid API key required");
            }
            if !state.check_coord_admin_auth(req) {
                return HttpResponse::error_json(
                    403,
                    "forbidden: admin API key required for /api/v1/admin/migrations/record",
                );
            }
            if migration_body_has_refused_lww_full_reconcile(&req.body) {
                return HttpResponse::error_json(
                    400,
                    "a migration through the coordinator cannot run OPTIMIZE TABLE ... FINAL on a \
                     span table: it would run the full LWW reconcile on every replica at once. \
                     Issue it directly on each node, one node at a time",
                );
            }
            let _cg = state.enter_cache_invalidation_guard();
            broadcast_admin_all_replicas(state, &full_target_path(req), &req.body, &fwd_hdrs)
        }
        ("POST", "/api/v1/admin/flush") | ("POST", "/api/v1/admin/compact") => {
            let _cg = state.enter_cache_invalidation_guard();
            broadcast_admin(state, &full_target_path(req), &fwd_hdrs)
        }
        _ => {
            // Dynamic trace route `/api/v1/traces/<tid>/...` -> canonicalize tid & preserve query string!
            let segs: Vec<&str> = req.path.trim_matches('/').split('/').collect();
            if segs.len() >= 4 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "traces" {
                let _wg = if !req.method.eq_ignore_ascii_case("GET") {
                    Some(state.enter_write_snapshot())
                } else {
                    None
                };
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
        let key = extract_span_json_partition_key(&sp);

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
                            .propose_span_batch_quorum(sid, parsed, Duration::from_secs(30))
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
        let key = extract_span_partition_key(&sp);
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
            router.propose_span_batch_quorum(sid, batch, Duration::from_secs(30))?;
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
                                    Duration::from_secs(30),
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

pub(crate) const TDBR_MAGIC: &[u8; 4] = b"TDBR";
pub(crate) const TDBR_VERSION: u8 = 1;
pub(crate) const TDBR_MEDIA_TYPE: &str = "application/x-trajectdb-bin";
const TDBR_MAX_COLS: usize = 4_096;
const TDBR_MAX_COL_NAME_BYTES: usize = 64 * 1024;
const TDBR_MAX_CELL_BYTES: usize = 64 * 1024 * 1024;
const TDBR_TAG_NULL: u8 = 0;
const TDBR_TAG_BOOL: u8 = 1;
const TDBR_TAG_INT: u8 = 2;
const TDBR_TAG_FLOAT: u8 = 3;
const TDBR_TAG_STR: u8 = 4;
const TDBR_TAG_JSON: u8 = 5;

/// Return `true` when HTTP `Accept` header negotiates internal `application/x-trajectdb-bin` (`TDBR`).
pub(crate) fn accepts_tdbr(headers: &HashMap<String, String>) -> bool {
    let accept = headers.get("accept").or_else(|| {
        headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("accept"))
            .map(|(_, v)| v)
    });
    let Some(val) = accept else {
        return false;
    };
    for part in val.split(',') {
        let mut params = part.split(';');
        let Some(media) = params.next() else {
            continue;
        };
        if !media.trim().eq_ignore_ascii_case(TDBR_MEDIA_TYPE) {
            continue;
        }
        let mut rejected_by_q = false;
        for p in params {
            let mut kv = p.splitn(2, '=');
            if let (Some(k), Some(v)) = (kv.next(), kv.next())
                && k.trim().eq_ignore_ascii_case("q")
                && let Ok(q) = v.trim().parse::<f32>()
                && q <= 0.0
            {
                rejected_by_q = true;
                break;
            }
        }
        if !rejected_by_q {
            return true;
        }
    }
    false
}

fn build_internal_tdbr_headers(fwd_hdrs: &[(String, String)]) -> Vec<(String, String)> {
    let mut out = Vec::with_capacity(fwd_hdrs.len() + 1);
    for (k, v) in fwd_hdrs {
        if !k.eq_ignore_ascii_case("accept") {
            out.push((k.clone(), v.clone()));
        }
    }
    out.push(("Accept".to_string(), TDBR_MEDIA_TYPE.to_string()));
    out
}

#[derive(Debug, Clone)]
enum DremelCell {
    Json(JsonValue),
    Hll(Box<HllSketch>),
    Dd(Box<DdSketch>),
}

impl DremelCell {
    #[inline]
    fn as_json(&self) -> Option<&JsonValue> {
        match self {
            DremelCell::Json(v) => Some(v),
            _ => None,
        }
    }

    fn into_json(self) -> JsonValue {
        match self {
            DremelCell::Json(v) => v,
            DremelCell::Hll(sk) => JsonValue::String(sk.to_wire_b64()),
            DremelCell::Dd(sk) => JsonValue::String(sk.to_wire_b64()),
        }
    }
}

#[derive(Clone, Copy)]
struct ShardPrePartitionCfg {
    gci: usize,
    num_parts: usize,
    part_bh: crate::query::executor::FastBuildHasher,
    expected_cols: usize,
}

#[inline(always)]
fn single_key_partition_bucket(
    cell: Option<&DremelCell>,
    part_bh: &crate::query::executor::FastBuildHasher,
    part_mask: usize,
) -> usize {
    use std::hash::{BuildHasher, Hasher};
    match cell.and_then(DremelCell::as_json) {
        Some(JsonValue::String(s)) => {
            let mut h = part_bh.build_hasher();
            h.write(s.as_bytes());
            (h.finish() as usize) & part_mask
        }
        Some(JsonValue::Int(k)) => mix_u64_partition(*k as u64) & part_mask,
        Some(other) => {
            let mut h = part_bh.build_hasher();
            h.write(other.to_canonical_string().as_bytes());
            (h.finish() as usize) & part_mask
        }
        None => {
            let mut h = part_bh.build_hasher();
            h.write(b"null");
            (h.finish() as usize) & part_mask
        }
    }
}

struct RawTdbrFrame {
    bytes: Vec<u8>,
    rows_offset: usize,
    num_rows: usize,
}

enum ShardRows {
    Json(Vec<Vec<JsonValue>>),
    Dremel(Vec<Vec<DremelCell>>),
    /// Single-key rows pre-partitioned on shard worker threads directly into `num_parts` disjoint buckets!
    PartitionedDremel(Vec<Vec<Vec<DremelCell>>>),
    /// Header-validated raw `TDBR` wire frame kept untouched for zero-copy streaming reduction!
    RawTdbr(RawTdbrFrame),
}

impl ShardRows {
    #[inline]
    fn len(&self) -> usize {
        match self {
            ShardRows::Json(r) => r.len(),
            ShardRows::Dremel(r) => r.len(),
            ShardRows::PartitionedDremel(parts) => parts.iter().map(Vec::len).sum(),
            ShardRows::RawTdbr(f) => f.num_rows,
        }
    }

    #[inline]
    fn into_json_rows(self) -> Vec<Vec<JsonValue>> {
        match self {
            ShardRows::Json(r) => r,
            ShardRows::Dremel(r) => r
                .into_iter()
                .map(|row| row.into_iter().map(DremelCell::into_json).collect())
                .collect(),
            ShardRows::PartitionedDremel(parts) => parts
                .into_iter()
                .flatten()
                .map(|row| row.into_iter().map(DremelCell::into_json).collect())
                .collect(),
            ShardRows::RawTdbr(f) => decode_tdbr_with_opts(&f.bytes, usize::MAX, None, None)
                .map(|p| p.rows.into_json_rows())
                .unwrap_or_default(),
        }
    }

    #[inline]
    fn into_dremel_rows(self) -> Vec<Vec<DremelCell>> {
        match self {
            ShardRows::Dremel(r) => r,
            ShardRows::Json(r) => r
                .into_iter()
                .map(|row| row.into_iter().map(DremelCell::Json).collect())
                .collect(),
            ShardRows::PartitionedDremel(parts) => parts.into_iter().flatten().collect(),
            ShardRows::RawTdbr(f) => decode_tdbr_with_opts(&f.bytes, usize::MAX, None, None)
                .map(|p| p.rows.into_dremel_rows())
                .unwrap_or_default(),
        }
    }
}

struct ShardQueryPayload {
    columns: Vec<String>,
    rows: ShardRows,
    #[allow(dead_code)]
    elapsed_ms: f64,
    segments_scanned: i64,
    segments_pruned: i64,
    text_output: Option<String>,
}

/// Encode tabular query results directly into TrajectDB's compact internal binary frame (`TDBR`).
/// Zero JSON escaping and zero per-row `BTreeMap` object wrapping.
pub(crate) fn encode_tdbr(
    columns: &[String],
    rows: &[Vec<JsonValue>],
    elapsed_ms: f64,
    segments_scanned: u64,
    segments_pruned: u64,
) -> std::result::Result<Vec<u8>, String> {
    if columns.len() > TDBR_MAX_COLS {
        return Err(format!(
            "TDBR encode error: column count {} exceeds limit {TDBR_MAX_COLS}",
            columns.len()
        ));
    }
    if columns.is_empty() && !rows.is_empty() {
        return Err("TDBR encode error: non-empty rows with 0 columns".into());
    }
    if rows.len() > u32::MAX as usize {
        return Err(format!("TDBR encode error: row count {} exceeds u32::MAX", rows.len()));
    }
    let est_cap = 37usize
        .saturating_add(columns.len().saturating_mul(16))
        .saturating_add(rows.len().saturating_mul(columns.len().max(1).saturating_mul(12)))
        .min(16 * 1024 * 1024);
    let mut out = Vec::with_capacity(est_cap);
    out.extend_from_slice(TDBR_MAGIC);
    out.push(TDBR_VERSION);
    out.extend_from_slice(&elapsed_ms.to_le_bytes());
    out.extend_from_slice(&segments_scanned.to_le_bytes());
    out.extend_from_slice(&segments_pruned.to_le_bytes());
    out.extend_from_slice(&(columns.len() as u32).to_le_bytes());
    for col in columns {
        if col.len() > TDBR_MAX_COL_NAME_BYTES {
            return Err(format!(
                "TDBR encode error: column name len {} exceeds limit",
                col.len()
            ));
        }
        out.extend_from_slice(&(col.len() as u32).to_le_bytes());
        out.extend_from_slice(col.as_bytes());
    }
    out.extend_from_slice(&(rows.len() as u32).to_le_bytes());
    let num_cols = columns.len();
    for row in rows {
        for ci in 0..num_cols {
            let cell = row.get(ci).unwrap_or(&JsonValue::Null);
            match cell {
                JsonValue::Null => out.push(TDBR_TAG_NULL),
                JsonValue::Bool(b) => {
                    out.push(TDBR_TAG_BOOL);
                    out.push(u8::from(*b));
                }
                JsonValue::Int(i) => {
                    out.push(TDBR_TAG_INT);
                    out.extend_from_slice(&i.to_le_bytes());
                }
                JsonValue::Float(f) => {
                    out.push(TDBR_TAG_FLOAT);
                    out.extend_from_slice(&f.to_le_bytes());
                }
                JsonValue::String(s) => {
                    if s.len() > TDBR_MAX_CELL_BYTES {
                        return Err(format!(
                            "TDBR encode error: string cell len {} exceeds limit",
                            s.len()
                        ));
                    }
                    out.push(TDBR_TAG_STR);
                    out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                    out.extend_from_slice(s.as_bytes());
                }
                other => {
                    let canon = other.to_canonical_string();
                    if canon.len() > TDBR_MAX_CELL_BYTES {
                        return Err(format!(
                            "TDBR encode error: JSON fallback cell len {} exceeds limit",
                            canon.len()
                        ));
                    }
                    out.push(TDBR_TAG_JSON);
                    out.extend_from_slice(&(canon.len() as u32).to_le_bytes());
                    out.extend_from_slice(canon.as_bytes());
                }
            }
        }
    }
    Ok(out)
}

#[inline]
fn tdbr_read_u8(bytes: &[u8], pos: &mut usize) -> std::result::Result<u8, String> {
    let next = pos
        .checked_add(1)
        .ok_or_else(|| "TDBR offset overflow".to_string())?;
    if next > bytes.len() {
        return Err("TDBR truncated u8".into());
    }
    let v = bytes[*pos];
    *pos = next;
    Ok(v)
}

#[inline]
fn tdbr_read_u32(bytes: &[u8], pos: &mut usize) -> std::result::Result<u32, String> {
    let next = pos
        .checked_add(4)
        .ok_or_else(|| "TDBR offset overflow".to_string())?;
    if next > bytes.len() {
        return Err("TDBR truncated u32".into());
    }
    let v = u32::from_le_bytes(bytes[*pos..next].try_into().unwrap());
    *pos = next;
    Ok(v)
}

#[inline]
fn tdbr_read_u64(bytes: &[u8], pos: &mut usize) -> std::result::Result<u64, String> {
    let next = pos
        .checked_add(8)
        .ok_or_else(|| "TDBR offset overflow".to_string())?;
    if next > bytes.len() {
        return Err("TDBR truncated u64".into());
    }
    let v = u64::from_le_bytes(bytes[*pos..next].try_into().unwrap());
    *pos = next;
    Ok(v)
}

#[inline]
fn tdbr_read_i64(bytes: &[u8], pos: &mut usize) -> std::result::Result<i64, String> {
    let next = pos
        .checked_add(8)
        .ok_or_else(|| "TDBR offset overflow".to_string())?;
    if next > bytes.len() {
        return Err("TDBR truncated i64".into());
    }
    let v = i64::from_le_bytes(bytes[*pos..next].try_into().unwrap());
    *pos = next;
    Ok(v)
}

#[inline]
fn tdbr_read_f64(bytes: &[u8], pos: &mut usize) -> std::result::Result<f64, String> {
    let next = pos
        .checked_add(8)
        .ok_or_else(|| "TDBR offset overflow".to_string())?;
    if next > bytes.len() {
        return Err("TDBR truncated f64".into());
    }
    let v = f64::from_le_bytes(bytes[*pos..next].try_into().unwrap());
    *pos = next;
    Ok(v)
}

#[inline]
fn tdbr_read_str<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
    max_len: usize,
) -> std::result::Result<&'a str, String> {
    let len = tdbr_read_u32(bytes, pos)? as usize;
    if len > max_len {
        return Err(format!("TDBR string len {len} exceeds limit {max_len}"));
    }
    let next = pos
        .checked_add(len)
        .ok_or_else(|| "TDBR string offset overflow".to_string())?;
    if next > bytes.len() {
        return Err("TDBR truncated string payload".into());
    }
    let s = std::str::from_utf8(&bytes[*pos..next])
        .map_err(|_| "TDBR invalid UTF-8 payload".to_string())?;
    *pos = next;
    Ok(s)
}

#[inline]
fn tdbr_read_json_cell(
    bytes: &[u8],
    pos: &mut usize,
    tag: u8,
) -> std::result::Result<JsonValue, String> {
    match tag {
        TDBR_TAG_NULL => Ok(JsonValue::Null),
        TDBR_TAG_BOOL => match tdbr_read_u8(bytes, pos)? {
            0 => Ok(JsonValue::Bool(false)),
            1 => Ok(JsonValue::Bool(true)),
            other => Err(format!("TDBR invalid bool byte: {other}")),
        },
        TDBR_TAG_INT => Ok(JsonValue::Int(tdbr_read_i64(bytes, pos)?)),
        TDBR_TAG_FLOAT => Ok(JsonValue::Float(tdbr_read_f64(bytes, pos)?)),
        TDBR_TAG_STR => Ok(JsonValue::String(
            tdbr_read_str(bytes, pos, TDBR_MAX_CELL_BYTES)?.to_string(),
        )),
        TDBR_TAG_JSON => {
            let s = tdbr_read_str(bytes, pos, TDBR_MAX_CELL_BYTES)?;
            json::parse(s).map_err(|e| format!("TDBR invalid JSON fallback cell: {e}"))
        }
        other => Err(format!("TDBR unknown cell tag: {other}")),
    }
}

#[cfg(test)]
fn decode_tdbr_with_kinds(
    bytes: &[u8],
    max_bytes: usize,
    predecode_kinds: Option<&[DremelAggKind]>,
) -> std::result::Result<ShardQueryPayload, String> {
    decode_tdbr_with_opts(bytes, max_bytes, predecode_kinds, None)
}

/// Decode a `TDBR` binary frame with strict security bounds, optionally pre-decoding
/// `HllSketch` / `DdSketch` wire strings directly from borrowed `&str` slices (zero `String` allocs!)
/// AND optionally hash-partitioning single-key rows straight into `num_parts` disjoint buckets on
/// the shard worker thread (zero single-threaded flat copy or partitioning pass!).
fn decode_tdbr_with_opts(
    bytes: &[u8],
    max_bytes: usize,
    predecode_kinds: Option<&[DremelAggKind]>,
    prepart_cfg: Option<ShardPrePartitionCfg>,
) -> std::result::Result<ShardQueryPayload, String> {
    if bytes.len() > max_bytes {
        return Err(format!(
            "TDBR frame size {} exceeds max_bytes {max_bytes}",
            bytes.len()
        ));
    }
    if bytes.len() < 33 {
        return Err(format!("TDBR truncated header: {} bytes", bytes.len()));
    }
    if &bytes[0..4] != TDBR_MAGIC {
        return Err("TDBR invalid magic header".into());
    }
    if bytes[4] != TDBR_VERSION {
        return Err(format!("TDBR unsupported version: {}", bytes[4]));
    }
    let mut pos = 5usize;
    let elapsed_ms = tdbr_read_f64(bytes, &mut pos)?;
    let segments_scanned = tdbr_read_u64(bytes, &mut pos)?;
    let segments_pruned = tdbr_read_u64(bytes, &mut pos)?;
    let num_cols = tdbr_read_u32(bytes, &mut pos)? as usize;
    if num_cols > TDBR_MAX_COLS {
        return Err(format!(
            "TDBR column count {num_cols} exceeds limit {TDBR_MAX_COLS}"
        ));
    }
    let mut columns = Vec::with_capacity(num_cols);
    for _ in 0..num_cols {
        let cname = tdbr_read_str(bytes, &mut pos, TDBR_MAX_COL_NAME_BYTES)?;
        columns.push(cname.to_string());
    }
    let num_rows = tdbr_read_u32(bytes, &mut pos)? as usize;
    if num_cols == 0 && num_rows > 0 {
        return Err("TDBR invalid: non-zero rows with 0 columns".into());
    }
    if num_cols > 0 {
        let remaining = bytes.len() - pos;
        let min_cell_bytes = (num_rows as u64)
            .checked_mul(num_cols as u64)
            .ok_or_else(|| "TDBR cell count overflow".to_string())?;
        if min_cell_bytes > remaining as u64 {
            return Err(format!(
                "TDBR truncated payload: {num_rows}x{num_cols} cells exceed {remaining} remaining bytes"
            ));
        }
    }

    let active_prepart = prepart_cfg.filter(|pp| pp.num_parts > 1 && num_cols == pp.expected_cols);
    let rows = if let Some(pp) = active_prepart {
        debug_assert!(pp.num_parts.is_power_of_two());
        let part_mask = pp.num_parts - 1;
        let per_bucket = if num_rows == 0 {
            0
        } else {
            (num_rows / pp.num_parts).saturating_add(8)
        };
        let mut buckets: Vec<Vec<Vec<DremelCell>>> = (0..pp.num_parts)
            .map(|_| Vec::with_capacity(per_bucket))
            .collect();
        if let Some(kinds) = predecode_kinds
            && kinds.len() == num_cols
        {
            for _ in 0..num_rows {
                let mut row = Vec::with_capacity(num_cols);
                for &kind in kinds {
                    let tag = tdbr_read_u8(bytes, &mut pos)?;
                    let cell = if tag == TDBR_TAG_STR && matches!(kind, DremelAggKind::Hll) {
                        let s = tdbr_read_str(bytes, &mut pos, TDBR_MAX_CELL_BYTES)?;
                        if let Ok(sk) = HllSketch::from_wire_b64(s) {
                            DremelCell::Hll(Box::new(sk))
                        } else {
                            DremelCell::Json(JsonValue::String(s.to_string()))
                        }
                    } else if tag == TDBR_TAG_STR && matches!(kind, DremelAggKind::DdSketch) {
                        let s = tdbr_read_str(bytes, &mut pos, TDBR_MAX_CELL_BYTES)?;
                        if let Ok(sk) = DdSketch::from_wire_b64(s) {
                            DremelCell::Dd(Box::new(sk))
                        } else {
                            DremelCell::Json(JsonValue::String(s.to_string()))
                        }
                    } else {
                        DremelCell::Json(tdbr_read_json_cell(bytes, &mut pos, tag)?)
                    };
                    row.push(cell);
                }
                let b = single_key_partition_bucket(row.get(pp.gci), &pp.part_bh, part_mask);
                buckets[b].push(row);
            }
        } else {
            for _ in 0..num_rows {
                let mut row = Vec::with_capacity(num_cols);
                for _ in 0..num_cols {
                    let tag = tdbr_read_u8(bytes, &mut pos)?;
                    row.push(DremelCell::Json(tdbr_read_json_cell(bytes, &mut pos, tag)?));
                }
                let b = single_key_partition_bucket(row.get(pp.gci), &pp.part_bh, part_mask);
                buckets[b].push(row);
            }
        }
        ShardRows::PartitionedDremel(buckets)
    } else if let Some(kinds) = predecode_kinds
        && kinds.len() == num_cols
    {
        let mut out_rows: Vec<Vec<DremelCell>> = Vec::with_capacity(num_rows);
        for _ in 0..num_rows {
            let mut row = Vec::with_capacity(num_cols);
            for &kind in kinds {
                let tag = tdbr_read_u8(bytes, &mut pos)?;
                let cell = if tag == TDBR_TAG_STR && matches!(kind, DremelAggKind::Hll) {
                    let s = tdbr_read_str(bytes, &mut pos, TDBR_MAX_CELL_BYTES)?;
                    if let Ok(sk) = HllSketch::from_wire_b64(s) {
                        DremelCell::Hll(Box::new(sk))
                    } else {
                        DremelCell::Json(JsonValue::String(s.to_string()))
                    }
                } else if tag == TDBR_TAG_STR && matches!(kind, DremelAggKind::DdSketch) {
                    let s = tdbr_read_str(bytes, &mut pos, TDBR_MAX_CELL_BYTES)?;
                    if let Ok(sk) = DdSketch::from_wire_b64(s) {
                        DremelCell::Dd(Box::new(sk))
                    } else {
                        DremelCell::Json(JsonValue::String(s.to_string()))
                    }
                } else {
                    DremelCell::Json(tdbr_read_json_cell(bytes, &mut pos, tag)?)
                };
                row.push(cell);
            }
            out_rows.push(row);
        }
        ShardRows::Dremel(out_rows)
    } else {
        let mut out_rows: Vec<Vec<JsonValue>> = Vec::with_capacity(num_rows);
        for _ in 0..num_rows {
            let mut row = Vec::with_capacity(num_cols);
            for _ in 0..num_cols {
                let tag = tdbr_read_u8(bytes, &mut pos)?;
                row.push(tdbr_read_json_cell(bytes, &mut pos, tag)?);
            }
            out_rows.push(row);
        }
        ShardRows::Json(out_rows)
    };

    if pos != bytes.len() {
        return Err(format!(
            "TDBR trailing garbage: decoded {pos} of {} bytes",
            bytes.len()
        ));
    }
    Ok(ShardQueryPayload {
        columns,
        rows,
        elapsed_ms,
        segments_scanned: segments_scanned.min(i64::MAX as u64) as i64,
        segments_pruned: segments_pruned.min(i64::MAX as u64) as i64,
        text_output: None,
    })
}

type TdbrHeaderMeta = (Vec<String>, f64, i64, i64, usize, usize, usize);

/// Fast header-only security validation for `TDBR` wire frames so eligible single-key
/// distributed queries keep `rbody: Vec<u8>` untouched with ZERO per-row heap allocations!
fn validate_tdbr_header_only(
    bytes: &[u8],
    max_bytes: usize,
) -> std::result::Result<TdbrHeaderMeta, String> {
    if bytes.len() > max_bytes {
        return Err(format!(
            "TDBR frame size {} exceeds max_bytes {max_bytes}",
            bytes.len()
        ));
    }
    if bytes.len() < 33 {
        return Err(format!("TDBR truncated header: {} bytes", bytes.len()));
    }
    if &bytes[0..4] != TDBR_MAGIC {
        return Err("TDBR invalid magic header".into());
    }
    if bytes[4] != TDBR_VERSION {
        return Err(format!("TDBR unsupported version: {}", bytes[4]));
    }
    let mut pos = 5usize;
    let elapsed_ms = tdbr_read_f64(bytes, &mut pos)?;
    let segments_scanned = tdbr_read_u64(bytes, &mut pos)?;
    let segments_pruned = tdbr_read_u64(bytes, &mut pos)?;
    let num_cols = tdbr_read_u32(bytes, &mut pos)? as usize;
    if num_cols > TDBR_MAX_COLS {
        return Err(format!(
            "TDBR column count {num_cols} exceeds limit {TDBR_MAX_COLS}"
        ));
    }
    let mut columns = Vec::with_capacity(num_cols);
    for _ in 0..num_cols {
        let cname = tdbr_read_str(bytes, &mut pos, TDBR_MAX_COL_NAME_BYTES)?;
        columns.push(cname.to_string());
    }
    let num_rows = tdbr_read_u32(bytes, &mut pos)? as usize;
    if num_cols == 0 && num_rows > 0 {
        return Err("TDBR invalid: non-zero rows with 0 columns".into());
    }
    if num_cols > 0 {
        let remaining = bytes.len() - pos;
        let min_cell_bytes = (num_rows as u64)
            .checked_mul(num_cols as u64)
            .ok_or_else(|| "TDBR cell count overflow".to_string())?;
        if min_cell_bytes > remaining as u64 {
            return Err(format!(
                "TDBR truncated payload: {num_rows}x{num_cols} cells exceed {remaining} remaining bytes"
            ));
        }
    }
    Ok((
        columns,
        elapsed_ms,
        segments_scanned.min(i64::MAX as u64) as i64,
        segments_pruned.min(i64::MAX as u64) as i64,
        pos,
        num_cols,
        num_rows,
    ))
}

fn decode_shard_query_response(
    rbody: &[u8],
    max_bytes: usize,
    predecode_kinds: Option<&[DremelAggKind]>,
) -> std::result::Result<ShardQueryPayload, (u16, String)> {
    decode_shard_query_response_opts(rbody, max_bytes, predecode_kinds, None)
}

/// Zero-copy-aware shard response decoder: when `raw_tdbr_expected_cols` is set and the shard
/// returned a matching `TDBR` binary frame, keeps `rbody` untouched in `ShardRows::RawTdbr`!
fn decode_shard_query_response_raw(
    rbody: Vec<u8>,
    max_bytes: usize,
    predecode_kinds: Option<&[DremelAggKind]>,
    prepart_cfg: Option<ShardPrePartitionCfg>,
    raw_tdbr_expected_cols: Option<usize>,
) -> std::result::Result<ShardQueryPayload, (u16, String)> {
    if let Some(exp_cols) = raw_tdbr_expected_cols
        && rbody.starts_with(TDBR_MAGIC)
    {
        let (columns, elapsed_ms, segments_scanned, segments_pruned, rows_offset, num_cols, num_rows) =
            validate_tdbr_header_only(&rbody, max_bytes).map_err(|e| (502, e))?;
        if num_cols == exp_cols {
            return Ok(ShardQueryPayload {
                columns,
                rows: ShardRows::RawTdbr(RawTdbrFrame {
                    bytes: rbody,
                    rows_offset,
                    num_rows,
                }),
                elapsed_ms,
                segments_scanned,
                segments_pruned,
                text_output: None,
            });
        }
    }
    decode_shard_query_response_opts(&rbody, max_bytes, predecode_kinds, prepart_cfg)
}

/// Decode a shard `/api/v1/query` response — uses compact binary `TDBR` fast path when present
/// and falls back transparently to JSON for legacy/mock shards or `text_output` commands.
fn decode_shard_query_response_opts(
    rbody: &[u8],
    max_bytes: usize,
    predecode_kinds: Option<&[DremelAggKind]>,
    prepart_cfg: Option<ShardPrePartitionCfg>,
) -> std::result::Result<ShardQueryPayload, (u16, String)> {
    if rbody.starts_with(TDBR_MAGIC) {
        return decode_tdbr_with_opts(rbody, max_bytes, predecode_kinds, prepart_cfg)
            .map_err(|e| (502, e));
    }
    let txt = String::from_utf8_lossy(rbody);
    let mut v = json::parse(&txt).map_err(|e| (502, e.to_string()))?;
    let columns: Vec<String> = v
        .get("columns")
        .and_then(|c| c.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect()
        })
        .unwrap_or_default();
    let segments_scanned = v
        .get("segments_scanned")
        .and_then(|x| x.as_i64())
        .unwrap_or(0);
    let segments_pruned = v
        .get("segments_pruned")
        .and_then(|x| x.as_i64())
        .unwrap_or(0);
    let elapsed_ms = v.get("elapsed_ms").and_then(|x| x.as_f64()).unwrap_or(0.0);
    let text_output = v
        .get("text_output")
        .and_then(|x| x.as_str())
        .map(|s| s.to_string());
    let raw_rows = if let JsonValue::Object(ref mut obj) = v
        && let Some(JsonValue::Array(rows)) = obj.remove("rows")
    {
        rows
    } else {
        Vec::new()
    };
    let has_dup_cols = columns.len() > 1
        && columns
            .iter()
            .enumerate()
            .any(|(i, c)| columns[i + 1..].iter().any(|o| o == c));
    let mut pos_rows: Vec<Vec<JsonValue>> = Vec::with_capacity(raw_rows.len());
    for row in raw_rows {
        let cells = match row {
            JsonValue::Array(arr) => arr,
            JsonValue::Object(mut m) => {
                if has_dup_cols {
                    columns
                        .iter()
                        .map(|c| m.get(c).cloned().unwrap_or(JsonValue::Null))
                        .collect()
                } else {
                    columns
                        .iter()
                        .map(|c| m.remove(c).unwrap_or(JsonValue::Null))
                        .collect()
                }
            }
            other => vec![other],
        };
        pos_rows.push(cells);
    }
    let active_prepart =
        prepart_cfg.filter(|pp| pp.num_parts > 1 && columns.len() == pp.expected_cols);
    let rows = if let Some(pp) = active_prepart {
        let part_mask = pp.num_parts - 1;
        let per_bucket = if pos_rows.is_empty() {
            0
        } else {
            (pos_rows.len() / pp.num_parts).saturating_add(8)
        };
        let mut buckets: Vec<Vec<Vec<DremelCell>>> = (0..pp.num_parts)
            .map(|_| Vec::with_capacity(per_bucket))
            .collect();
        let kinds_opt = predecode_kinds.filter(|k| k.len() == columns.len());
        for row in pos_rows {
            let drow: Vec<DremelCell> = match kinds_opt {
                Some(kinds) => row
                    .into_iter()
                    .enumerate()
                    .map(|(ci, val)| match (kinds.get(ci), &val) {
                        (Some(DremelAggKind::Hll), JsonValue::String(s)) => {
                            if let Ok(sk) = HllSketch::from_wire_b64(s) {
                                DremelCell::Hll(Box::new(sk))
                            } else {
                                DremelCell::Json(val)
                            }
                        }
                        (Some(DremelAggKind::DdSketch), JsonValue::String(s)) => {
                            if let Ok(sk) = DdSketch::from_wire_b64(s) {
                                DremelCell::Dd(Box::new(sk))
                            } else {
                                DremelCell::Json(val)
                            }
                        }
                        _ => DremelCell::Json(val),
                    })
                    .collect(),
                None => row.into_iter().map(DremelCell::Json).collect(),
            };
            let b = single_key_partition_bucket(drow.get(pp.gci), &pp.part_bh, part_mask);
            buckets[b].push(drow);
        }
        ShardRows::PartitionedDremel(buckets)
    } else if let Some(kinds) = predecode_kinds
        && kinds.len() == columns.len()
    {
        let drows = pos_rows
            .into_iter()
            .map(|row| {
                row.into_iter()
                    .enumerate()
                    .map(|(ci, val)| match (kinds.get(ci), &val) {
                        (Some(DremelAggKind::Hll), JsonValue::String(s)) => {
                            if let Ok(sk) = HllSketch::from_wire_b64(s) {
                                DremelCell::Hll(Box::new(sk))
                            } else {
                                DremelCell::Json(val)
                            }
                        }
                        (Some(DremelAggKind::DdSketch), JsonValue::String(s)) => {
                            if let Ok(sk) = DdSketch::from_wire_b64(s) {
                                DremelCell::Dd(Box::new(sk))
                            } else {
                                DremelCell::Json(val)
                            }
                        }
                        _ => DremelCell::Json(val),
                    })
                    .collect()
            })
            .collect();
        ShardRows::Dremel(drows)
    } else {
        ShardRows::Json(pos_rows)
    };
    Ok(ShardQueryPayload {
        columns,
        rows,
        elapsed_ms,
        segments_scanned,
        segments_pruned,
        text_output,
    })
}

fn cell_sort_cmp(a: &JsonValue, b: &JsonValue) -> std::cmp::Ordering {
    match (a, b) {
        (JsonValue::Null, JsonValue::Null) => std::cmp::Ordering::Equal,
        (JsonValue::Null, _) => std::cmp::Ordering::Less,
        (_, JsonValue::Null) => std::cmp::Ordering::Greater,
        (JsonValue::Int(x), JsonValue::Int(y)) => x.cmp(y),
        (JsonValue::String(x), JsonValue::String(y)) => x.cmp(y),
        (JsonValue::Bool(x), JsonValue::Bool(y)) => x.cmp(y),
        // Element-wise tuple/array ordering (matches `executor::compare_json_total` for
        // `ARGMAX(val, tuple(a, b))`, `MIN/MAX(tuple(...))`, `ARRAYSORT`, `GROUPARRAYSORTED`!)
        (JsonValue::Array(xs), JsonValue::Array(ys)) => {
            for (x, y) in xs.iter().zip(ys.iter()) {
                let ord = cell_sort_cmp(x, y);
                if ord != std::cmp::Ordering::Equal {
                    return ord;
                }
            }
            xs.len().cmp(&ys.len())
        }
        _ => match (a.as_f64(), b.as_f64()) {
            (Some(x), Some(y)) => {
                if x == y {
                    std::cmp::Ordering::Equal
                } else {
                    x.total_cmp(&y)
                }
            }
            _ => a.to_canonical_string().cmp(&b.to_canonical_string()),
        },
    }
}

#[derive(Clone)]
struct MergedQueryResult {
    columns: Vec<String>,
    rows: Vec<JsonValue>,
    /// True for distributed shuffle / derived-table paths that return positional `JsonValue::Array`
    /// rows on `/api/v1/query` JSON responses (preserving exact v0.7/v1.0 API wire compatibility).
    rows_as_arrays: bool,
    shards_queried: usize,
    segments_scanned: i64,
    segments_pruned: i64,
    elapsed_ms: f64,
}

impl MergedQueryResult {
    fn take_positional_rows(columns: &[String], rows: Vec<JsonValue>) -> Vec<Vec<JsonValue>> {
        rows.into_iter()
            .map(|r| match r {
                JsonValue::Array(arr) => arr,
                JsonValue::Object(mut m) => columns
                    .iter()
                    .map(|c| m.remove(c).unwrap_or(JsonValue::Null))
                    .collect(),
                other => vec![other],
            })
            .collect()
    }

    fn take_object_rows(columns: &[String], rows: Vec<JsonValue>) -> Vec<JsonValue> {
        rows.into_iter()
            .map(|r| match r {
                JsonValue::Object(m) => JsonValue::Object(m),
                JsonValue::Array(arr) => {
                    let mut m = BTreeMap::new();
                    let mut it = arr.into_iter();
                    for c in columns {
                        m.insert(c.clone(), it.next().unwrap_or(JsonValue::Null));
                    }
                    JsonValue::Object(m)
                }
                other => other,
            })
            .collect()
    }
}

/// Unwrap `toUUID(x)` / `toString(x)` / `CAST(x AS UUID|String)` wrappers when extracting
/// single-shard `trace_id` / `id` point-lookup routing hints.
fn unwrap_id_wrapper(e: &crate::query::ast::Expr) -> &crate::query::ast::Expr {
    use crate::query::ast::Expr;
    match e {
        Expr::Function { name, args }
            if args.len() == 1
                && matches!(name.as_str(), "TOUUID" | "TOSTRING" | "TOUUIDORZERO" | "TOUUIDORNULL") =>
        {
            unwrap_id_wrapper(&args[0])
        }
        Expr::Cast { expr, .. } => unwrap_id_wrapper(expr),
        _ => e,
    }
}

fn is_non_zero_trace_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(tid) = TraceId::parse_flexible(trimmed) {
        if tid == TraceId::ZERO {
            return None;
        }
        return Some(tid.to_hex());
    }
    Some(canonical_shard_key(trimmed))
}

fn extract_pinned_id_col_from_expr(e: &crate::query::ast::Expr, allow_id_col: bool) -> Option<String> {
    use crate::query::ast::{BinOp, Expr, Literal};
    match e {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => extract_pinned_id_col_from_expr(left, allow_id_col)
            .or_else(|| extract_pinned_id_col_from_expr(right, allow_id_col)),
        Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } => match (unwrap_id_wrapper(left), unwrap_id_wrapper(right)) {
            (Expr::Column(c), Expr::Literal(Literal::Str(s)))
            | (Expr::Literal(Literal::Str(s)), Expr::Column(c)) => {
                let bare = c.rsplit('.').next().unwrap_or(c);
                let matched = bare.eq_ignore_ascii_case("trace_id")
                    || (allow_id_col && bare.eq_ignore_ascii_case("id"));
                if matched {
                    is_non_zero_trace_key(s)
                } else {
                    None
                }
            }
            _ => None,
        },
        Expr::InList { expr, list } if list.len() == 1 => {
            if let (Expr::Column(c), Literal::Str(s)) = (unwrap_id_wrapper(expr), &list[0]) {
                let bare = c.rsplit('.').next().unwrap_or(c);
                let matched = bare.eq_ignore_ascii_case("trace_id")
                    || (allow_id_col && bare.eq_ignore_ascii_case("id"));
                if matched {
                    return is_non_zero_trace_key(s);
                }
            }
            None
        }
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
    if !sel.ctes.is_empty() || select_has_any_subquery(sel) {
        return None;
    }
    if !sel.joins.is_empty() {
        if !is_trace_equijoin(sel) {
            return None;
        }
        return extract_pinned_id_col_from_expr(sel.where_clause.as_ref()?, false);
    }
    let allow_id_col = match &sel.from {
        TableRef::Spans | TableRef::Scores => false,
        TableRef::Traces => true,
        TableRef::MaterializedView(n) => {
            let low = n.to_ascii_lowercase();
            if low == "traces" {
                true
            } else if matches!(low.as_str(), "scores" | "tracer_eval_logger" | "tracer_eval_logger_v2") {
                false
            } else {
                return None;
            }
        }
        _ => return None,
    };
    extract_pinned_id_col_from_expr(sel.where_clause.as_ref()?, allow_id_col)
}

fn extract_pinned_trace_id_from_stmt(stmt: &crate::query::ast::Statement) -> Option<String> {
    use crate::query::ast::Statement;
    match stmt {
        Statement::Select(sel) => extract_pinned_trace_id_from_select(sel),
        Statement::Explain(inner)
        | Statement::ExplainAnalyze(inner)
        | Statement::ExplainEstimate(inner) => extract_pinned_trace_id_from_stmt(inner),
        _ => None,
    }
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
struct BoundedKeyCache {
    entries: HashMap<String, String>,
    order: VecDeque<String>,
    max_entries: usize,
}

impl BoundedKeyCache {
    fn new(max_entries: usize) -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            max_entries: max_entries.max(1),
        }
    }

    fn insert(&mut self, actor: &str, raw_key: &str) {
        if let Some(existing) = self.entries.get_mut(actor) {
            *existing = raw_key.to_string();
            if let Some(pos) = self.order.iter().position(|k| k == actor) {
                self.order.remove(pos);
            }
            self.order.push_back(actor.to_string());
            return;
        }
        while self.entries.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            } else {
                break;
            }
        }
        self.entries.insert(actor.to_string(), raw_key.to_string());
        self.order.push_back(actor.to_string());
    }

    fn get_and_touch(&mut self, actor: &str) -> Option<String> {
        let val = self.entries.get(actor)?.clone();
        if let Some(pos) = self.order.iter().position(|k| k == actor) {
            self.order.remove(pos);
            self.order.push_back(actor.to_string());
        }
        Some(val)
    }
}

pub struct CoordinatorClickHouseHandler {
    state: Arc<CoordinatorState>,
    key_cache: Mutex<BoundedKeyCache>,
}

impl CoordinatorClickHouseHandler {
    pub fn new(state: Arc<CoordinatorState>) -> Self {
        Self {
            state,
            key_cache: Mutex::new(BoundedKeyCache::new(4096)),
        }
    }

    fn cache_key(&self, actor: &str, raw_key: &str) {
        if let Ok(mut guard) = self.key_cache.lock() {
            guard.insert(actor, raw_key);
        }
    }

    fn lookup_key(&self, actor: &str) -> Option<String> {
        self.key_cache
            .lock()
            .ok()
            .and_then(|mut g| g.get_and_touch(actor))
    }

    fn build_req_and_headers(
        &self,
        principal: &crate::engine::AuthenticatedPrincipal,
    ) -> Result<(HttpRequest, Vec<(String, String)>)> {
        let mut headers = HashMap::new();
        let mut fwd_hdrs = Vec::new();
        let is_anonymous =
            principal.auth_method == "anonymous" && principal.actor == "anonymous";
        if let Some(key) = self.lookup_key(&principal.actor) {
            headers.insert("x-api-key".to_string(), key.clone());
            fwd_hdrs.push(("X-Api-Key".to_string(), key));
        } else if !is_anonymous {
            return Err(DbError::PermissionDenied(
                "HTTP 401 unauthorized: missing forwarded API key for authenticated principal; please reconnect".into(),
            ));
        }
        let req = HttpRequest {
            method: "POST".to_string(),
            path: "/".to_string(),
            query: String::new(),
            headers,
            body: Vec::new(),
        };
        Ok((req, fwd_hdrs))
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
                    is_superuser: pol.is_admin,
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
                    is_superuser: is_admin,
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
                is_superuser: true,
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
            is_superuser: true,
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
        let (synthetic_req, fwd_hdrs) = self.build_req_and_headers(principal)?;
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
        if let Some(resp) = try_route_sql_insert(&self.state, &synthetic_req, sql, &fwd_hdrs) {
            if resp.status == 200 {
                return Ok(crate::query::executor::QueryResult {
                    columns: vec!["status".into()],
                    rows: vec![vec![JsonValue::String("OK".into())]],
                    elapsed_ms: 0.0,
                    segments_scanned: 0,
                    segments_pruned: 0,
                    text_output: None,
                    extra_json: None,
                });
            }
            let msg = String::from_utf8_lossy(&resp.body).to_string();
            return Err(match resp.status {
                401 | 403 => DbError::PermissionDenied(msg),
                404 => DbError::NotFound(msg),
                _ => DbError::InvalidArgument(msg),
            });
        }
        match execute_scatter_gather_sql(&self.state, sql, None, &fwd_hdrs) {
            Ok(merged) => {
                let rows = MergedQueryResult::take_positional_rows(&merged.columns, merged.rows);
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
        let (_, fwd_hdrs) = self.build_req_and_headers(principal)?;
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
        for row in MergedQueryResult::take_positional_rows(&merged.columns, merged.rows) {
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
        let (synthetic_req, fwd_hdrs) = self.build_req_and_headers(principal)?;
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

#[derive(Clone, Copy, PartialEq, Eq)]
enum ExplainMode {
    Plan,
    Analyze,
    Estimate,
}

fn parse_metric_i64_from_plan_text(plan_txt: &str, key: &str) -> Option<i64> {
    let idx = plan_txt.find(key)?;
    let rest = &plan_txt[idx + key.len()..];
    let digits: String = rest
        .chars()
        .take_while(|c| c.is_ascii_digit() || *c == '-')
        .collect();
    digits.parse::<i64>().ok()
}

fn sql_is_coord_cacheable(sql_text: &str) -> bool {
    let up = sql_text.to_ascii_uppercase();
    if up.contains("NOW(")
        || up.contains("NOW64(")
        || up.contains("TODAY(")
        || up.contains("YESTERDAY(")
        || up.contains("CURRENT_TIMESTAMP")
        || up.contains("CURRENT_DATE")
        || up.contains("RANDOM(")
        || up.contains("RAND(")
        || up.contains("UUID(")
        || up.contains("GENERATEUUIDV4(")
        || up.contains("SYSTEM.")
    {
        return false;
    }
    matches!(
        crate::query::parser::parse_query(sql_text).ok(),
        Some(crate::query::ast::Statement::Select(_))
            | Some(crate::query::ast::Statement::SetOp { .. })
            | Some(crate::query::ast::Statement::HybridSearch { .. })
    )
}

fn coord_query_cache_key(
    sql_text: &str,
    extra_req_obj: Option<&JsonValue>,
    fwd_hdrs: &[(String, String)],
) -> String {
    let mut norm_hdrs: Vec<(String, &str)> = fwd_hdrs
        .iter()
        .map(|(k, v)| (k.to_ascii_lowercase(), v.as_str()))
        .collect();
    norm_hdrs.sort_unstable();
    let mut key = String::with_capacity(sql_text.len() + 96);
    key.push_str(sql_text.trim());
    key.push('\x1e');
    if let Some(extra) = extra_req_obj {
        key.push_str(&extra.to_canonical_string());
    }
    key.push('\x1e');
    for (k, v) in norm_hdrs {
        if k == "x-request-id"
            || k == "x-trace-id"
            || k == "traceparent"
            || k == "idempotency-key"
        {
            continue;
        }
        key.push_str(&k);
        key.push('=');
        key.push_str(v);
        key.push('\x1f');
    }
    key
}

fn estimate_merged_result_bytes(res: &MergedQueryResult) -> usize {
    let col_bytes: usize = res.columns.iter().map(|c| c.len() + 16).sum();
    let row_bytes: usize = res
        .rows
        .iter()
        .take(256)
        .map(|r| r.to_canonical_string().len() + 32)
        .sum();
    let avg_row = if res.rows.is_empty() {
        0
    } else {
        row_bytes / res.rows.len().min(256)
    };
    col_bytes.saturating_add(avg_row.saturating_mul(res.rows.len()))
}

fn execute_scatter_gather_sql(
    state: &CoordinatorState,
    sql_text: &str,
    extra_req_obj: Option<JsonValue>,
    fwd_hdrs: &[(String, String)],
) -> std::result::Result<MergedQueryResult, (u16, String)> {
    let cacheable = sql_is_coord_cacheable(sql_text);
    let cache_key = if cacheable {
        Some(coord_query_cache_key(
            sql_text,
            extra_req_obj.as_ref(),
            fwd_hdrs,
        ))
    } else {
        None
    };
    let start_epoch = state.current_cache_epoch();
    if let Some(ref ck) = cache_key {
        let hit_start = Instant::now();
        if let Ok(guard) = state.query_cache.read()
            && let Some(entry) = guard.entries.get(ck)
            && entry.epoch == start_epoch
            && entry.inserted_at.elapsed() < COORD_QUERY_CACHE_TTL
        {
            let mut out = entry.result.clone();
            out.elapsed_ms = hit_start.elapsed().as_secs_f64() * 1000.0;
            return Ok(out);
        }
    }
    let res = execute_scatter_gather_sql_depth(state, sql_text, extra_req_obj, fwd_hdrs, 0)?;
    if let Some(ck) = cache_key
        && state.current_cache_epoch() == start_epoch
    {
        let approx_bytes = estimate_merged_result_bytes(&res);
        if approx_bytes <= COORD_QUERY_CACHE_MAX_ENTRY_BYTES
            && let Ok(mut guard) = state.query_cache.write()
            && state.current_cache_epoch() == start_epoch
        {
            guard.insert(
                ck,
                CoordQueryCacheEntry {
                    epoch: start_epoch,
                    inserted_at: Instant::now(),
                    approx_bytes,
                    result: res.clone(),
                },
            );
        }
    }
    Ok(res)
}

fn execute_scatter_gather_sql_depth(
    state: &CoordinatorState,
    sql_text: &str,
    extra_req_obj: Option<JsonValue>,
    fwd_hdrs: &[(String, String)],
    subquery_depth: usize,
) -> std::result::Result<MergedQueryResult, (u16, String)> {
    const MAX_DERIVED_SUBQUERY_DEPTH: usize = 8;
    let start = Instant::now();
    state.scatter_queries.fetch_add(1, Ordering::Relaxed);
    let parsed_stmt = crate::query::parser::parse_query(sql_text).ok();
    let explain_mode = match parsed_stmt.as_ref() {
        Some(crate::query::ast::Statement::Explain(inner)) if is_sql_readonly_statement(inner) => {
            Some(ExplainMode::Plan)
        }
        Some(crate::query::ast::Statement::ExplainAnalyze(inner))
            if is_sql_readonly_statement(inner) =>
        {
            Some(ExplainMode::Analyze)
        }
        Some(crate::query::ast::Statement::ExplainEstimate(inner))
            if is_sql_readonly_statement(inner) =>
        {
            Some(ExplainMode::Estimate)
        }
        _ => None,
    };
    let hybrid_search_limit = match parsed_stmt.as_ref() {
        Some(crate::query::ast::Statement::HybridSearch { limit, .. }) => Some(*limit),
        _ => None,
    };
    let single_shard_meta = is_single_shard_metadata_sql(sql_text, &parsed_stmt)
        || match parsed_stmt.as_ref() {
            Some(
                crate::query::ast::Statement::Explain(inner)
                | crate::query::ast::Statement::ExplainAnalyze(inner)
                | crate::query::ast::Statement::ExplainEstimate(inner),
            ) => is_single_shard_metadata_sql("", &Some((**inner).clone())),
            _ => false,
        };
    let is_read_only_select = single_shard_meta
        || explain_mode.is_some()
        || hybrid_search_limit.is_some()
        || matches!(
            parsed_stmt,
            Some(crate::query::ast::Statement::Select(_))
                | Some(crate::query::ast::Statement::SetOp { .. })
                | Some(crate::query::ast::Statement::Stats)
        );
    // Any non-read-only SQL executed via single-shard Coordinator (DELETE, CREATE POLICY/ROLE,
    // GRANT, PURGE, REFRESH MV, etc.) must linearize & invalidate `CoordQueryCache`!
    let _single_shard_mut_guard = if !is_read_only_select && !sql_text.is_empty() {
        Some(state.enter_write_snapshot())
    } else {
        None
    };
    // Single-shard `trace_id` routing: `SELECT ... FROM spans/traces/scores WHERE trace_id = '...'`
    // (and `EXPLAIN` / `EXPLAIN ANALYZE` wrapping such queries!) hits ONLY the 1 owning shard
    // via `ConsistentHashRing::route_span` instead of fanning out to all S shards!
    let pinned_tid = parsed_stmt
        .as_ref()
        .and_then(extract_pinned_trace_id_from_stmt);
    let is_set_op = matches!(parsed_stmt, Some(crate::query::ast::Statement::SetOp { .. }));
    let parsed_select = match parsed_stmt {
        Some(crate::query::ast::Statement::Select(sel)) => Some(sel),
        _ => None,
    };

    let mut shards: Vec<(u32, Vec<String>)> = {
        let Ok(ring) = state.ring.read() else {
            return Err((500, "coordinator ring lock poisoned".into()));
        };
        if let Some(ref tid_key) = pinned_tid
            && let Some(sh) = ring
                .route_span(Some(tid_key), None)
                .or_else(|| ring.route(tid_key))
        {
            vec![(sh.shard_id, sh.endpoints.clone())]
        } else {
            ring.all_shards()
                .into_iter()
                .map(|s| (s.shard_id, s.endpoints.clone()))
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
        // Multi-shard `UNION` / `UNION ALL` / `INTERSECT` / `EXCEPT` (`Statement::SetOp`):
        // split top-level branches, execute each through full Coordinator scatter-gather, and combine!
        if is_set_op {
            if subquery_depth >= MAX_DERIVED_SUBQUERY_DEPTH {
                return Err((400, "set-operation nesting exceeds maximum depth (8)".into()));
            }
            return execute_distributed_set_op(state, sql_text, fwd_hdrs, start, subquery_depth);
        }
        if let Some(ref sel) = parsed_select {
            // Derived-table subquery (`SELECT ... FROM (<inner SELECT>) [AS alias]`):
            // Execute the inner distributed query through Coordinator scatter-gather, then
            // evaluate the outer SELECT (WHERE / GROUP BY / aggregates / STDDEV / VAR / ORDER / LIMIT)
            // directly in memory over the merged derived table (zero disk I/O)!
            if can_exec_derived_subquery(sel) {
                if subquery_depth >= MAX_DERIVED_SUBQUERY_DEPTH {
                    return Err((
                        400,
                        "derived-table subquery nesting exceeds maximum depth (8)".into(),
                    ));
                }
                return execute_derived_subquery_select(
                    state,
                    sql_text,
                    sel,
                    fwd_hdrs,
                    start,
                    subquery_depth,
                );
            }
            // Distributed Arrow IPC Shuffle Exchange:
            // 1. Cross-shard non-colocated JOINs (`spans JOIN memories`, etc.)
            //    Trace-colocated JOINs (`spans c JOIN spans p ON c.trace_id = p.trace_id`,
            //    `scores sc JOIN spans s ON sc.trace_id = s.trace_id`) run 100% shard-local + Dremel!
            // 2. Cross-shard `users` & `conversations` (`sessions`) full accumulator shuffle + post-merge SQL!
            let has_agg_or_gb = !sel.group_by.is_empty()
                || !sel.group_by_exprs.is_empty()
                || sel.projections.iter().any(|p| match p {
                    crate::query::ast::SelectItem::Expr { expr, .. } => expr_contains_any_agg(expr),
                    _ => false,
                });
            let colocated_join = is_trace_colocated_join(sel)
                && !select_has_any_subquery(sel)
                && !select_has_unmergeable_cross_shard_ops(sel)
                && (!has_agg_or_gb || build_dremel_plan(sql_text, sel).is_some());
            let can_shuffle_join =
                !sel.joins.is_empty() && !colocated_join && !select_has_any_subquery(sel);
            let is_physical_custom_entity = sel.from_raw_name.as_deref().is_some_and(|raw| {
                let low = raw.to_ascii_lowercase();
                matches!(low.as_str(), "trace_sessions" | "end_users")
                    && shard_has_physical_custom_table(state, &shards[0].1, &low, fwd_hdrs)
            });
            let can_shuffle_entity = sel.joins.is_empty()
                && matches!(
                    sel.from,
                    crate::query::ast::TableRef::Users | crate::query::ast::TableRef::Conversations
                )
                && !is_physical_custom_entity
                && !select_has_any_subquery(sel);
            if can_shuffle_join || can_shuffle_entity {
                let shard_eps: Vec<Vec<String>> =
                    shards.iter().map(|(_, eps)| eps.clone()).collect();
                let spill_dir = state
                    .resolve_spill_base_dir()
                    .map_err(|e| (500, format!("failed to prepare coordinator spill dir: {e}")))?;
                let spill_budget =
                    crate::query::executor::QueryExecutionContext::env_spill_memory_bytes()
                        .unwrap_or_else(|| {
                            state
                                .coordinator_memory_limit_bytes
                                .min(state.max_fanin_bytes)
                                .max(16 * 1024)
                        });
                let exchange = ShuffleExchange::new(shard_eps)
                    .with_mtls_client(state.effective_client_tls().cloned())
                    .with_max_fanin_bytes(state.max_fanin_bytes)
                    .with_spill_dir(Some(spill_dir))
                    .with_spill_budget_bytes(spill_budget)
                    .with_spill_key_ring(state.spill_key_ring.clone())
                    .with_fwd_headers(fwd_hdrs.to_vec());
                let qr = if can_shuffle_join {
                    exchange.execute_join_shuffle_query(sel, start)?
                } else {
                    exchange.execute_entity_shuffle_query(sel, start)?
                };
                return Ok(MergedQueryResult {
                    columns: qr.columns,
                    rows: qr.rows.into_iter().map(JsonValue::Array).collect(),
                    rows_as_arrays: true,
                    shards_queried: shards.len(),
                    segments_scanned: qr.segments_scanned as i64,
                    segments_pruned: qr.segments_pruned as i64,
                    elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
                });
            }
            if select_has_unmergeable_cross_shard_ops(sel) {
                return Err((
                    400,
                    "distributed scatter-gather rejects non-associative cross-shard WINDOW/SUBQUERY/CTE/ROLLUP (route by trace_id or query COUNT/COUNT(DISTINCT)/SUM/MIN/MAX/AVG/STDDEV/VAR/P50..P99/COUNT_IF/CASE/DISTINCT/HAVING/JOIN)".into(),
                ));
            }
        } else if !is_read_only_select && !sql_text.is_empty() {
            return Err((
                400,
                "distributed scatter-gather only allows read-only SELECT, HYBRID SEARCH, EXPLAIN, EXPLAIN ANALYZE, and STATS statements across multiple shards".into(),
            ));
        }
    }

    // Every `trace_id` lives on 1 shard, so `GROUP BY trace_id ... ORDER BY ... LIMIT K` on
    // `spans`/`scores` has disjoint groups across shards and can push `LIMIT offset + limit`
    // directly to each shard (sending <= K rows per shard instead of 60k+ rows)!
    let colocated_trace_gb_topk = shards.len() > 1
        && parsed_select
            .as_ref()
            .is_some_and(is_trace_colocated_group_by_topk);

    // BigQuery / Dremel multi-level MapReduce planner:
    // Rewrites AVG -> (SUM, COUNT), STDDEV/VAR -> Chan's (COUNT, SUM, VARPOP),
    // COUNT(DISTINCT)/UNIQ -> HLL_SKETCH, P25..P99/QUANTILE -> DDSKETCH,
    // COUNT_IF/SUM_IF/AVG_IF, post-aggregate CASE WHEN / arithmetic / scalar functions, and HAVING!
    let dremel_plan = if shards.len() > 1
        && !colocated_trace_gb_topk
        && let Some(ref sel) = parsed_select
    {
        build_dremel_plan(sql_text, sel)
    } else {
        None
    };

    // Inject hidden trailing `ORDER BY` expressions when a non-grouped, non-DISTINCT multi-shard
    // query sorts by a column not present in its `SELECT` list so global Top-K merge is 100% exact!
    let mut hidden_order_aliases: Vec<(usize, String)> = Vec::new();
    let sql_with_hidden_ord = if dremel_plan.is_none()
        && shards.len() > 1
        && let Some(ref sel) = parsed_select
        && !sel.distinct
        && !sel.order_by.is_empty()
        && sel.group_by.is_empty()
        && sel.group_by_exprs.is_empty()
        && !sel
            .projections
            .iter()
            .any(|p| matches!(p, crate::query::ast::SelectItem::Wildcard))
        && !sel.projections.iter().any(|p| match p {
            crate::query::ast::SelectItem::Expr { expr, .. } => expr_contains_any_agg(expr),
            _ => false,
        })
    {
        let projected_names: Vec<String> = sel
            .projections
            .iter()
            .filter_map(projection_output_name)
            .collect();
        let projected_expr_sqls: Vec<Option<String>> = sel
            .projections
            .iter()
            .map(|p| match p {
                crate::query::ast::SelectItem::Expr { expr, .. } => {
                    format_expr_sql(expr).map(|s| s.to_ascii_lowercase())
                }
                _ => None,
            })
            .collect();
        let mut extras: Vec<String> = Vec::new();
        for (ob_idx, ob) in sel.order_by.iter().enumerate() {
            if let Some(crate::query::ast::Expr::Literal(crate::query::ast::Literal::Int(ord))) =
                &ob.expr
                && *ord >= 1
                && (*ord as usize) <= sel.projections.len()
            {
                continue;
            }
            if projected_names
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&ob.column))
            {
                continue;
            }
            if let Some(ob_sql) = ob
                .expr
                .as_ref()
                .and_then(format_expr_sql)
                .map(|s| s.to_ascii_lowercase())
                && projected_expr_sqls
                    .iter()
                    .any(|pe| pe.as_deref() == Some(ob_sql.as_str()))
            {
                continue;
            }
            let expr_sql = ob
                .expr
                .as_ref()
                .and_then(format_expr_sql)
                .unwrap_or_else(|| ob.column.clone());
            let alias = format!("__tdb_ord_{ob_idx}");
            extras.push(format!("{expr_sql} AS {alias}"));
            hidden_order_aliases.push((ob_idx, alias));
        }
        if extras.is_empty() {
            None
        } else {
            inject_extra_select_items(sql_text, &extras)
        }
    } else {
        None
    };
    let effective_base_sql = sql_with_hidden_ord.as_deref().unwrap_or(sql_text);

    // Detect simple associative multi-shard aggregations (`COUNT`/`SUM`/`MIN`/`MAX`/`ANY`/`ANYLAST`)
    // BEFORE fanout so we can (a) strip redundant shard-side `ORDER BY` + `LIMIT` and (b) pre-partition
    // single-key `GROUP BY` rows directly on the parallel shard worker threads (e.g. C7 `end_user_id`!).
    let simple_agg_col_kinds: Option<Vec<DremelAggKind>> = if dremel_plan.is_none()
        && shards.len() > 1
        && !colocated_trace_gb_topk
        && hybrid_search_limit.is_none()
        && explain_mode.is_none()
        && let Some(ref sel) = parsed_select
        && !sel
            .projections
            .iter()
            .any(|p| matches!(p, crate::query::ast::SelectItem::Wildcard))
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
                    "MIN" | "MINIF" | "MIN_IF" | "MINORNULL" => DremelAggKind::Min,
                    "MAX" | "MAXIF" | "MAX_IF" | "MAXORNULL" => DremelAggKind::Max,
                    "ANY" | "ANYHEAVY" | "ANYIF" | "ANY_IF" => DremelAggKind::AnyVal,
                    "ANYLAST" | "ANY_LAST" | "ANYLASTIF" | "ANY_LAST_IF" => {
                        DremelAggKind::AnyLastVal
                    }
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
            Some(col_kinds)
        } else {
            None
        }
    } else {
        None
    };

    let rewritten_sql = if let Some(ref plan) = dremel_plan {
        Some(plan.map_sql.clone())
    } else if shards.len() > 1
        && let Some(ref sel) = parsed_select
        && simple_agg_col_kinds.is_some()
        && sel.limit_by.is_none()
        && sel.having.is_none()
        && sel.ctes.is_empty()
        && sel.set_ops.is_empty()
        && (!sel.order_by.is_empty() || sel.limit.is_some() || sel.offset > 0)
    {
        // Non-colocated multi-shard grouped/scalar simple-agg query (e.g. C7 `GROUP BY end_user_id`):
        // Coordinator performs global merge + `ORDER BY` + `OFFSET`/`LIMIT`, so strip redundant
        // shard-side `ORDER BY` + `LIMIT`/`OFFSET` (avoids sorting 4,000 partial groups on every shard!).
        Some(strip_trailing_order_limit_offset(effective_base_sql))
    } else if shards.len() > 1
        && let Some(ref sel) = parsed_select
        && (sel.limit.is_some() || sel.offset > 0)
    {
        let has_agg = sel.projections.iter().any(|p| match p {
            crate::query::ast::SelectItem::Expr { expr, .. } => expr_contains_any_agg(expr),
            _ => false,
        });
        if colocated_trace_gb_topk
            || (sel.group_by.is_empty() && sel.group_by_exprs.is_empty() && !has_agg)
        {
            if let Some(lim) = sel.limit {
                let top_k = sel.offset.saturating_add(lim);
                Some(format!(
                    "{} LIMIT {}",
                    strip_trailing_limit_offset(effective_base_sql),
                    top_k
                ))
            } else {
                Some(strip_trailing_limit_offset(effective_base_sql))
            }
        } else {
            Some(strip_trailing_limit_offset(effective_base_sql))
        }
    } else {
        sql_with_hidden_ord.clone()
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
    let shard_hdrs = build_internal_tdbr_headers(fwd_hdrs);
    let predecode_kinds: Option<&[DremelAggKind]> = dremel_plan.as_ref().and_then(|p| {
        if p.map_kinds
            .iter()
            .any(|k| matches!(k, DremelAggKind::Hll | DremelAggKind::DdSketch))
        {
            Some(p.map_kinds.as_slice())
        } else {
            None
        }
    });
    // Shard-thread direct pre-partitioning config for single-key multi-shard Dremel & simple-agg queries
    // (C4, C7, C8): eliminates single-threaded 32K-row copy + hash-partitioning pass completely!
    let prepart_cfg: Option<ShardPrePartitionCfg> = if shards.len() > 1 {
        let active_kinds = dremel_plan
            .as_ref()
            .map(|p| p.map_kinds.as_slice())
            .or(simple_agg_col_kinds.as_deref());
        active_kinds.and_then(|kinds| {
            let has_cross_col_ref = kinds.iter().any(|k| {
                matches!(
                    k,
                    DremelAggKind::ChanVar { .. }
                        | DremelAggKind::ArgExtreme { .. }
                        | DremelAggKind::PebayCov { .. }
                )
            });
            if has_cross_col_ref {
                return None;
            }
            let mut single_gci: Option<usize> = None;
            for (ci, k) in kinds.iter().enumerate() {
                if matches!(k, DremelAggKind::GroupKey) {
                    if single_gci.is_some() {
                        return None;
                    }
                    single_gci = Some(ci);
                }
            }
            let gci = single_gci?;
            let avail = std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(4);
            let num_parts = if avail >= 8 {
                8
            } else if avail >= 4 {
                4
            } else if avail >= 2 {
                2
            } else {
                1
            };
            if num_parts <= 1 {
                return None;
            }
            Some(ShardPrePartitionCfg {
                gci,
                num_parts,
                part_bh: crate::query::executor::FastBuildHasher::new(),
                expected_cols: kinds.len(),
            })
        })
    } else {
        None
    };

    // Zero-copy raw-TDBR streaming eligibility: single-key multi-shard grouped aggregation where ALL
    // non-key map columns are in `{Count, Sum, Min, Max, Hll}` (covers C4, C7, C8 and all SQL rollups!).
    // Keeps raw `rbody: Vec<u8>` untouched on shard worker threads -> ZERO `Vec<DremelCell>`,
    // ZERO `String` clones for 35K+ keys, ZERO `Box<HllSketch>` / `base64` allocs per row!
    let raw_tdbr_cfg: Option<(usize, usize)> = if shards.len() > 1 {
        let active_kinds = dremel_plan
            .as_ref()
            .map(|p| p.map_kinds.as_slice())
            .or(simple_agg_col_kinds.as_deref());
        active_kinds.and_then(|kinds| {
            let mut single_gci: Option<usize> = None;
            for (ci, k) in kinds.iter().enumerate() {
                match k {
                    DremelAggKind::GroupKey => {
                        if single_gci.is_some() {
                            return None;
                        }
                        single_gci = Some(ci);
                    }
                    DremelAggKind::Count
                    | DremelAggKind::Sum
                    | DremelAggKind::Min
                    | DremelAggKind::Max
                    | DremelAggKind::Hll => {}
                    _ => return None,
                }
            }
            Some((single_gci?, kinds.len()))
        })
    } else {
        None
    };
    let raw_tdbr_expected_cols = raw_tdbr_cfg.map(|(_, exp_cols)| exp_cols);

    // Bounded worker pool (<= MAX_FANOUT_WORKERS = 32) so 256-shard clusters NEVER exhaust OS threads!
    type ShardQueryFanoutItem = (usize, u32, std::result::Result<ShardQueryPayload, (u16, String)>);
    let worker_count = shards.len().clamp(1, MAX_FANOUT_WORKERS);
    let next_idx = AtomicUsize::new(0);
    let mut results: Vec<ShardQueryFanoutItem> =
        if worker_count == 1 {
            let (shard_id, ref eps) = shards[0];
            vec![(
                0,
                shard_id,
                (|| {
                    let (code, rbody) = send_with_safe_failover_budgeted(
                        state,
                        eps,
                        "POST",
                        "/api/v1/query",
                        &body,
                        &shard_hdrs,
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
                    decode_shard_query_response_raw(
                        rbody,
                        per_shard_cap,
                        predecode_kinds,
                        prepart_cfg,
                        raw_tdbr_expected_cols,
                    )
                })(),
            )]
        } else {
            let batches: Vec<Vec<ShardQueryFanoutItem>> =
                thread::scope(|scope| {
                    let handles: Vec<_> = (0..worker_count)
                        .map(|_| {
                            let b = &body;
                            let fb = &fanin_bytes;
                            let next_ref = &next_idx;
                            let shards_ref = &shards;
                            let hdrs_ref = &shard_hdrs;
                            scope.spawn(move || {
                                let mut local = Vec::new();
                                loop {
                                    let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                                    if idx >= shards_ref.len() {
                                        break;
                                    }
                                    let (shard_id, ref eps) = shards_ref[idx];
                                    let res = (|| {
                                        let (code, rbody) = send_with_safe_failover_budgeted(
                                            state,
                                            eps,
                                            "POST",
                                            "/api/v1/query",
                                            b,
                                            hdrs_ref,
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
                                        decode_shard_query_response_raw(
                                            rbody,
                                            per_shard_cap,
                                            predecode_kinds,
                                            prepart_cfg,
                                            raw_tdbr_expected_cols,
                                        )
                                    })();
                                    local.push((idx, shard_id, res));
                                }
                                local
                            })
                        })
                        .collect();
                    handles
                        .into_iter()
                        .map(|h| {
                            h.join().unwrap_or_else(|_| {
                                vec![(
                                    usize::MAX,
                                    0,
                                    Err((500, "shard query worker panicked".into())),
                                )]
                            })
                        })
                        .collect()
                });
            batches.into_iter().flatten().collect()
        };
    results.sort_by_key(|(idx, _, _)| *idx);

    // Distributed `EXPLAIN` / `EXPLAIN ANALYZE` / `EXPLAIN ESTIMATE` cross-shard aggregation!
    if let Some(emode) = explain_mode
        && shards.len() > 1
    {
        let mut total_scanned = 0i64;
        let mut total_pruned = 0i64;
        let mut total_rows_scanned = 0i64;
        let mut shard_vals: Vec<(u32, ShardQueryPayload)> = Vec::with_capacity(results.len());
        for (_, shard_id, r) in results {
            let p = r?;
            total_scanned += p.segments_scanned;
            total_pruned += p.segments_pruned;
            shard_vals.push((shard_id, p));
        }

        if emode == ExplainMode::Estimate {
            let cols = vec![
                "database".to_string(),
                "table".to_string(),
                "parts".to_string(),
                "rows".to_string(),
                "marks".to_string(),
            ];
            let mut db_name = "default".to_string();
            let mut tbl_name = "unknown".to_string();
            let mut sum_parts = 0i64;
            let mut sum_rows = 0i64;
            let mut sum_marks = 0i64;
            for (_, p) in shard_vals {
                let rows = p.rows.into_json_rows();
                if let Some(first_row) = rows.first() {
                    if let Some(s) = first_row.first().and_then(|x| x.as_str())
                        && !s.is_empty()
                    {
                        db_name = s.to_string();
                    }
                    if let Some(s) = first_row.get(1).and_then(|x| x.as_str())
                        && !s.is_empty()
                    {
                        tbl_name = s.to_string();
                    }
                    sum_parts += first_row.get(2).and_then(|x| x.as_i64()).unwrap_or(0);
                    sum_rows += first_row.get(3).and_then(|x| x.as_i64()).unwrap_or(0);
                    sum_marks += first_row.get(4).and_then(|x| x.as_i64()).unwrap_or(0);
                }
            }
            let vals = vec![
                JsonValue::String(db_name),
                JsonValue::String(tbl_name),
                JsonValue::Int(sum_parts),
                JsonValue::Int(sum_rows),
                JsonValue::Int(sum_marks),
            ];
            return Ok(MergedQueryResult {
                columns: cols,
                rows: vec![JsonValue::Array(vals)],
                rows_as_arrays: false,
                shards_queried: shards.len(),
                segments_scanned: total_scanned,
                segments_pruned: total_pruned,
                elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        }

        let out_cols = vec!["shard".to_string(), "plan".to_string()];
        let mut out_rows = Vec::with_capacity(shard_vals.len() + 1);
        for (shard_id, p) in shard_vals {
            let text_out = p.text_output;
            let rows = p.rows.into_json_rows();
            let plan_txt = rows
                .first()
                .and_then(|row| row.first())
                .and_then(|x| x.as_str())
                .or(text_out.as_deref())
                .unwrap_or("")
                .to_string();
            if let Some(rc) = parse_metric_i64_from_plan_text(&plan_txt, "rows_scanned=")
                .or_else(|| parse_metric_i64_from_plan_text(&plan_txt, "rows_returned="))
            {
                total_rows_scanned += rc;
            }
            out_rows.push(JsonValue::Array(vec![
                JsonValue::String(format!("shard_{shard_id}")),
                JsonValue::String(plan_txt),
            ]));
        }
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        let label = match emode {
            ExplainMode::Analyze => "ExplainAnalyze",
            ExplainMode::Plan => "Explain",
            ExplainMode::Estimate => "ExplainEstimate",
        };
        let summary_txt = format!(
            "Distributed{label}: shards_queried={}, segments_scanned={}, segments_pruned={}, rows_scanned={}, elapsed_ms={elapsed_ms:.3}",
            shards.len(),
            total_scanned,
            total_pruned,
            total_rows_scanned,
        );
        out_rows.push(JsonValue::Array(vec![
            JsonValue::String("coordinator_summary".to_string()),
            JsonValue::String(summary_txt),
        ]));
        return Ok(MergedQueryResult {
            columns: out_cols,
            rows: out_rows,
            rows_as_arrays: false,
            shards_queried: shards.len(),
            segments_scanned: total_scanned,
            segments_pruned: total_pruned,
            elapsed_ms,
        });
    }

    let mut columns: Vec<String> = Vec::new();
    let mut total_scanned = 0i64;
    let mut total_pruned = 0i64;
    let mut total_rows_est = 0usize;
    let mut payloads: Vec<ShardQueryPayload> = Vec::with_capacity(results.len());

    for (_, _, r) in results {
        let p = r?;
        if columns.is_empty() && !p.columns.is_empty() {
            columns = p.columns.clone();
        }
        total_scanned += p.segments_scanned;
        total_pruned += p.segments_pruned;
        total_rows_est += p.rows.len();
        payloads.push(p);
    }

    // Two-phase / N-tier Dremel distributed re-aggregation:
    // Fast Path A: Zero-Copy Direct-from-TDBR Streaming Reducer (C4, C7, C8 — ZERO per-row heap allocs!).
    // Fast Path B: Shard-thread pre-partitioned Dremel / simple-agg merge + parallel finalize.
    let mut merged_rows: Vec<Vec<JsonValue>> = if let Some(ref plan) = dremel_plan
        && !columns.is_empty()
        && columns.len() == plan.map_kinds.len()
    {
        let final_cols: Vec<String> = plan
            .final_specs
            .iter()
            .map(|s| s.name().to_string())
            .collect();
        let all_raw_tdbr = raw_tdbr_cfg.is_some()
            && !payloads.is_empty()
            && payloads
                .iter()
                .all(|p| matches!(p.rows, ShardRows::RawTdbr(_)));
        let raw_attempt = if all_raw_tdbr
            && let Some((gci, _)) = raw_tdbr_cfg
        {
            let frames: Vec<&RawTdbrFrame> = payloads
                .iter()
                .filter_map(|p| match &p.rows {
                    ShardRows::RawTdbr(f) => Some(f),
                    _ => None,
                })
                .collect();
            let top_k_opt = parsed_select.as_ref().and_then(|sel| {
                if sel.distinct
                    || sel.limit_by.is_some()
                    || plan.having.is_some()
                    || sel.order_by.is_empty()
                {
                    return None;
                }
                let lim = sel.limit?;
                let keep = sel.offset.saturating_add(lim);
                let specs = resolve_select_order_by_specs(sel, &final_cols, &hidden_order_aliases);
                if specs.is_empty() {
                    None
                } else {
                    Some((keep, specs))
                }
            });
            match reduce_raw_tdbr_single_key(
                &frames,
                total_rows_est,
                gci,
                &plan.map_kinds,
                InlineFinalMode::DremelPlan(plan),
                top_k_opt.as_ref().map(|(k, s)| (*k, s.as_slice())),
            ) {
                Ok(rows) => Some(rows),
                Err(RawTdbrErr::Malformed(msg)) => return Err((502, msg)),
                Err(RawTdbrErr::Unsupported) => None,
            }
        } else {
            None
        };
        let out_rows = if let Some(rows) = raw_attempt {
            rows
        } else if let Some(pp) = prepart_cfg
            && pp.expected_cols == columns.len()
        {
            let part_chunks = transpose_shard_prepartitioned_chunks(payloads, pp);
            reduce_and_finalize_prepartitioned_dremel_plan(
                part_chunks,
                total_rows_est,
                pp.gci,
                plan,
            )
        } else {
            let mut dremel_rows: Vec<Vec<DremelCell>> = Vec::with_capacity(total_rows_est);
            for p in payloads {
                dremel_rows.extend(p.rows.into_dremel_rows());
            }
            reduce_and_finalize_dremel_plan(dremel_rows, plan)
        };
        columns = final_cols;
        out_rows
    } else if let Some(ref col_kinds) = simple_agg_col_kinds
        && !columns.is_empty()
        && columns.len() == col_kinds.len()
    {
        if total_rows_est == 0 {
            Vec::new()
        } else {
            let all_raw_tdbr = raw_tdbr_cfg.is_some()
                && !payloads.is_empty()
                && payloads
                    .iter()
                    .all(|p| matches!(p.rows, ShardRows::RawTdbr(_)));
            let raw_attempt = if all_raw_tdbr
                && let Some((gci, _)) = raw_tdbr_cfg
            {
                let frames: Vec<&RawTdbrFrame> = payloads
                    .iter()
                    .filter_map(|p| match &p.rows {
                        ShardRows::RawTdbr(f) => Some(f),
                        _ => None,
                    })
                    .collect();
                let top_k_opt = parsed_select.as_ref().and_then(|sel| {
                    if sel.distinct || sel.limit_by.is_some() || sel.order_by.is_empty() {
                        return None;
                    }
                    let lim = sel.limit?;
                    let keep = sel.offset.saturating_add(lim);
                    let specs = resolve_select_order_by_specs(sel, &columns, &hidden_order_aliases);
                    if specs.is_empty() {
                        None
                    } else {
                        Some((keep, specs))
                    }
                });
                match reduce_raw_tdbr_single_key(
                    &frames,
                    total_rows_est,
                    gci,
                    col_kinds,
                    InlineFinalMode::SimpleAgg,
                    top_k_opt.as_ref().map(|(k, s)| (*k, s.as_slice())),
                ) {
                    Ok(rows) => Some(rows),
                    Err(RawTdbrErr::Malformed(msg)) => return Err((502, msg)),
                    Err(RawTdbrErr::Unsupported) => None,
                }
            } else {
                None
            };
            if let Some(rows) = raw_attempt {
                rows
            } else if let Some(pp) = prepart_cfg
                && pp.expected_cols == columns.len()
            {
                let part_chunks = transpose_shard_prepartitioned_chunks(payloads, pp);
                reduce_prepartitioned_simple_agg(part_chunks, total_rows_est, pp.gci, col_kinds)
            } else {
                let mut dremel_rows: Vec<Vec<DremelCell>> = Vec::with_capacity(total_rows_est);
                for p in payloads {
                    dremel_rows.extend(p.rows.into_dremel_rows());
                }
                let groups = reduce_dremel_rows(dremel_rows, col_kinds);
                groups
                    .into_iter()
                    .map(|accs| accs.into_iter().map(|a| a.into_json()).collect())
                    .collect()
            }
        }
    } else {
        let mut rows_acc: Vec<Vec<JsonValue>> = Vec::with_capacity(total_rows_est);
        for p in payloads {
            rows_acc.extend(p.rows.into_json_rows());
        }

        // Distributed `HYBRID SEARCH` top-K cross-shard merge (sorted by score DESC with deterministic tie-break)!
        if let Some(top_k) = hybrid_search_limit {
            if columns.is_empty() {
                columns = vec![
                    "trace_id".into(),
                    "span_id".into(),
                    "rrf_score".into(),
                    "bm25_rank".into(),
                    "vec_rank".into(),
                    "preview".into(),
                ];
            }
            let score_idx = columns
                .iter()
                .position(|c| c.eq_ignore_ascii_case("rrf_score") || c.eq_ignore_ascii_case("score"))
                .unwrap_or(2);
            let tid_idx = columns
                .iter()
                .position(|c| c.eq_ignore_ascii_case("trace_id"))
                .unwrap_or(0);
            let sid_idx = columns
                .iter()
                .position(|c| c.eq_ignore_ascii_case("span_id"))
                .unwrap_or(1);

            let score_of = |row: &Vec<JsonValue>| -> f64 {
                row.get(score_idx)
                    .and_then(|v| v.as_f64())
                    .filter(|f| !f.is_nan())
                    .unwrap_or(f64::NEG_INFINITY)
            };
            let key_of = |row: &Vec<JsonValue>| -> (String, String) {
                let t = row
                    .get(tid_idx)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                let s = row
                    .get(sid_idx)
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_string();
                (t, s)
            };

            // Sort descending by score, breaking ties deterministically by (trace_id ASC, span_id ASC)
            rows_acc.sort_by(|ra, rb| {
                let sa = score_of(ra);
                let sb = score_of(rb);
                let cmp_score = sb.total_cmp(&sa);
                if cmp_score != std::cmp::Ordering::Equal {
                    return cmp_score;
                }
                key_of(ra).cmp(&key_of(rb))
            });

            // Deduplicate by (trace_id, span_id) keeping highest score (already sorted DESC!)
            let mut seen_hits: HashSet<(String, String)> = HashSet::with_capacity(rows_acc.len());
            rows_acc.retain(|row| {
                let k = key_of(row);
                if k.0.is_empty() && k.1.is_empty() {
                    true
                } else {
                    seen_hits.insert(k)
                }
            });
            rows_acc.truncate(top_k);

            return Ok(MergedQueryResult {
                columns,
                rows: rows_acc.into_iter().map(JsonValue::Array).collect(),
                rows_as_arrays: false,
                shards_queried: shards.len(),
                segments_scanned: total_scanned,
                segments_pruned: total_pruned,
                elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
            });
        }
        rows_acc
    };

    // Cross-shard `SELECT DISTINCT`: union & deduplicate rows across all shards BEFORE global ORDER BY + LIMIT/OFFSET!
    if shards.len() > 1
        && let Some(ref sel) = parsed_select
        && sel.distinct
        && !merged_rows.is_empty()
    {
        let visible_len = columns.len().saturating_sub(hidden_order_aliases.len());
        let mut seen: HashSet<Vec<String>> = HashSet::with_capacity(merged_rows.len());
        merged_rows.retain(|row| {
            let key: Vec<String> = (0..visible_len)
                .map(|ci| {
                    row.get(ci)
                        .map(|v| v.to_canonical_string())
                        .unwrap_or_else(|| "null".to_string())
                })
                .collect();
            seen.insert(key)
        });
    }

    // Re-apply global ORDER BY (supports aliases, columns, expressions, 1-based ordinals, AND hidden unprojected ORDER BY!), OFFSET & LIMIT
    if let Some(ref sel) = parsed_select {
        if !sel.order_by.is_empty() {
            let specs = resolve_select_order_by_specs(sel, &columns, &hidden_order_aliases);
            if !specs.is_empty() {
                let cmp_rows = |ra: &Vec<JsonValue>, rb: &Vec<JsonValue>| {
                    for &(idx, desc) in &specs {
                        let va = ra.get(idx).unwrap_or(&JsonValue::Null);
                        let vb = rb.get(idx).unwrap_or(&JsonValue::Null);
                        let ord = cell_sort_cmp(va, vb);
                        if ord != std::cmp::Ordering::Equal {
                            return if desc { ord.reverse() } else { ord };
                        }
                    }
                    std::cmp::Ordering::Equal
                };
                if sel.limit_by.is_none()
                    && let Some(lim) = sel.limit
                {
                    let keep = sel.offset.saturating_add(lim);
                    if keep == 0 {
                        merged_rows.clear();
                    } else if keep < merged_rows.len() {
                        merged_rows.select_nth_unstable_by(keep - 1, cmp_rows);
                        merged_rows.truncate(keep);
                        merged_rows.sort_by(cmp_rows);
                    } else {
                        merged_rows.sort_by(cmp_rows);
                    }
                } else {
                    merged_rows.sort_by(cmp_rows);
                }
            }
        }
        // Enforce global ClickHouse `LIMIT N BY <exprs>` across merged multi-shard rows
        // (after global `ORDER BY`, before global `OFFSET`/`LIMIT`)!
        if shards.len() > 1
            && let Some((lim_n, ref by_exprs)) = sel.limit_by
        {
            let by_indices: Vec<Option<usize>> = by_exprs
                .iter()
                .map(|be| {
                    let key_name = format_expr_sql(be)?;
                    columns
                        .iter()
                        .position(|c| c.eq_ignore_ascii_case(&key_name))
                })
                .collect();
            let mut by_counts: HashMap<Vec<String>, usize> = HashMap::new();
            let mut kept = Vec::with_capacity(merged_rows.len());
            for row in merged_rows {
                let gkey: Vec<String> = by_indices
                    .iter()
                    .map(|opt| match opt {
                        Some(idx) => row
                            .get(*idx)
                            .map(|v| v.to_canonical_string())
                            .unwrap_or_default(),
                        None => String::new(),
                    })
                    .collect();
                let entry = by_counts.entry(gkey).or_insert(0);
                if *entry < lim_n {
                    *entry += 1;
                    kept.push(row);
                }
            }
            merged_rows = kept;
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

    // Pass-2 Exact Late-Payload Dremel Hydration (`GROUP BY <col> ... ANY(input|output)/ANYLAST(...) LIMIT K`):
    // Pass 1 ran pure columnar SIMD across shards WITHOUT hydrating 200 KiB Merkle payloads for 5,000+ groups,
    // then applied global HAVING / ORDER BY / OFFSET / LIMIT K. Now Pass 2 hydrates ONLY the <= K winning groups!
    if let Some(ref plan) = dremel_plan
        && let Some(ref lp) = plan.late_payload
        && !merged_rows.is_empty()
    {
        let (p2_scanned, p2_pruned) = execute_late_payload_pass2(
            state,
            &shards,
            fwd_hdrs,
            lp,
            &columns,
            &mut merged_rows,
        )?;
        total_scanned += p2_scanned;
        total_pruned += p2_pruned;
    }

    // Strip any synthetic `__tdb_ord_*` columns injected for unprojected global Top-K sorting.
    if !hidden_order_aliases.is_empty() && columns.len() >= hidden_order_aliases.len() {
        let keep_len = columns.len() - hidden_order_aliases.len();
        columns.truncate(keep_len);
        for row in &mut merged_rows {
            row.truncate(keep_len);
        }
    }

    Ok(MergedQueryResult {
        columns,
        rows: merged_rows.into_iter().map(JsonValue::Array).collect(),
        rows_as_arrays: false,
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
    // Classified from the parsed statement, so an inline comment
    // (`OPTIMIZE /* x */ TABLE spans FINAL`) cannot slip past the word match below:
    // `broadcast_cluster_ddl` then refuses it.
    if is_coordinator_refused_lww_full_reconcile(sql) {
        return true;
    }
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
            | ["SYSTEM", "DROP", "QUERY", ..]
            | ["SYSTEM", "SYNC", "REPLICA", ..]
            | ["ALTER", "TABLE", ..]
            | ["RENAME", "TABLE", ..]
            | ["RENAME", "DICTIONARY", ..]
            | ["TRUNCATE", "TABLE", ..]
            | ["TRUNCATE", _, ..]
            | ["UPDATE", _, "SET", ..]
            | ["DELETE", "FROM", ..]
            | ["DELETE", "USER", ..]
            | ["PURGE", ..]
            | ["CREATE", "POLICY", ..]
            | ["DROP", "POLICY", ..]
            | ["CREATE", "ROLE", ..]
            | ["DROP", "ROLE", ..]
            | ["GRANT", ..]
            | ["REVOKE", ..]
            | ["REFRESH", "MATERIALIZED", "VIEW", ..]
            | ["APPLY", "RETENTION", ..]
    )
}

/// `true` when `sql` is `OPTIMIZE TABLE <span table> FINAL`, the operator full LWW reconcile
/// (see [`crate::query::executor::is_lww_full_reconcile_stmt`]). The coordinator refuses it in its
/// broadcast path: run on every shard or replica at once, it would hold each node's flush gate
/// and write lock for a whole-store rewrite at the same time. It must be issued directly on each
/// node, one node at a time. `OPTIMIZE TABLE <span table>` without `FINAL` still broadcasts.
pub fn is_coordinator_refused_lww_full_reconcile(sql: &str) -> bool {
    // Cheap pre-check so ordinary queries are not parsed twice.
    let up = sql.to_ascii_uppercase();
    if !(up.contains("OPTIMIZE") && up.contains("FINAL")) {
        return false;
    }
    crate::query::parser::parse_query(strip_leading_sql_comments(sql).trim())
        .is_ok_and(|stmt| crate::query::executor::is_lww_full_reconcile_stmt(&stmt))
}

/// `true` when a `POST /api/v1/admin/migrations/record` body (`statements: [...]` or `sql: "..."`)
/// carries any statement the coordinator refuses ([`is_coordinator_refused_lww_full_reconcile`]).
/// The coordinator sends that body to every replica, and each node runs the statements outside
/// replicated apply, so a full LWW reconcile there would run on every replica at once.
pub fn migration_body_has_refused_lww_full_reconcile(body: &[u8]) -> bool {
    let Ok(s) = std::str::from_utf8(body) else {
        return false;
    };
    let Ok(parsed) = json::parse(s) else {
        return false;
    };
    let mut sqls: Vec<String> = Vec::new();
    if let Some(arr) = parsed.get("statements").and_then(|v| v.as_array()) {
        sqls.extend(arr.iter().filter_map(|v| v.as_str()).map(str::to_string));
    } else if let Some(sql) = parsed.get("sql").and_then(|v| v.as_str()) {
        sqls.push(sql.to_string());
    }
    sqls.iter()
        .flat_map(|s| crate::storage::migrations::split_sql_statements(s))
        .any(|stmt| is_coordinator_refused_lww_full_reconcile(&stmt))
}

/// Broadcast a cluster DDL statement across every shard in the ring (replicating through
/// Multi-Raft `ExecuteDdl` when attached, or parallel HTTP `POST /api/v1/query`).
///
/// Refuses `OPTIMIZE TABLE <span table> FINAL` with HTTP 400 (see
/// [`is_coordinator_refused_lww_full_reconcile`]).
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
    if is_coordinator_refused_lww_full_reconcile(sql) {
        return Err(HttpResponse::error_json(
            400,
            "OPTIMIZE TABLE ... FINAL on a span table runs the full LWW reconcile and is not run \
             through the coordinator: issue it directly on each node, one node at a time. Use \
             OPTIMIZE TABLE without FINAL for cluster-wide compaction.",
        ));
    }
    let (_write_guard, ring, _) = state
        .enter_write_snapshot()
        .map_err(|e| HttpResponse::error_json(500, &e))?;
    state.invalidate_query_cache();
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
                                Duration::from_secs(30),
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
    if let Some(resp) = try_route_sql_insert(state, req, &sql_text, fwd_hdrs) {
        return resp;
    }
    let merged = match execute_scatter_gather_sql(state, &sql_text, parsed_req_obj, fwd_hdrs) {
        Ok(m) => m,
        Err((code, msg)) => return HttpResponse::error_json(code, &msg),
    };
    if accepts_tdbr(&req.headers) {
        let rows_pos = MergedQueryResult::take_positional_rows(&merged.columns, merged.rows);
        if let Ok(frame) = encode_tdbr(
            &merged.columns,
            &rows_pos,
            merged.elapsed_ms,
            merged.segments_scanned.max(0) as u64,
            merged.segments_pruned.max(0) as u64,
        ) {
            return HttpResponse::bytes(200, TDBR_MEDIA_TYPE, frame);
        }
        let row_count = rows_pos.len() as i64;
        let obj_rows = MergedQueryResult::take_object_rows(
            &merged.columns,
            rows_pos.into_iter().map(JsonValue::Array).collect(),
        );
        let mut out = BTreeMap::new();
        out.insert(
            "columns".into(),
            JsonValue::Array(merged.columns.into_iter().map(JsonValue::String).collect()),
        );
        out.insert("row_count".into(), JsonValue::Int(row_count));
        out.insert("rows".into(), JsonValue::Array(obj_rows));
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
        return HttpResponse::json(200, JsonValue::Object(out).to_canonical_string());
    }
    let row_count = merged.rows.len() as i64;
    let out_rows = if merged.rows_as_arrays {
        merged.rows
    } else {
        MergedQueryResult::take_object_rows(&merged.columns, merged.rows)
    };
    let mut out = BTreeMap::new();
    out.insert(
        "columns".into(),
        JsonValue::Array(merged.columns.into_iter().map(JsonValue::String).collect()),
    );
    out.insert("row_count".into(), JsonValue::Int(row_count));
    out.insert("rows".into(), JsonValue::Array(out_rows));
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
    // Strictly allow ONLY read-only SELECT / HYBRID SEARCH / EXPLAIN / EXPLAIN ANALYZE / STATS
    // on Arrow IPC scatter-gather so mutating DML/DDL statements can NEVER be fanned out or retried!
    let parsed_stmt = match crate::query::parser::parse_query(&sql_text) {
        Ok(st) => st,
        Err(e) => return HttpResponse::error_json(400, &format!("invalid Arrow query SQL: {e}")),
    };
    let pinned_tid = extract_pinned_trace_id_from_stmt(&parsed_stmt);
    let shards: Vec<Vec<String>> = {
        let Ok(ring) = state.ring.read() else {
            return HttpResponse::error_json(500, "coordinator ring lock poisoned");
        };
        if let Some(ref tid_key) = pinned_tid
            && let Some(sh) = ring
                .route_span(Some(tid_key), None)
                .or_else(|| ring.route(tid_key))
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
        return HttpResponse::error_json(503, "coordinator has no shards configured");
    }

    let (parsed_sel, force_coord_merge) = match parsed_stmt {
        crate::query::ast::Statement::Select(sel) => (Some(sel), false),
        crate::query::ast::Statement::HybridSearch { .. } => (None, true),
        crate::query::ast::Statement::Explain(ref inner)
        | crate::query::ast::Statement::ExplainAnalyze(ref inner)
        | crate::query::ast::Statement::ExplainEstimate(ref inner)
            if is_sql_readonly_statement(inner) =>
        {
            (None, true)
        }
        crate::query::ast::Statement::Stats => (None, false),
        _ => {
            return HttpResponse::error_json(
                400,
                "distributed Arrow Flight query strictly allows read-only SELECT, HYBRID SEARCH, EXPLAIN, EXPLAIN ANALYZE, and STATS statements",
            );
        }
    };

    let needs_two_phase_merge = force_coord_merge
        || if shards.len() > 1
            && let Some(ref sel) = parsed_sel
        {
            if can_exec_derived_subquery(sel) {
                true
            } else {
                let has_agg_or_gb = !sel.group_by.is_empty()
                    || !sel.group_by_exprs.is_empty()
                    || sel.projections.iter().any(|p| match p {
                        crate::query::ast::SelectItem::Expr { expr, .. } => {
                            expr_contains_any_agg(expr)
                        }
                        _ => false,
                    });
                let colocated_join = is_trace_colocated_join(sel)
                    && !select_has_any_subquery(sel)
                    && !select_has_unmergeable_cross_shard_ops(sel)
                    && (!has_agg_or_gb || build_dremel_plan(&sql_text, sel).is_some());
                let can_shuffle_join =
                    !sel.joins.is_empty() && !colocated_join && !select_has_any_subquery(sel);
                let is_physical_custom_entity = sel.from_raw_name.as_deref().is_some_and(|raw| {
                    let low = raw.to_ascii_lowercase();
                    matches!(low.as_str(), "trace_sessions" | "end_users")
                        && shard_has_physical_custom_table(state, &shards[0], &low, fwd_hdrs)
                });
                let can_shuffle_entity = sel.joins.is_empty()
                    && matches!(
                        sel.from,
                        crate::query::ast::TableRef::Users | crate::query::ast::TableRef::Conversations
                    )
                    && !is_physical_custom_entity
                    && !select_has_any_subquery(sel);
                if !can_shuffle_join
                    && !can_shuffle_entity
                    && select_has_unmergeable_cross_shard_ops(sel)
                {
                    return HttpResponse::error_json(
                        400,
                        "distributed Arrow query rejects non-associative cross-shard WINDOW/SUBQUERY/CTE/ROLLUP",
                    );
                }
                let has_agg = sel.projections.iter().any(|p| match p {
                    crate::query::ast::SelectItem::Expr { expr, .. } => expr_contains_any_agg(expr),
                    _ => false,
                });
                can_shuffle_join
                    || can_shuffle_entity
                    || sel.distinct
                    || !sel.group_by.is_empty()
                    || !sel.group_by_exprs.is_empty()
                    || sel.having.is_some()
                    || !sel.order_by.is_empty()
                    || sel.limit.is_some()
                    || sel.offset > 0
                    || has_agg
            }
        } else {
            false
        };

    if needs_two_phase_merge {
        let merged = match execute_scatter_gather_sql(state, &sql_text, parsed_req_obj, fwd_hdrs) {
            Ok(m) => m,
            Err((code, msg)) => return HttpResponse::error_json(code, &msg),
        };
        let rows_pos = MergedQueryResult::take_positional_rows(&merged.columns, merged.rows);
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
    let rows_pos = MergedQueryResult::take_positional_rows(&merged.columns, merged.rows);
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
    let is_core_score_target = matches!(target.as_str(), "scores" | "annotations");
    let is_legacy_score_alias = matches!(
        target.as_str(),
        "eval_results" | "tracer_eval_logger" | "tracer_eval_logger_v2" | "model_hub_score"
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
    if count == 0 && (is_span_target || is_core_score_target) {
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

    let is_score_target = is_core_score_target
        || (is_legacy_score_alias
            && ring.all_shards().first().is_none_or(|sg| {
                !shard_has_physical_custom_table(state, &sg.endpoints, &target, fwd_hdrs)
            }));
    if count == 0 && is_score_target {
        return HttpResponse::bytes(200, "text/plain; charset=utf-8", b"OK 0\n".to_vec());
    }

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
        // Partition custom-table rows by `trace_id` (or `id` for `traces` so physical `traces`
        // co-locates on the exact same shard as `spans`!, `trace_session_id` / `end_user_id` /
        // `item_hash` for companion tables); otherwise route to shard 0 (canonical owner).
        let mut by_shard: BTreeMap<u32, (Vec<String>, Vec<JsonValue>)> = BTreeMap::new();
        for row in rows_json {
            let target_sg = custom_table_row_shard_key(&target, &row)
                .and_then(|k| ring.route(&k))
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
                                    Duration::from_secs(30),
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
            let key = extract_span_partition_key(&sp);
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
                                .propose_span_batch_quorum(sid, batch, Duration::from_secs(30))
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
                                Duration::from_secs(30),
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
    if let Some(resp) = try_route_sql_insert(state, req, &sql, fwd_hdrs) {
        return resp;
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

    let row_count = merged.rows.len() as i64;
    let rows_pos = MergedQueryResult::take_positional_rows(&merged.columns, merged.rows);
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
                        .into_iter()
                        .map(|r| {
                            let mut rm = BTreeMap::new();
                            for (c, v) in merged.columns.iter().zip(r) {
                                rm.insert(c.clone(), v);
                            }
                            JsonValue::Object(rm)
                        })
                        .collect(),
                ),
            );
            m.insert("rows".into(), JsonValue::Int(row_count));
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
            m.insert("rows".into(), JsonValue::Int(row_count));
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
fn scatter_gather_vector_search(
    state: &CoordinatorState,
    req: &HttpRequest,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let k = std::str::from_utf8(&req.body)
        .ok()
        .and_then(|s| json::parse(s).ok())
        .and_then(|v| v.get("k").and_then(|x| x.as_u64()))
        .unwrap_or(10)
        .clamp(1, 10_000) as usize;
    let shards: Vec<Vec<String>> = match state.ring.read() {
        Ok(r) => r.all_shards().into_iter().map(|s| s.endpoints.clone()).collect(),
        Err(_) => return HttpResponse::error_json(500, "coordinator ring lock poisoned"),
    };
    let mut all_hits: Vec<(f64, JsonValue)> = Vec::new();
    let mut tot_probed = 0i64;
    let mut tot_scanned = 0i64;
    let mut tot_filtered = 0i64;
    let mut tot_rerank = 0i64;
    let mut tot_bytes = 0i64;
    let mut any_exact = false;
    for eps in &shards {
        match send_with_safe_failover(
            state,
            eps,
            "POST",
            "/api/v1/vectors/search",
            &req.body,
            fwd_hdrs,
            true,
            state.max_fanin_bytes,
        ) {
            Ok((code, body)) if (200..300).contains(&code) => {
                if let Ok(v) = json::parse(&String::from_utf8_lossy(&body)) {
                    if let Some(hits) = v.get("hits").and_then(|h| h.as_array()) {
                        for h in hits {
                            let dist = h.get("distance").and_then(|d| d.as_f64()).unwrap_or(f64::INFINITY);
                            all_hits.push((dist, h.clone()));
                        }
                    }
                    if let Some(st) = v.get("stats") {
                        tot_probed += st.get("clusters_probed").and_then(|x| x.as_i64()).unwrap_or(0);
                        tot_scanned += st.get("candidates_scanned").and_then(|x| x.as_i64()).unwrap_or(0);
                        tot_filtered += st.get("tenant_filtered_out").and_then(|x| x.as_i64()).unwrap_or(0);
                        tot_rerank += st.get("rerank_candidates").and_then(|x| x.as_i64()).unwrap_or(0);
                        tot_bytes += st.get("bytes_fetched").and_then(|x| x.as_i64()).unwrap_or(0);
                        any_exact |= st.get("used_exact_rerank").and_then(|x| x.as_bool()).unwrap_or(false);
                    }
                }
            }
            Ok((code, body)) => {
                return HttpResponse::error_json(code, &String::from_utf8_lossy(&body));
            }
            Err(e) => return HttpResponse::error_json(502, &e.to_string()),
        }
    }
    all_hits.sort_by(|a, b| a.0.total_cmp(&b.0));
    all_hits.truncate(k);
    let mut sm = BTreeMap::new();
    sm.insert("clusters_probed".into(), JsonValue::Int(tot_probed));
    sm.insert("candidates_scanned".into(), JsonValue::Int(tot_scanned));
    sm.insert("tenant_filtered_out".into(), JsonValue::Int(tot_filtered));
    sm.insert("rerank_candidates".into(), JsonValue::Int(tot_rerank));
    sm.insert("used_exact_rerank".into(), JsonValue::Bool(any_exact));
    sm.insert("bytes_fetched".into(), JsonValue::Int(tot_bytes));
    sm.insert("shards_queried".into(), JsonValue::Int(shards.len() as i64));
    let mut out = BTreeMap::new();
    out.insert("hits".into(), JsonValue::Array(all_hits.into_iter().map(|(_, h)| h).collect()));
    out.insert("stats".into(), JsonValue::Object(sm));
    HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
}

fn scatter_gather_vector_summary(
    state: &CoordinatorState,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let shards: Vec<Vec<String>> = match state.ring.read() {
        Ok(r) => r.all_shards().into_iter().map(|s| s.endpoints.clone()).collect(),
        Err(_) => return HttpResponse::error_json(500, "coordinator ring lock poisoned"),
    };
    let mut total_vectors = 0i64;
    let mut ram_bytes = 0i64;
    let mut raw_f32_bytes = 0i64;
    let mut rabitq_bytes = 0i64;
    let mut file_bytes = 0i64;
    let mut dim = 0i64;
    let mut active_shards = 0i64;
    for eps in &shards {
        if let Ok((code, body)) = send_with_safe_failover(
            state,
            eps,
            "GET",
            "/api/v1/vectors/summary",
            &[],
            fwd_hdrs,
            true,
            state.max_fanin_bytes,
        )
            && (200..300).contains(&code)
            && let Ok(v) = json::parse(&String::from_utf8_lossy(&body))
            && !matches!(v, JsonValue::Null)
        {
            active_shards += 1;
            dim = v.get("dim").and_then(|x| x.as_i64()).unwrap_or(dim);
            total_vectors += v.get("total_vectors").and_then(|x| x.as_i64()).unwrap_or(0);
            ram_bytes += v.get("ram_bytes").and_then(|x| x.as_i64()).unwrap_or(0);
            raw_f32_bytes += v.get("raw_f32_bytes").and_then(|x| x.as_i64()).unwrap_or(0);
            rabitq_bytes += v.get("rabitq_bytes").and_then(|x| x.as_i64()).unwrap_or(0);
            file_bytes += v.get("file_bytes").and_then(|x| x.as_i64()).unwrap_or(0);
        }
    }
    let mut out = BTreeMap::new();
    out.insert("dim".into(), JsonValue::Int(dim));
    out.insert("total_vectors".into(), JsonValue::Int(total_vectors));
    out.insert("ram_bytes".into(), JsonValue::Int(ram_bytes));
    out.insert("raw_f32_bytes".into(), JsonValue::Int(raw_f32_bytes));
    out.insert("rabitq_bytes".into(), JsonValue::Int(rabitq_bytes));
    out.insert("file_bytes".into(), JsonValue::Int(file_bytes));
    out.insert("active_shards".into(), JsonValue::Int(active_shards));
    HttpResponse::json(200, JsonValue::Object(out).to_canonical_string())
}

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

fn forward_admin_get_shard0(
    state: &CoordinatorState,
    path: &str,
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let eps: Vec<String> = {
        let Ok(ring) = state.ring.read() else {
            return HttpResponse::error_json(500, "shard ring lock poisoned");
        };
        match ring.all_shards().first() {
            Some(s) => s.endpoints.clone(),
            None => return HttpResponse::error_json(503, "no shards registered"),
        }
    };
    match send_with_safe_failover(state, &eps, "GET", path, &[], fwd_hdrs, true, 16 * 1024 * 1024) {
        Ok((code, body)) => HttpResponse::bytes(code, "application/json", body),
        Err(e) => HttpResponse::error_json(502, &format!("shard admin GET failed: {e}")),
    }
}

fn broadcast_admin_all_replicas(
    state: &CoordinatorState,
    path: &str,
    body: &[u8],
    fwd_hdrs: &[(String, String)],
) -> HttpResponse {
    let endpoints: Vec<String> = {
        let Ok(ring) = state.ring.read() else {
            return HttpResponse::error_json(500, "shard ring lock poisoned");
        };
        ring.all_shards()
            .into_iter()
            .flat_map(|s| s.endpoints.clone())
            .collect()
    };
    if endpoints.is_empty() {
        return HttpResponse::error_json(503, "no shards registered");
    }
    let ok = thread::scope(|scope| {
        let handles: Vec<_> = endpoints
            .iter()
            .map(|ep| {
                let single = vec![ep.clone()];
                scope.spawn(move || {
                    matches!(
                        send_with_safe_failover(
                            state,
                            &single,
                            "POST",
                            path,
                            body,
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
    let status = if ok == endpoints.len() { 200 } else { 502 };
    HttpResponse::json(
        status,
        format!(
            r#"{{"replicas_acked":{ok},"total_replicas":{}}}"#,
            endpoints.len()
        ),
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

fn write_all_resilient(
    stream: &mut MaybeTlsStream,
    data: &[u8],
    deadline: Instant,
    allow_stale_err: bool,
) -> std::result::Result<(), StreamIoErr> {
    let mut written = 0usize;
    while written < data.len() {
        let now = Instant::now();
        if now >= deadline {
            return Err(StreamIoErr::InFlight(DbError::Io(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "shard RPC write deadline exceeded",
            ))));
        }
        let rem = (deadline - now).max(Duration::from_millis(1));
        let _ = stream.set_write_timeout(Some(rem));
        match stream.write(&data[written..]) {
            Ok(0) => {
                return Err(StreamIoErr::InFlight(DbError::Io(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write request bytes to shard",
                ))));
            }
            Ok(n) => written += n,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(StreamIoErr::InFlight(DbError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "shard RPC write timed out",
                    ))));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => {
                if allow_stale_err
                    && written == 0
                    && matches!(
                        e.kind(),
                        std::io::ErrorKind::BrokenPipe
                            | std::io::ErrorKind::ConnectionReset
                            | std::io::ErrorKind::ConnectionAborted
                    )
                {
                    return Err(StreamIoErr::StaleSocket);
                }
                return Err(StreamIoErr::InFlight(DbError::Io(e)));
            }
        }
    }
    Ok(())
}

fn read_bounded_line_resilient(
    reader: &mut BufReader<&mut MaybeTlsStream>,
    max_bytes: usize,
    deadline: Instant,
) -> std::io::Result<String> {
    let mut buf = Vec::new();
    loop {
        update_socket_deadline(reader.get_ref(), deadline)?;
        let available = match reader.fill_buf() {
            Ok(a) => a,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "shard RPC read timed out",
                    ));
                }
                thread::sleep(Duration::from_millis(2));
                continue;
            }
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            break;
        }
        if let Some(nl) = available.iter().position(|&b| b == b'\n') {
            if buf.len() + nl + 1 > max_bytes {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "HTTP header line too long",
                ));
            }
            buf.extend_from_slice(&available[..=nl]);
            reader.consume(nl + 1);
            break;
        }
        if buf.len() + available.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "HTTP header line too long",
            ));
        }
        let len = available.len();
        buf.extend_from_slice(available);
        reader.consume(len);
    }
    String::from_utf8(buf).map_err(|_| {
        std::io::Error::new(std::io::ErrorKind::InvalidData, "non-utf8 HTTP header")
    })
}

fn read_some_resilient(
    reader: &mut BufReader<&mut MaybeTlsStream>,
    dst: &mut [u8],
    deadline: Instant,
) -> std::io::Result<usize> {
    loop {
        update_socket_deadline(reader.get_ref(), deadline)?;
        match reader.read(dst) {
            Ok(n) => return Ok(n),
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "shard RPC read timed out",
                    ));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(e),
        }
    }
}

fn read_exact_resilient(
    reader: &mut BufReader<&mut MaybeTlsStream>,
    dst: &mut [u8],
    deadline: Instant,
) -> std::io::Result<()> {
    let mut pos = 0usize;
    while pos < dst.len() {
        let n = read_some_resilient(reader, &mut dst[pos..], deadline)?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "unexpected EOF reading shard response",
            ));
        }
        pos += n;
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
    let write_deadline = Instant::now() + SHARD_RPC_TIMEOUT;
    if body.is_empty() {
        write_all_resilient(stream, req_head, write_deadline, true)?;
    } else if body.len() <= 512 * 1024 {
        let mut frame = Vec::with_capacity(req_head.len() + body.len());
        frame.extend_from_slice(req_head);
        frame.extend_from_slice(body);
        write_all_resilient(stream, &frame, write_deadline, true)?;
    } else {
        write_all_resilient(stream, req_head, write_deadline, true)?;
        write_all_resilient(stream, body, write_deadline, false)?;
    }
    loop {
        match stream.flush() {
            Ok(()) => break,
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= write_deadline {
                    return Err(StreamIoErr::InFlight(DbError::Io(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "shard RPC flush timed out",
                    ))));
                }
                thread::sleep(Duration::from_millis(2));
            }
            Err(e) => return Err(StreamIoErr::InFlight(DbError::Io(e))),
        }
    }
    read_http_response_from_stream_budgeted(
        stream,
        max_resp_bytes,
        SHARD_RPC_TIMEOUT,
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
/// and close-delimited EOF bodies with strict global + per-shard byte caps (413) and
/// resilient `EINTR` / `WouldBlock` (`os error 11`) handling!
fn read_http_response_from_stream_budgeted(
    stream: &mut MaybeTlsStream,
    max_resp_bytes: usize,
    timeout: Duration,
    shared_fanin: Option<(&AtomicU64, u64)>,
    allow_stale_read_retry: bool,
) -> std::result::Result<(u16, Vec<u8>, bool), StreamIoErr> {
    let deadline = Instant::now() + timeout;
    let mut reader = BufReader::with_capacity(16 * 1024, stream);

    let status_line = match read_bounded_line_resilient(&mut reader, 16 * 1024, deadline) {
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
        let line = read_bounded_line_resilient(&mut reader, 16 * 1024, deadline)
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
            let sz_line = read_bounded_line_resilient(&mut reader, 1024, deadline)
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
                    let tline = read_bounded_line_resilient(&mut reader, 4096, deadline)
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
                let n = read_some_resilient(&mut reader, &mut body[start_pos + pos..start_pos + sz], deadline)
                    .map_err(|e| StreamIoErr::InFlight(DbError::Io(e)))?;
                if n == 0 {
                    return Err(StreamIoErr::InFlight(DbError::Http(
                        "unexpected EOF reading shard chunked body".into(),
                    )));
                }
                pos += n;
            }
            let mut crlf = [0u8; 2];
            read_exact_resilient(&mut reader, &mut crlf, deadline)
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
            let n = read_some_resilient(&mut reader, &mut body[pos..cl], deadline)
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
            match read_some_resilient(&mut reader, &mut buf, deadline) {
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
            let key = extract_span_partition_key(&sp);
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
/// Allows associative `COUNT`/`SUM`/`MIN`/`MAX`/`MINIF`/`MAXIF`, Dremel-rewritten
/// `AVG`/`COUNT_IF`/`SUM_IF`/`AVG_IF`, `ARGMAX`/`ARGMIN`/`ARGMAXIF`/`ARGMINIF`,
/// `GROUPARRAY`/`GROUPUNIQARRAY`/`STRING_AGG`/`TOPK`/`TOPKIF`, `COUNT(DISTINCT)`/`UNIQ`/`UNIQIF`,
/// `P25..P99`/`MEDIAN`/`QUANTILE`/`QUANTILES`/`QUANTILEIF`/`QUANTILESIF`,
/// `STDDEV`/`VAR`/`CORR`/`COVARPOP`/`COVARSAMP`, post-aggregate arithmetic/array functions,
/// and post-reduce `HAVING`; rejects cross-shard `WINDOW`/`SUBQUERY`.
fn expr_has_unmergeable_agg(e: &crate::query::ast::Expr) -> bool {
    use crate::query::ast::Expr;
    match e {
        Expr::Window { .. }
        | Expr::InSubquery { .. }
        | Expr::NotInSubquery { .. }
        | Expr::Exists(_) => true,
        Expr::CountDistinct(inner) => expr_has_unmergeable_agg(inner) || expr_contains_any_agg(inner),
        Expr::Function { args, .. } => args.iter().any(expr_has_unmergeable_agg),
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

fn is_dremel_leaf_agg_name(name: &str) -> bool {
    matches!(
        name,
        "COUNT"
            | "SUM"
            | "SUMORNULL"
            | "SUMORNULLIF"
            | "SUMIFORNULL"
            | "SUMKAHAN"
            | "SUMKAHANIF"
            | "SUMARRAY"
            | "SUMFOREACH"
            | "SUMMERGE"
            | "SUMIFMERGE"
            | "COUNTARRAY"
            | "COUNTFOREACH"
            | "COUNTMERGE"
            | "COUNTIFMERGE"
            | "MIN"
            | "MAX"
            | "MINIF"
            | "MIN_IF"
            | "MINORNULL"
            | "MINORNULLIF"
            | "MINIFORNULL"
            | "MINARRAY"
            | "MINFOREACH"
            | "MINMERGE"
            | "MINIFMERGE"
            | "MAXIF"
            | "MAX_IF"
            | "MAXORNULL"
            | "MAXORNULLIF"
            | "MAXIFORNULL"
            | "MAXARRAY"
            | "MAXFOREACH"
            | "MAXMERGE"
            | "MAXIFMERGE"
            | "AVG"
            | "AVGORNULL"
            | "AVGORNULLIF"
            | "AVGIFORNULL"
            | "AVGARRAY"
            | "AVGFOREACH"
            | "COUNT_IF"
            | "COUNTIF"
            | "SUM_IF"
            | "SUMIF"
            | "AVG_IF"
            | "AVGIF"
            | "UNIQ"
            | "UNIQIF"
            | "UNIQ_IF"
            | "UNIQCOMBINEDIF"
            | "UNIQCOMBINED64IF"
            | "UNIQHLL12IF"
            | "UNIQARRAY"
            | "UNIQEXACT"
            | "UNIQ_EXACT"
            | "UNIQEXACTIF"
            | "UNIQ_EXACT_IF"
            | "UNIQCOMBINED"
            | "UNIQCOMBINED64"
            | "UNIQHLL12"
            | "P25"
            | "P50"
            | "P75"
            | "P90"
            | "P95"
            | "P99"
            | "MEDIAN"
            | "QUANTILE"
            | "QUANTILEEXACT"
            | "QUANTILETDIGEST"
            | "QUANTILEIF"
            | "QUANTILE_IF"
            | "QUANTILEEXACTIF"
            | "QUANTILETDIGESTIF"
            | "QUANTILEEXACTWEIGHTED"
            | "QUANTILEEXACTWEIGHTEDIF"
            | "QUANTILES"
            | "QUANTILESEXACT"
            | "QUANTILESTDIGEST"
            | "QUANTILESIF"
            | "QUANTILES_IF"
            | "QUANTILESEXACTIF"
            | "QUANTILESTDIGESTIF"
            | "QUANTILESEXACTWEIGHTED"
            | "QUANTILESEXACTWEIGHTEDIF"
            | "STDDEV"
            | "STDDEVPOP"
            | "STDDEV_POP"
            | "STDDEVSAMP"
            | "STDDEV_SAMP"
            | "VAR"
            | "VARPOP"
            | "VAR_POP"
            | "VARSAMP"
            | "VAR_SAMP"
            | "VARIANCE"
            | "CORR"
            | "COVARPOP"
            | "COVAR_POP"
            | "COVARSAMP"
            | "COVAR_SAMP"
            | "PASS_AT_K"
            | "PASS_POW_K"
            | "ANY"
            | "ANYLAST"
            | "ANY_LAST"
            | "ANYHEAVY"
            | "ANYIF"
            | "ANY_IF"
            | "ANYLASTIF"
            | "ANY_LAST_IF"
            | "ARGMAX"
            | "ARG_MAX"
            | "ARGMIN"
            | "ARG_MIN"
            | "ARGMAXIF"
            | "ARG_MAX_IF"
            | "ARGMINIF"
            | "ARG_MIN_IF"
            | "GROUPARRAY"
            | "GROUP_ARRAY"
            | "ARRAY_AGG"
            | "GROUPARRAYIF"
            | "GROUP_ARRAY_IF"
            | "GROUPARRAYSORTED"
            | "GROUP_ARRAY_SORTED"
            | "GROUPARRAYSORTEDIF"
            | "GROUP_ARRAY_SORTED_IF"
            | "GROUPARRAYSORTEDFOREACH"
            | "GROUP_ARRAY_SORTED_FOR_EACH"
            | "GROUPARRAYARRAY"
            | "GROUPARRAYARRAYIF"
            | "GROUPUNIQARRAY"
            | "GROUP_UNIQ_ARRAY"
            | "GROUPUNIQARRAYIF"
            | "GROUP_UNIQ_ARRAY_IF"
            | "GROUPUNIQARRAYARRAY"
            | "GROUPUNIQARRAYARRAYIF"
            | "STRING_AGG"
            | "GROUP_CONCAT"
            | "TOPK"
            | "TOP_K"
            | "TOPKIF"
            | "TOP_K_IF"
    )
}

fn is_dremel_post_scalar_fn(name: &str) -> bool {
    matches!(
        name,
        "COALESCE"
            | "IFNULL"
            | "NVL"
            | "NULLIF"
            | "IF"
            | "ROUND"
            | "ABS"
            | "FLOOR"
            | "CEIL"
            | "CEILING"
            | "SQRT"
            | "LN"
            | "LOG"
            | "LOG10"
            | "EXP"
            | "POW"
            | "POWER"
            | "GREATEST"
            | "LEAST"
            | "TOFLOAT64"
            | "TOFLOAT32"
            | "TOFLOAT64ORZERO"
            | "TOFLOAT64ORNULL"
            | "TOINT64"
            | "TOINT32"
            | "TOINT64ORZERO"
            | "TOINT64ORNULL"
            | "TOUINT64"
            | "TOSTRING"
            | "LOWER"
            | "LOWERUTF8"
            | "UPPER"
            | "UPPERUTF8"
            | "TRIM"
            | "LENGTH"
            | "LEN"
            | "CONCAT"
            | "STARTSWITH"
            | "STARTS_WITH"
            | "ENDSWITH"
            | "ENDS_WITH"
            | "CONTAINS"
            | "SUBSTR"
            | "SUBSTRING"
            | "ARRAYSORT"
            | "ARRAY_SORT"
            | "ARRAYDISTINCT"
            | "ARRAY_DISTINCT"
            | "ARRAYREVERSE"
            | "ARRAY_REVERSE"
            | "ARRAYCONCAT"
            | "ARRAY_CONCAT"
            | "ARRAYSLICE"
            | "ARRAY_SLICE"
            | "ARRAYLENGTH"
            | "ARRAY_LENGTH"
    )
}

fn having_expr_supported(e: &crate::query::ast::Expr) -> bool {
    having_expr_supported_strict(e)
}

fn having_expr_supported_strict(e: &crate::query::ast::Expr) -> bool {
    use crate::query::ast::Expr;
    if !dremel_expr_supported(e) {
        return false;
    }
    match e {
        Expr::Function { name, args } => {
            if is_dremel_leaf_agg_name(name.as_str()) {
                true
            } else {
                is_dremel_post_scalar_fn(name.as_str())
                    && args.iter().all(having_expr_supported_strict)
            }
        }
        Expr::Binary { left, right, .. } => {
            having_expr_supported_strict(left) && having_expr_supported_strict(right)
        }
        Expr::UnaryNeg(x)
        | Expr::Not(x)
        | Expr::Cast { expr: x, .. }
        | Expr::IsNull { expr: x, .. }
        | Expr::InList { expr: x, .. }
        | Expr::NotInList { expr: x, .. } => having_expr_supported_strict(x),
        Expr::Between {
            expr, low, high, ..
        } => {
            having_expr_supported_strict(expr)
                && having_expr_supported_strict(low)
                && having_expr_supported_strict(high)
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .all(|(c, v)| having_expr_supported_strict(c) && having_expr_supported_strict(v))
                && else_expr
                    .as_deref()
                    .is_none_or(having_expr_supported_strict)
        }
        _ => true,
    }
}

/// Returns true if `e` contains ANY aggregate function (even associative ones like COUNT/SUM/MIN/MAX).
fn expr_contains_any_agg(e: &crate::query::ast::Expr) -> bool {
    use crate::query::ast::Expr;
    match e {
        Expr::CountDistinct(_) | Expr::Window { .. } => true,
        Expr::Function { name, args } => {
            is_dremel_leaf_agg_name(name.as_str())
                || matches!(
                    name.as_str(),
                    "HLL_SKETCH"
                        | "DDSKETCH"
                        | "PERCENTILE"
                        | "TOPK_COUNTS"
                        | "EXACT_DISTINCT_SET"
                        | "WEIGHTED_PAIRS"
                )
                || args.iter().any(expr_contains_any_agg)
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

/// Returns `true` when `table` is sharded by `trace_id` (or `id == trace_id` for `traces`),
/// so joins on `trace_id` between these tables are 100% shard-local without cross-shard shuffle!
fn is_trace_partitioned_table(table: &crate::query::ast::TableRef, raw_name: Option<&str>) -> bool {
    use crate::query::ast::TableRef;
    match table {
        TableRef::Spans | TableRef::Scores | TableRef::Traces => true,
        TableRef::MaterializedView(n) => matches!(
            n.to_ascii_lowercase().as_str(),
            "traces" | "tracer_eval_logger" | "tracer_eval_logger_v2"
        ),
        _ => raw_name.is_some_and(|r| {
            matches!(
                r.to_ascii_lowercase().as_str(),
                "spans"
                    | "scores"
                    | "traces"
                    | "tracer_eval_logger"
                    | "tracer_eval_logger_v2"
            )
        }),
    }
}

fn on_expr_has_trace_equijoin(
    expr: &crate::query::ast::Expr,
    left_is_traces: bool,
    right_is_traces: bool,
) -> bool {
    use crate::query::ast::{BinOp, Expr};
    match expr {
        Expr::Binary {
            left,
            op: BinOp::And,
            right,
        } => {
            on_expr_has_trace_equijoin(left, left_is_traces, right_is_traces)
                || on_expr_has_trace_equijoin(right, left_is_traces, right_is_traces)
        }
        Expr::Binary {
            left,
            op: BinOp::Eq,
            right,
        } => {
            if let (Expr::Column(lc), Expr::Column(rc)) = (left.as_ref(), right.as_ref()) {
                let lb = lc.rsplit('.').next().unwrap_or(lc).to_ascii_lowercase();
                let rb = rc.rsplit('.').next().unwrap_or(rc).to_ascii_lowercase();
                let l_ok = lb == "trace_id" || (left_is_traces && lb == "id");
                let r_ok = rb == "trace_id" || (right_is_traces && rb == "id");
                let swapped_ok = (lb == "trace_id" || (right_is_traces && lb == "id"))
                    && (rb == "trace_id" || (left_is_traces && rb == "id"));
                // Ensure the two sides reference distinct aliases/qualifiers if qualified
                let l_qual = lc.rsplit_once('.').map(|(a, _)| a);
                let r_qual = rc.rsplit_once('.').map(|(a, _)| a);
                let distinct_qual = match (l_qual, r_qual) {
                    (Some(a), Some(b)) => !a.eq_ignore_ascii_case(b),
                    _ => true,
                };
                distinct_qual && ((l_ok && r_ok) || swapped_ok)
            } else {
                false
            }
        }
        _ => false,
    }
}

/// Returns `true` when all joined tables in `sel` are trace-partitioned and every `JOIN ... ON`
/// includes an equi-join on `trace_id`.
fn is_trace_equijoin(sel: &crate::query::ast::SelectStmt) -> bool {
    if sel.joins.is_empty()
        || !is_trace_partitioned_table(&sel.from, sel.from_raw_name.as_deref())
    {
        return false;
    }
    let left_is_traces = matches!(sel.from, crate::query::ast::TableRef::Traces)
        || sel
            .from_raw_name
            .as_deref()
            .is_some_and(|r| r.eq_ignore_ascii_case("traces"));
    for jc in &sel.joins {
        if !is_trace_partitioned_table(&jc.table, jc.table_raw_name.as_deref()) {
            return false;
        }
        let right_is_traces = matches!(jc.table, crate::query::ast::TableRef::Traces)
            || jc
                .table_raw_name
                .as_deref()
                .is_some_and(|r| r.eq_ignore_ascii_case("traces"));
        let Some(ref on_e) = jc.on else {
            return false;
        };
        if !on_expr_has_trace_equijoin(on_e, left_is_traces, right_is_traces) {
            return false;
        }
    }
    true
}

/// Returns `true` when a multi-shard `JOIN` can execute 100% shard-local + Dremel MapReduce
/// without Arrow IPC Shuffle:
/// - `spans` self-joins on `trace_id` (e.g. `fagi_native_agent_edges` parent-child edges), OR
/// - aggregated (`GROUP BY` / aggregate) trace-equijoins (e.g. `scores JOIN spans GROUP BY s.model`).
///
/// Non-aggregated cross-table joins (`spans JOIN scores`, `traces JOIN scores`) continue through
/// `ShuffleExchange` so cross-shard scores & exact positional Arrow rows are always preserved!
fn is_trace_colocated_join(sel: &crate::query::ast::SelectStmt) -> bool {
    if !is_trace_equijoin(sel) {
        return false;
    }
    let all_spans_self_join = matches!(sel.from, crate::query::ast::TableRef::Spans)
        && sel
            .joins
            .iter()
            .all(|jc| matches!(jc.table, crate::query::ast::TableRef::Spans));
    if all_spans_self_join {
        return true;
    }
    !sel.group_by.is_empty()
        || !sel.group_by_exprs.is_empty()
        || sel.projections.iter().any(|p| match p {
            crate::query::ast::SelectItem::Expr { expr, .. } => expr_contains_any_agg(expr),
            _ => false,
        })
}

/// Returns `true` when a `GROUP BY trace_id ... LIMIT K` query on a trace-partitioned table has
/// strictly disjoint groups across shards and can safely push `LIMIT (offset + limit)` to shards!
fn is_trace_colocated_group_by_topk(sel: &crate::query::ast::SelectStmt) -> bool {
    use crate::query::ast::Expr;
    if sel.limit.is_none()
        || !sel.joins.is_empty()
        || !sel.ctes.is_empty()
        || sel.distinct
        || sel.with_rollup
        || !is_trace_partitioned_table(&sel.from, sel.from_raw_name.as_deref())
    {
        return false;
    }
    let has_tid_gb = sel.group_by.iter().any(|g| {
        g.rsplit('.')
            .next()
            .unwrap_or(g)
            .eq_ignore_ascii_case("trace_id")
    }) || sel.group_by_exprs.iter().any(|e| {
        matches!(e, Expr::Column(c) if c.rsplit('.').next().unwrap_or(c).eq_ignore_ascii_case("trace_id"))
    });
    if !has_tid_gb {
        return false;
    }
    // Every ORDER BY target must exist in projected output columns so Coordinator can merge globally.
    if !sel.order_by.is_empty() {
        let proj_names: Vec<String> = sel
            .projections
            .iter()
            .filter_map(projection_output_name)
            .collect();
        for ob in &sel.order_by {
            let ok_ord = matches!(&ob.expr, Some(Expr::Literal(crate::query::ast::Literal::Int(ord))) if *ord >= 1 && (*ord as usize) <= sel.projections.len());
            let ok_name = proj_names.iter().any(|c| c.eq_ignore_ascii_case(&ob.column));
            if !ok_ord && !ok_name {
                return false;
            }
        }
    }
    true
}

fn select_has_unmergeable_cross_shard_ops(sel: &crate::query::ast::SelectStmt) -> bool {
    if (!sel.joins.is_empty() && !is_trace_colocated_join(sel))
        || !sel.ctes.is_empty()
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
    if sel.having.is_some() && has_star {
        return true;
    }
    let mut projected_names: Vec<String> = Vec::new();
    let mut projected_expr_sqls: Vec<String> = Vec::new();
    for p in &sel.projections {
        if let Some(n) = projection_output_name(p) {
            projected_names.push(n);
        }
        if let crate::query::ast::SelectItem::Expr { expr, .. } = p {
            if let Some(s) = format_expr_sql(expr) {
                projected_expr_sqls.push(s.to_ascii_lowercase());
            }
            if expr_has_unmergeable_agg(expr) {
                return true;
            }
            if expr_contains_any_agg(expr) && !dremel_expr_supported(expr) {
                return true;
            }
        }
    }
    let has_any_agg = sel.projections.iter().any(|p| match p {
        crate::query::ast::SelectItem::Expr { expr, .. } => expr_contains_any_agg(expr),
        _ => false,
    });
    let can_inject_hidden_order = !has_star
        && !sel.distinct
        && !has_any_agg
        && sel.group_by.is_empty()
        && sel.group_by_exprs.is_empty();
    if !has_star && !sel.order_by.is_empty() {
        for ob in &sel.order_by {
            if let Some(crate::query::ast::Expr::Literal(crate::query::ast::Literal::Int(ord))) =
                &ob.expr
                && *ord >= 1
                && (*ord as usize) <= sel.projections.len()
            {
                continue;
            }
            if projected_names
                .iter()
                .any(|c| c.eq_ignore_ascii_case(&ob.column))
            {
                continue;
            }
            if let Some(ob_sql) = ob
                .expr
                .as_ref()
                .and_then(format_expr_sql)
                .map(|s| s.to_ascii_lowercase())
                && projected_expr_sqls.iter().any(|pe| pe == &ob_sql)
            {
                continue;
            }
            // Allow unprojected ORDER BY on non-grouped scans (e.g. `SELECT span_id, name FROM spans
            // ORDER BY start_time DESC LIMIT 20`) via hidden `__tdb_ord_*` projection injection!
            if can_inject_hidden_order
                && ob
                    .expr
                    .as_ref()
                    .is_none_or(|oe| !expr_contains_any_agg(oe) && format_expr_sql(oe).is_some())
            {
                continue;
            }
            return true;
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
            if is_dremel_leaf_agg_name(name.as_str()) {
                args.iter()
                    .all(|a| !expr_contains_any_agg(a) && format_expr_sql(a).is_some())
            } else if expr_contains_any_agg(e) {
                is_dremel_post_scalar_fn(name.as_str()) && args.iter().all(dremel_expr_supported)
            } else {
                format_expr_sql(e).is_some()
            }
        }
        Expr::Binary { left, op, right } => {
            matches!(
                op,
                BinOp::Add
                    | BinOp::Sub
                    | BinOp::Mul
                    | BinOp::Div
                    | BinOp::Mod
                    | BinOp::Concat
                    | BinOp::Eq
                    | BinOp::Neq
                    | BinOp::Lt
                    | BinOp::Le
                    | BinOp::Gt
                    | BinOp::Ge
                    | BinOp::And
                    | BinOp::Or
                    | BinOp::Like
                    | BinOp::ILike
                    | BinOp::NotLike
                    | BinOp::NotILike
                    | BinOp::Regex
                    | BinOp::IRegex
                    | BinOp::NotRegex
                    | BinOp::NotIRegex
            ) && dremel_expr_supported(left)
                && dremel_expr_supported(right)
        }
        Expr::UnaryNeg(x)
        | Expr::Not(x)
        | Expr::Cast { expr: x, .. }
        | Expr::IsNull { expr: x, .. }
        | Expr::InList { expr: x, .. }
        | Expr::NotInList { expr: x, .. } => dremel_expr_supported(x),
        Expr::Between {
            expr, low, high, ..
        } => dremel_expr_supported(expr) && dremel_expr_supported(low) && dremel_expr_supported(high),
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches
                .iter()
                .all(|(c, v)| dremel_expr_supported(c) && dremel_expr_supported(v))
                && else_expr.as_deref().is_none_or(dremel_expr_supported)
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
    let mut in_double = false;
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
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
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

/// Strip top-level trailing `ORDER BY ...`, `LIMIT ...`, and/or `OFFSET ...` clauses (ignoring
/// quoted literals, SQL comments, and nested parentheses) for non-colocated multi-shard grouped
/// queries so shards NEVER waste CPU sorting partial groups that the Coordinator merges and sorts!
fn strip_trailing_order_limit_offset(sql: &str) -> String {
    let trimmed = sql.trim().trim_end_matches(';');
    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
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
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < bytes.len() && bytes[i + 1] == b'-' {
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                let prev_ws = i == 0 || bytes[i - 1].is_ascii_whitespace();
                if prev_ws {
                    let rem = &trimmed[i..];
                    let is_order_by = rem.len() >= 9
                        && rem[..5].eq_ignore_ascii_case("ORDER")
                        && rem.as_bytes()[5].is_ascii_whitespace()
                        && {
                            let after_ws = rem[5..].trim_start();
                            after_ws.len() >= 3
                                && after_ws[..2].eq_ignore_ascii_case("BY")
                                && after_ws.as_bytes()[2].is_ascii_whitespace()
                        };
                    let is_limit = rem.len() >= 6
                        && rem[..5].eq_ignore_ascii_case("LIMIT")
                        && rem.as_bytes()[5].is_ascii_whitespace();
                    let is_offset = rem.len() >= 7
                        && rem[..6].eq_ignore_ascii_case("OFFSET")
                        && rem.as_bytes()[6].is_ascii_whitespace();
                    if is_order_by || is_limit || is_offset {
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

// ── BigQuery / Dremel Multi-Level Distributed MapReduce Engine V3 ──────────────────────────────
// Supports associative COUNT/SUM/MIN/MAX/COUNT_IF/SUM_IF, two-phase AVG/AVG_IF,
// Chan's parallel variance/stddev merge (STDDEV/VAR/STDDEVPOP/STDDEVSAMP/VARPOP/VARSAMP),
// HyperLogLog++ COUNT(DISTINCT)/UNIQ, DdSketch P25..P99/MEDIAN/QUANTILE/QUANTILES,
// PASS_AT_K/PASS_POW_K, general post-aggregate CASE WHEN / Cast / Between / scalar expressions,
// leaf map-expression deduplication, and post-reduce HAVING!

const DREMEL_MAX_ARRAY_ELEMS: usize = 100_000;
const DREMEL_EXACT_DISTINCT_CAP: usize = 500_000;

#[derive(Clone, Copy)]
enum BivarKind {
    Corr,
    CovarPop,
    CovarSamp,
}

#[derive(Clone, Copy)]
enum ForEachOp {
    Min,
    Max,
    Sum,
    Count,
    Sorted { limit: Option<usize> },
}

#[derive(Clone, Copy)]
enum DremelAggKind {
    GroupKey,
    Count,
    Sum,
    Min,
    Max,
    AnyVal,
    AnyLastVal,
    Hll,
    /// Exact distinct merge up to 500_000 unique values per group (spilling to HLL only past cap).
    ExactDistinct,
    DdSketch,
    /// Exact weighted `(value, weight)` histogram merge for `quantileExactWeighted*`.
    WeightedPairs,
    /// Chan's parallel variance accumulator combining per-shard `(cnt_idx, sum_idx, varpop)`!
    ChanVar { cnt_idx: usize, sum_idx: usize },
    /// Exact distributed `ARGMAX`/`ARGMIN`/`ARGMAXIF`/`ARGMINIF` tracking `(val, ord)` with tie-breaking.
    ArgExtreme { ord_idx: usize, want_max: bool },
    /// Exact distributed `GROUPARRAY`/`GROUPARRAYIF`/`STRING_AGG` concatenation (bounded).
    ArrayConcat { limit: Option<usize> },
    /// Exact distributed `GROUPARRAYSORTED`/`GROUPARRAYSORTEDIF` global sorted top-N merge.
    ArraySorted { limit: Option<usize> },
    /// Exact distributed `GROUPUNIQARRAY`/`GROUPUNIQARRAYIF`/`GROUPUNIQARRAYARRAY*` deduplicated union.
    ArrayUniq { limit: Option<usize> },
    /// Exact distributed `-ForEach` element-wise array aggregation.
    ForEach(ForEachOp),
    /// Exact distributed `TOPK`/`TOPKIF` merged frequency counts (`TOPK_COUNTS` leaf).
    FreqMap,
    /// Pébay (2008) parallel bivariate co-moment merge for exact distributed `CORR`/`COVARPOP`/`COVARSAMP`.
    PebayCov {
        n_idx: usize,
        sx_idx: usize,
        sy_idx: usize,
        vx_idx: usize,
        vy_idx: usize,
    },
}

enum DremelAcc {
    Cell(JsonValue),
    Hll(Box<HllSketch>),
    ExactDistinct {
        set: HashSet<String>,
        hll: Option<Box<HllSketch>>,
    },
    Dd(Box<DdSketch>),
    WeightedPairs(BTreeMap<u64, (f64, f64)>),
    ChanVar {
        n: u64,
        mean: f64,
        m2: f64,
    },
    ArgExtreme {
        val: JsonValue,
        ord: Option<JsonValue>,
    },
    Array(Vec<JsonValue>),
    ArrayUniq {
        vals: Vec<JsonValue>,
        seen: HashSet<String>,
    },
    ForEachCells(Vec<JsonValue>),
    FreqMap(HashMap<String, u64>),
    PebayCov {
        n: u64,
        mean_x: f64,
        mean_y: f64,
        m2_x: f64,
        m2_y: f64,
        c_xy: f64,
    },
}

impl DremelAcc {
    fn from_cell_owned(kind: DremelAggKind, v: JsonValue) -> Self {
        match kind {
            DremelAggKind::Hll => {
                let sk = v
                    .as_str()
                    .and_then(|s| HllSketch::from_wire_b64(s).ok())
                    .unwrap_or_default();
                DremelAcc::Hll(Box::new(sk))
            }
            DremelAggKind::ExactDistinct => match v {
                JsonValue::Array(arr) => {
                    let mut set = HashSet::with_capacity(arr.len());
                    for item in arr {
                        if let JsonValue::String(s) = item {
                            set.insert(s);
                        } else if !matches!(item, JsonValue::Null) {
                            set.insert(item.to_canonical_string());
                        }
                    }
                    DremelAcc::ExactDistinct { set, hll: None }
                }
                JsonValue::String(s) => {
                    let sk = HllSketch::from_wire_b64(&s).unwrap_or_default();
                    DremelAcc::ExactDistinct {
                        set: HashSet::new(),
                        hll: Some(Box::new(sk)),
                    }
                }
                _ => DremelAcc::ExactDistinct {
                    set: HashSet::new(),
                    hll: None,
                },
            },
            DremelAggKind::DdSketch => {
                let sk = v
                    .as_str()
                    .and_then(|s| DdSketch::from_wire_b64(s).ok())
                    .unwrap_or_else(|| DdSketch::new(0.01));
                DremelAcc::Dd(Box::new(sk))
            }
            DremelAggKind::WeightedPairs => {
                let mut map = BTreeMap::new();
                if let JsonValue::Array(pairs) = v {
                    for p in pairs {
                        if let JsonValue::Array(ab) = p
                            && ab.len() >= 2
                            && let (Some(val), Some(w)) = (ab[0].as_f64(), ab[1].as_f64())
                            && val.is_finite()
                            && w.is_finite()
                            && w > 0.0
                        {
                            let key = if val == 0.0 {
                                0.0f64.to_bits()
                            } else {
                                val.to_bits()
                            };
                            map.entry(key)
                                .and_modify(|e: &mut (f64, f64)| e.1 += w)
                                .or_insert((val, w));
                        }
                    }
                }
                DremelAcc::WeightedPairs(map)
            }
            DremelAggKind::ArrayConcat { limit } => {
                let cap = limit
                    .unwrap_or(DREMEL_MAX_ARRAY_ELEMS)
                    .min(DREMEL_MAX_ARRAY_ELEMS);
                let mut vals = match v {
                    JsonValue::Array(a) => a,
                    _ => Vec::new(),
                };
                if vals.len() > cap {
                    vals.truncate(cap);
                }
                DremelAcc::Array(vals)
            }
            DremelAggKind::ArraySorted { limit } => {
                let cap = limit
                    .unwrap_or(DREMEL_MAX_ARRAY_ELEMS)
                    .min(DREMEL_MAX_ARRAY_ELEMS);
                let mut vals = match v {
                    JsonValue::Array(a) => a,
                    _ => Vec::new(),
                };
                vals.sort_by(cell_sort_cmp);
                if vals.len() > cap {
                    vals.truncate(cap);
                }
                DremelAcc::Array(vals)
            }
            DremelAggKind::ForEach(_) => {
                let cells = match v {
                    JsonValue::Array(a) => a,
                    _ => Vec::new(),
                };
                DremelAcc::ForEachCells(cells)
            }
            DremelAggKind::ArrayUniq { limit } => {
                let cap = limit
                    .unwrap_or(DREMEL_MAX_ARRAY_ELEMS)
                    .min(DREMEL_MAX_ARRAY_ELEMS);
                let mut vals = Vec::new();
                let mut seen = HashSet::new();
                if let JsonValue::Array(arr) = v {
                    for item in arr {
                        if vals.len() >= cap {
                            break;
                        }
                        if matches!(item, JsonValue::Null) {
                            continue;
                        }
                        if seen.insert(item.to_canonical_string()) {
                            vals.push(item);
                        }
                    }
                }
                DremelAcc::ArrayUniq { vals, seen }
            }
            DremelAggKind::FreqMap => {
                let mut freq = HashMap::new();
                if let JsonValue::Object(map) = v {
                    for (k, cnt_v) in map {
                        if let Some(c) = cnt_v.as_i64()
                            && c > 0
                        {
                            *freq.entry(k).or_insert(0) += c as u64;
                        }
                    }
                }
                DremelAcc::FreqMap(freq)
            }
            _ => DremelAcc::Cell(v),
        }
    }

    fn from_dremel_cell_owned(kind: DremelAggKind, cell: DremelCell) -> Self {
        match (kind, cell) {
            (DremelAggKind::Hll, DremelCell::Hll(sk)) => DremelAcc::Hll(sk),
            (DremelAggKind::DdSketch, DremelCell::Dd(sk)) => DremelAcc::Dd(sk),
            (DremelAggKind::ExactDistinct, DremelCell::Hll(sk)) => DremelAcc::ExactDistinct {
                set: HashSet::new(),
                hll: Some(sk),
            },
            (k, DremelCell::Json(v)) => Self::from_cell_owned(k, v),
            (k, _) => Self::zero_for_kind(k),
        }
    }

    fn from_cross_col_slice(kind: DremelAggKind, ci: usize, row: &[DremelCell]) -> Option<Self> {
        let cell_at = |idx: usize| row.get(idx).and_then(DremelCell::as_json);
        match kind {
            DremelAggKind::ChanVar { cnt_idx, sum_idx } => {
                let n = cell_at(cnt_idx)
                    .and_then(|x| x.as_i64())
                    .unwrap_or(0)
                    .max(0) as u64;
                if n == 0 {
                    Some(DremelAcc::ChanVar {
                        n: 0,
                        mean: 0.0,
                        m2: 0.0,
                    })
                } else {
                    let sum = cell_at(sum_idx).and_then(|x| x.as_f64()).unwrap_or(0.0);
                    let var = cell_at(ci).and_then(|x| x.as_f64()).unwrap_or(0.0).max(0.0);
                    let nf = n as f64;
                    Some(DremelAcc::ChanVar {
                        n,
                        mean: sum / nf,
                        m2: var * nf,
                    })
                }
            }
            DremelAggKind::ArgExtreme { ord_idx, .. } => {
                let ord_cell = cell_at(ord_idx).cloned().unwrap_or(JsonValue::Null);
                if matches!(ord_cell, JsonValue::Null) {
                    Some(DremelAcc::ArgExtreme {
                        val: JsonValue::Null,
                        ord: None,
                    })
                } else {
                    let v = cell_at(ci).cloned().unwrap_or(JsonValue::Null);
                    Some(DremelAcc::ArgExtreme {
                        val: v,
                        ord: Some(ord_cell),
                    })
                }
            }
            DremelAggKind::PebayCov {
                n_idx,
                sx_idx,
                sy_idx,
                vx_idx,
                vy_idx,
            } => {
                let n = cell_at(n_idx)
                    .and_then(|x| x.as_i64())
                    .unwrap_or(0)
                    .max(0) as u64;
                if n == 0 {
                    Some(DremelAcc::PebayCov {
                        n: 0,
                        mean_x: 0.0,
                        mean_y: 0.0,
                        m2_x: 0.0,
                        m2_y: 0.0,
                        c_xy: 0.0,
                    })
                } else {
                    let nf = n as f64;
                    let sx = cell_at(sx_idx).and_then(|x| x.as_f64()).unwrap_or(0.0);
                    let sy = cell_at(sy_idx).and_then(|x| x.as_f64()).unwrap_or(0.0);
                    let vx = cell_at(vx_idx)
                        .and_then(|x| x.as_f64())
                        .unwrap_or(0.0)
                        .max(0.0);
                    let vy = cell_at(vy_idx)
                        .and_then(|x| x.as_f64())
                        .unwrap_or(0.0)
                        .max(0.0);
                    let cov = cell_at(ci).and_then(|x| x.as_f64()).unwrap_or(0.0);
                    Some(DremelAcc::PebayCov {
                        n,
                        mean_x: sx / nf,
                        mean_y: sy / nf,
                        m2_x: vx * nf,
                        m2_y: vy * nf,
                        c_xy: cov * nf,
                    })
                }
            }
            _ => None,
        }
    }

    fn zero_for_kind(kind: DremelAggKind) -> Self {
        match kind {
            DremelAggKind::Count => DremelAcc::Cell(JsonValue::Int(0)),
            DremelAggKind::Hll => DremelAcc::Hll(Box::default()),
            DremelAggKind::ExactDistinct => DremelAcc::ExactDistinct {
                set: HashSet::new(),
                hll: None,
            },
            DremelAggKind::DdSketch => DremelAcc::Dd(Box::new(DdSketch::new(0.01))),
            DremelAggKind::WeightedPairs => DremelAcc::WeightedPairs(BTreeMap::new()),
            DremelAggKind::ChanVar { .. } => DremelAcc::ChanVar {
                n: 0,
                mean: 0.0,
                m2: 0.0,
            },
            DremelAggKind::ArgExtreme { .. } => DremelAcc::ArgExtreme {
                val: JsonValue::Null,
                ord: None,
            },
            DremelAggKind::ArrayConcat { .. } | DremelAggKind::ArraySorted { .. } => {
                DremelAcc::Array(Vec::new())
            }
            DremelAggKind::ForEach(_) => DremelAcc::ForEachCells(Vec::new()),
            DremelAggKind::ArrayUniq { .. } => DremelAcc::ArrayUniq {
                vals: Vec::new(),
                seen: HashSet::new(),
            },
            DremelAggKind::FreqMap => DremelAcc::FreqMap(HashMap::new()),
            DremelAggKind::PebayCov { .. } => DremelAcc::PebayCov {
                n: 0,
                mean_x: 0.0,
                mean_y: 0.0,
                m2_x: 0.0,
                m2_y: 0.0,
                c_xy: 0.0,
            },
            _ => DremelAcc::Cell(JsonValue::Null),
        }
    }

    fn as_cell(&self) -> &JsonValue {
        match self {
            DremelAcc::Cell(v) => v,
            DremelAcc::ArgExtreme { val, .. } => val,
            _ => &JsonValue::Null,
        }
    }

    fn to_final_json(&self) -> JsonValue {
        match self {
            DremelAcc::Cell(v) => v.clone(),
            DremelAcc::ArgExtreme { val, .. } => val.clone(),
            DremelAcc::Array(vals) => JsonValue::Array(vals.clone()),
            DremelAcc::ArrayUniq { vals, .. } => JsonValue::Array(vals.clone()),
            DremelAcc::ForEachCells(cells) => JsonValue::Array(cells.clone()),
            DremelAcc::Hll(h) => JsonValue::String(h.to_wire_b64()),
            DremelAcc::ExactDistinct { set, hll } => match hll {
                Some(h) => JsonValue::Int(h.estimate() as i64),
                None => JsonValue::Int(set.len() as i64),
            },
            DremelAcc::Dd(d) => JsonValue::String(d.to_wire_b64()),
            DremelAcc::WeightedPairs(m) => JsonValue::Array(
                m.values()
                    .map(|&(v, w)| JsonValue::Array(vec![JsonValue::Float(v), JsonValue::Float(w)]))
                    .collect(),
            ),
            DremelAcc::ChanVar { n, m2, .. } => {
                if *n == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::Float((*m2 / (*n as f64)).max(0.0))
                }
            }
            DremelAcc::FreqMap(m) => JsonValue::Object(
                m.iter()
                    .map(|(k, &c)| (k.clone(), JsonValue::Int(c as i64)))
                    .collect(),
            ),
            DremelAcc::PebayCov { n, c_xy, .. } => {
                if *n == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::Float(*c_xy / (*n as f64))
                }
            }
        }
    }

    fn into_json(self) -> JsonValue {
        match self {
            DremelAcc::Cell(v) => v,
            DremelAcc::ArgExtreme { val, .. } => val,
            DremelAcc::Array(vals) => JsonValue::Array(vals),
            DremelAcc::ArrayUniq { vals, .. } => JsonValue::Array(vals),
            DremelAcc::ForEachCells(cells) => JsonValue::Array(cells),
            DremelAcc::Hll(h) => JsonValue::String(h.to_wire_b64()),
            DremelAcc::ExactDistinct { set, hll } => match hll {
                Some(h) => JsonValue::Int(h.estimate() as i64),
                None => JsonValue::Int(set.len() as i64),
            },
            DremelAcc::Dd(d) => JsonValue::String(d.to_wire_b64()),
            DremelAcc::WeightedPairs(m) => JsonValue::Array(
                m.into_values()
                    .map(|(v, w)| JsonValue::Array(vec![JsonValue::Float(v), JsonValue::Float(w)]))
                    .collect(),
            ),
            DremelAcc::ChanVar { n, m2, .. } => {
                if n == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::Float((m2 / (n as f64)).max(0.0))
                }
            }
            DremelAcc::FreqMap(m) => JsonValue::Object(
                m.into_iter()
                    .map(|(k, c)| (k, JsonValue::Int(c as i64)))
                    .collect(),
            ),
            DremelAcc::PebayCov { n, c_xy, .. } => {
                if n == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::Float(c_xy / (n as f64))
                }
            }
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
    Quantiles {
        name: String,
        map_idx: usize,
        q_pcts: Vec<f64>,
    },
    Variance {
        name: String,
        var_idx: usize,
        is_sample: bool,
        is_sqrt: bool,
    },
    PassK {
        name: String,
        total_idx: usize,
        pass_idx: usize,
        k: usize,
        is_pow: bool,
    },
    StringJoin {
        name: String,
        map_idx: usize,
        sep: String,
    },
    TopK {
        name: String,
        map_idx: usize,
        k: usize,
    },
    Bivar {
        name: String,
        cov_idx: usize,
        kind: BivarKind,
    },
    WeightedQuantile {
        name: String,
        map_idx: usize,
        q_frac: f64,
    },
    WeightedQuantiles {
        name: String,
        map_idx: usize,
        q_fracs: Vec<f64>,
    },
    AvgForEach {
        name: String,
        sum_idx: usize,
        cnt_idx: usize,
    },
    PostExpr {
        name: String,
        expr: crate::query::ast::Expr,
    },
    /// Placeholder filled during Pass-2 targeted late-payload hydration for the `<= K` winning groups.
    DeferredNull {
        name: String,
    },
}

impl FinalColSpec {
    fn name(&self) -> &str {
        match self {
            FinalColSpec::Direct { name, .. }
            | FinalColSpec::Avg { name, .. }
            | FinalColSpec::HllCount { name, .. }
            | FinalColSpec::Quantile { name, .. }
            | FinalColSpec::Quantiles { name, .. }
            | FinalColSpec::Variance { name, .. }
            | FinalColSpec::PassK { name, .. }
            | FinalColSpec::StringJoin { name, .. }
            | FinalColSpec::TopK { name, .. }
            | FinalColSpec::Bivar { name, .. }
            | FinalColSpec::WeightedQuantile { name, .. }
            | FinalColSpec::WeightedQuantiles { name, .. }
            | FinalColSpec::AvgForEach { name, .. }
            | FinalColSpec::PostExpr { name, .. }
            | FinalColSpec::DeferredNull { name } => name,
        }
    }
}

/// Pass-2 targeted hydration descriptor for `GROUP BY <col> ... ANY(input|output)/ANYLAST(...) LIMIT K`.
struct LatePayloadPass {
    group_col_sql: String,
    group_out_idx: usize,
    from_where_slice: String,
    /// `(final_col_idx, agg_sql_expr, is_last)` e.g. `(6, "ANY(input)", false)`
    payload_cols: Vec<(usize, String, bool)>,
}

struct DremelPlan {
    map_sql: String,
    map_kinds: Vec<DremelAggKind>,
    final_specs: Vec<FinalColSpec>,
    having: Option<crate::query::ast::Expr>,
    /// Lookup from normalized aggregate key (`COUNT(*)`, `AVG(cost_usd)`, `P95(duration_ms)`, `COUNT_DISTINCT(user_id)`) -> spec.
    having_aggs: Vec<(String, FinalColSpec)>,
    /// Lookup from canonical group-key expression SQL / alias -> `map_idx` for post-agg expressions.
    group_key_map: Vec<(String, usize)>,
    has_group_by: bool,
    late_payload: Option<LatePayloadPass>,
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
        Expr::InList { expr, list } => {
            let lhs = format_expr_sql(expr)?;
            let mut vals = Vec::with_capacity(list.len());
            for v in list {
                vals.push(format_expr_sql(&Expr::Literal(v.clone()))?);
            }
            Some(format!("({lhs} IN ({}))", vals.join(", ")))
        }
        Expr::NotInList { expr, list } => {
            let lhs = format_expr_sql(expr)?;
            let mut vals = Vec::with_capacity(list.len());
            for v in list {
                vals.push(format_expr_sql(&Expr::Literal(v.clone()))?);
            }
            Some(format!("({lhs} NOT IN ({}))", vals.join(", ")))
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => {
            let kw = if *negated { "NOT BETWEEN" } else { "BETWEEN" };
            Some(format!(
                "({} {kw} {} AND {})",
                format_expr_sql(expr)?,
                format_expr_sql(low)?,
                format_expr_sql(high)?
            ))
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            let mut out = String::from("CASE");
            for (c, v) in branches {
                out.push_str(&format!(
                    " WHEN {} THEN {}",
                    format_expr_sql(c)?,
                    format_expr_sql(v)?
                ));
            }
            if let Some(el) = else_expr {
                out.push_str(&format!(" ELSE {}", format_expr_sql(el)?));
            }
            out.push_str(" END");
            Some(out)
        }
        _ => None,
    }
}

/// Inject hidden trailing `SELECT` projections right before the top-level `FROM` keyword
/// (ignoring quoted literals and parenthesized subqueries) for global Top-K sorting on
/// non-projected `ORDER BY` columns.
fn inject_extra_select_items(sql: &str, extras: &[String]) -> Option<String> {
    if extras.is_empty() {
        return Some(sql.to_string());
    }
    let trimmed = sql.trim().trim_end_matches(';');
    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
    let mut from_pos: Option<usize> = None;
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
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                let prev_ws = i == 0 || bytes[i - 1].is_ascii_whitespace();
                if prev_ws {
                    let rem = &trimmed[i..];
                    if rem.len() > 4
                        && rem[..4].eq_ignore_ascii_case("FROM")
                        && rem.as_bytes()[4].is_ascii_whitespace()
                    {
                        from_pos = Some(i);
                        break;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    let pos = from_pos?;
    Some(format!(
        "{}, {} {}",
        trimmed[..pos].trim_end(),
        extras.join(", "),
        &trimmed[pos..]
    ))
}

/// Canonicalize an AST expression into a deterministic lookup key that lowercases SQL identifiers
/// & function names while preserving string literal case verbatim (so `'ERROR'` != `'error'`).
fn canonical_expr_key(e: &crate::query::ast::Expr) -> Option<String> {
    use crate::query::ast::{BinOp, Expr, Literal};
    match e {
        Expr::Column(c) => Some(c.to_ascii_lowercase()),
        Expr::Literal(lit) => Some(match lit {
            Literal::Null => "null".into(),
            Literal::Bool(b) => if *b { "true" } else { "false" }.into(),
            Literal::Int(i) => i.to_string(),
            Literal::Float(f) => format!("{f}"),
            Literal::Str(s) => format!("'{}'", s.replace('\'', "''")),
        }),
        Expr::JsonExtract { column, path } => {
            Some(format!("{}->'{}'", column.to_ascii_lowercase(), path.replace('\'', "''")))
        }
        Expr::CountDistinct(inner) => Some(format!("count_distinct({})", canonical_expr_key(inner)?)),
        Expr::Function { name, args } => {
            let norm_name = canonical_agg_fn_name(name);
            if norm_name == "COUNT" && args.is_empty() {
                return Some("COUNT(*)".into());
            }
            let mut parts = Vec::with_capacity(args.len());
            for a in args {
                parts.push(canonical_expr_key(a)?);
            }
            Some(format!("{norm_name}({})", parts.join(",")))
        }
        Expr::UnaryNeg(inner) => Some(format!("-({})", canonical_expr_key(inner)?)),
        Expr::Not(inner) => Some(format!("not({})", canonical_expr_key(inner)?)),
        Expr::IsNull { expr, negated } => Some(if *negated {
            format!("({} is not null)", canonical_expr_key(expr)?)
        } else {
            format!("({} is null)", canonical_expr_key(expr)?)
        }),
        Expr::Cast { expr, target_type } => Some(format!(
            "cast({} as {})",
            canonical_expr_key(expr)?,
            target_type.to_ascii_lowercase()
        )),
        Expr::Binary { left, op, right } => {
            let op_s = match op {
                BinOp::Eq => "=",
                BinOp::Neq => "!=",
                BinOp::Lt => "<",
                BinOp::Le => "<=",
                BinOp::Gt => ">",
                BinOp::Ge => ">=",
                BinOp::And => "and",
                BinOp::Or => "or",
                BinOp::Add => "+",
                BinOp::Sub => "-",
                BinOp::Mul => "*",
                BinOp::Div => "/",
                BinOp::Mod => "%",
                BinOp::Concat => "||",
                BinOp::Like => "like",
                BinOp::ILike => "ilike",
                BinOp::NotLike => "not_like",
                BinOp::NotILike => "not_ilike",
                BinOp::Regex => "~",
                BinOp::IRegex => "~*",
                BinOp::NotRegex => "!~",
                BinOp::NotIRegex => "!~*",
            };
            Some(format!(
                "({} {op_s} {})",
                canonical_expr_key(left)?,
                canonical_expr_key(right)?
            ))
        }
        Expr::InList { expr, list } => {
            let lhs = canonical_expr_key(expr)?;
            let mut vals = Vec::with_capacity(list.len());
            for v in list {
                vals.push(canonical_expr_key(&Expr::Literal(v.clone()))?);
            }
            Some(format!("({lhs} in ({}))", vals.join(",")))
        }
        Expr::NotInList { expr, list } => {
            let lhs = canonical_expr_key(expr)?;
            let mut vals = Vec::with_capacity(list.len());
            for v in list {
                vals.push(canonical_expr_key(&Expr::Literal(v.clone()))?);
            }
            Some(format!("({lhs} not in ({}))", vals.join(",")))
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => {
            let kw = if *negated { "not_between" } else { "between" };
            Some(format!(
                "({} {kw} {} and {})",
                canonical_expr_key(expr)?,
                canonical_expr_key(low)?,
                canonical_expr_key(high)?
            ))
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            let mut out = String::from("case");
            for (c, v) in branches {
                out.push_str(&format!(
                    " when {} then {}",
                    canonical_expr_key(c)?,
                    canonical_expr_key(v)?
                ));
            }
            if let Some(el) = else_expr {
                out.push_str(&format!(" else {}", canonical_expr_key(el)?));
            }
            out.push_str(" end");
            Some(out)
        }
        _ => None,
    }
}

fn canonical_agg_fn_name(name: &str) -> String {
    let up = name.to_ascii_uppercase();
    match up.as_str() {
        "COUNTIF" => "COUNT_IF".into(),
        "SUMIF" => "SUM_IF".into(),
        "AVGIF" => "AVG_IF".into(),
        "MIN_IF" => "MINIF".into(),
        "MAX_IF" => "MAXIF".into(),
        "STDDEV_POP" => "STDDEVPOP".into(),
        "STDDEV_SAMP" => "STDDEVSAMP".into(),
        "VAR_POP" => "VARPOP".into(),
        "VAR_SAMP" => "VARSAMP".into(),
        "COVAR_POP" => "COVARPOP".into(),
        "COVAR_SAMP" => "COVARSAMP".into(),
        "ARG_MAX" => "ARGMAX".into(),
        "ARG_MIN" => "ARGMIN".into(),
        "ARG_MAX_IF" => "ARGMAXIF".into(),
        "ARG_MIN_IF" => "ARGMINIF".into(),
        "GROUP_ARRAY" | "ARRAY_AGG" => "GROUPARRAY".into(),
        "GROUP_ARRAY_IF" => "GROUPARRAYIF".into(),
        "GROUP_UNIQ_ARRAY" => "GROUPUNIQARRAY".into(),
        "GROUP_UNIQ_ARRAY_IF" => "GROUPUNIQARRAYIF".into(),
        "TOP_K" => "TOPK".into(),
        "TOP_K_IF" => "TOPKIF".into(),
        "UNIQ_IF" => "UNIQIF".into(),
        "UNIQ_EXACT" => "UNIQEXACT".into(),
        "UNIQ_EXACT_IF" => "UNIQEXACTIF".into(),
        "GROUP_ARRAY_SORTED" => "GROUPARRAYSORTED".into(),
        "GROUP_ARRAY_SORTED_IF" => "GROUPARRAYSORTEDIF".into(),
        "GROUP_ARRAY_SORTED_FOR_EACH" => "GROUPARRAYSORTEDFOREACH".into(),
        "SUMORNULLIF" | "SUMIFORNULL" => "SUM_IF".into(),
        "AVGORNULLIF" | "AVGIFORNULL" => "AVG_IF".into(),
        "MINORNULLIF" | "MINIFORNULL" => "MINIF".into(),
        "MAXORNULLIF" | "MAXIFORNULL" => "MAXIF".into(),
        "QUANTILE_IF" => "QUANTILEIF".into(),
        "QUANTILES_IF" => "QUANTILESIF".into(),
        "ANY_IF" => "ANYIF".into(),
        "ANY_LAST" => "ANYLAST".into(),
        "ANY_LAST_IF" => "ANYLASTIF".into(),
        "GROUP_CONCAT" => "STRING_AGG".into(),
        _ => up,
    }
}

fn normalize_agg_key(name: &str, args: &[crate::query::ast::Expr]) -> Option<String> {
    let norm = canonical_agg_fn_name(name);
    if args.is_empty() {
        return Some(format!("{norm}(*)"));
    }
    let mut parts = Vec::with_capacity(args.len());
    for a in args {
        parts.push(canonical_expr_key(a)?);
    }
    Some(format!("{norm}({})", parts.join(",")))
}

/// Extract the exact `FROM ... [WHERE ...]` slice of a SQL statement, stopping BEFORE any
/// top-level `GROUP BY`, `HAVING`, `ORDER BY`, `LIMIT`, or `OFFSET` clause so `build_dremel_plan`
/// can rebuild `GROUP BY` with expanded expressions (preventing shifted ordinal bugs!).
fn extract_from_to_where_slice(sql: &str) -> Option<String> {
    let trimmed = sql.trim().trim_end_matches(';');
    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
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
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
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
                    let kw_followed_by_by = |kw: &str| {
                        if !kw_match(kw) {
                            return false;
                        }
                        let after = rem[kw.len()..].trim_start();
                        after.len() >= 2
                            && after[..2].eq_ignore_ascii_case("BY")
                            && after
                                .as_bytes()
                                .get(2)
                                .is_none_or(|c| c.is_ascii_whitespace())
                    };
                    if from_pos.is_none() && kw_match("FROM") {
                        from_pos = Some(i);
                    } else if from_pos.is_some()
                        && (kw_followed_by_by("GROUP")
                            || kw_match("HAVING")
                            || kw_followed_by_by("ORDER")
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

fn push_or_reuse_map_item(
    dedup_key: String,
    sql_item: String,
    kind: DremelAggKind,
    map_items: &mut Vec<String>,
    map_kinds: &mut Vec<DremelAggKind>,
    map_dedup: &mut HashMap<String, usize>,
) -> usize {
    if let Some(&existing) = map_dedup.get(&dedup_key) {
        return existing;
    }
    let idx = map_items.len();
    map_items.push(sql_item);
    map_kinds.push(kind);
    map_dedup.insert(dedup_key, idx);
    idx
}

/// Register one leaf aggregate (`COUNT`, `SUM`, `MIN`, `MAX`, `AVG`, `STDDEV`/`VAR` via Chan's
/// parallel merge, `COUNT_IF`, `SUM_IF`, `AVG_IF`, `COUNT(DISTINCT)`, `UNIQ`, `P25..P99`,
/// `MEDIAN`, `QUANTILE`/`QUANTILES`, `PASS_AT_K`/`PASS_POW_K`, `ANY`/`ANYLAST`) into the Dremel
/// map SQL with automatic deduplication of identical sketch/aggregate columns!
#[allow(clippy::too_many_arguments)]
fn register_dremel_leaf_agg(
    expr: &crate::query::ast::Expr,
    col_name: String,
    alias_opt: Option<&str>,
    map_items: &mut Vec<String>,
    map_kinds: &mut Vec<DremelAggKind>,
    map_dedup: &mut HashMap<String, usize>,
    having_aggs: &mut Vec<(String, FinalColSpec)>,
) -> Option<FinalColSpec> {
    use crate::query::ast::{Expr, Literal};
    let seq = map_items.len();
    match expr {
        Expr::CountDistinct(inner) => {
            let arg_sql = format_expr_sql(inner)?;
            let arg_key = canonical_expr_key(inner)?;
            let map_idx = push_or_reuse_map_item(
                format!("hll:{arg_key}"),
                format!("HLL_SKETCH({arg_sql}) AS __tdb_hll_{seq}"),
                DremelAggKind::Hll,
                map_items,
                map_kinds,
                map_dedup,
            );
            let spec = FinalColSpec::HllCount {
                name: col_name,
                map_idx,
            };
            let key = format!("COUNT_DISTINCT({arg_key})");
            if !having_aggs.iter().any(|(k, _)| k == &key) {
                having_aggs.push((key, spec.clone()));
            }
            Some(spec)
        }
        Expr::Function { name, args } => match name.as_str() {
            "UNIQ" | "UNIQCOMBINED" | "UNIQCOMBINED64" | "UNIQHLL12" => {
                let arg = args.first()?;
                let arg_sql = format_expr_sql(arg)?;
                let arg_key = canonical_expr_key(arg)?;
                let map_idx = push_or_reuse_map_item(
                    format!("hll:{arg_key}"),
                    format!("HLL_SKETCH({arg_sql}) AS __tdb_hll_{seq}"),
                    DremelAggKind::Hll,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
            "UNIQEXACT" | "UNIQ_EXACT" => {
                let arg = args.first()?;
                let arg_sql = format_expr_sql(arg)?;
                let arg_key = canonical_expr_key(arg)?;
                let map_idx = push_or_reuse_map_item(
                    format!("exact_uniq:{arg_key}"),
                    format!("EXACT_DISTINCT_SET({arg_sql}) AS __tdb_exu_{seq}"),
                    DremelAggKind::ExactDistinct,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
            "UNIQEXACTIF" | "UNIQ_EXACT_IF" if args.len() >= 2 => {
                let val_sql = format_expr_sql(&args[0])?;
                let cond_sql = format_expr_sql(&args[1])?;
                let val_key = canonical_expr_key(&args[0])?;
                let cond_key = canonical_expr_key(&args[1])?;
                let map_idx = push_or_reuse_map_item(
                    format!("exact_uniq_if:{val_key}:{cond_key}"),
                    format!("EXACT_DISTINCT_SET({val_sql}, {cond_sql}) AS __tdb_exuif_{seq}"),
                    DremelAggKind::ExactDistinct,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
            "UNIQIF" | "UNIQ_IF" | "UNIQCOMBINEDIF" | "UNIQCOMBINED64IF" | "UNIQHLL12IF"
                if args.len() >= 2 =>
            {
                let val_sql = format_expr_sql(&args[0])?;
                let cond_sql = format_expr_sql(&args[1])?;
                let val_key = canonical_expr_key(&args[0])?;
                let cond_key = canonical_expr_key(&args[1])?;
                let map_idx = push_or_reuse_map_item(
                    format!("hll_if:{val_key}:{cond_key}"),
                    format!(
                        "HLL_SKETCH(CASE WHEN ({cond_sql}) THEN ({val_sql}) ELSE NULL END) AS __tdb_hllif_{seq}"
                    ),
                    DremelAggKind::Hll,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
            "UNIQARRAY" => {
                let arg = args.first()?;
                let arg_sql = format_expr_sql(arg)?;
                let arg_key = canonical_expr_key(arg)?;
                let map_idx = push_or_reuse_map_item(
                    format!("uarr_arr:{arg_key}"),
                    format!("GROUPUNIQARRAYARRAY({arg_sql}) AS __tdb_uarr_cnt_{seq}"),
                    DremelAggKind::ExactDistinct,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
            "P25" | "P50" | "P75" | "P90" | "P95" | "P99" | "MEDIAN" => {
                let arg = args.first()?;
                let arg_sql = format_expr_sql(arg)?;
                let arg_key = canonical_expr_key(arg)?;
                let q_pct = match name.as_str() {
                    "P25" => 25.0,
                    "P50" | "MEDIAN" => 50.0,
                    "P75" => 75.0,
                    "P90" => 90.0,
                    "P95" => 95.0,
                    _ => 99.0,
                };
                let map_idx = push_or_reuse_map_item(
                    format!("dds:{arg_key}"),
                    format!("DDSKETCH({arg_sql}) AS __tdb_dds_{seq}"),
                    DremelAggKind::DdSketch,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
            "QUANTILE" | "QUANTILEEXACT" | "QUANTILETDIGEST" if args.len() >= 2 => {
                let q_raw = match &args[0] {
                    Expr::Literal(Literal::Float(f)) => *f,
                    Expr::Literal(Literal::Int(i)) => *i as f64,
                    _ => return None,
                };
                let q_pct = if q_raw <= 1.0 { q_raw * 100.0 } else { q_raw };
                let arg_sql = format_expr_sql(&args[1])?;
                let arg_key = canonical_expr_key(&args[1])?;
                let map_idx = push_or_reuse_map_item(
                    format!("dds:{arg_key}"),
                    format!("DDSKETCH({arg_sql}) AS __tdb_dds_{seq}"),
                    DremelAggKind::DdSketch,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
            "QUANTILES" | "QUANTILESEXACT" | "QUANTILESTDIGEST" if args.len() >= 2 => {
                let mut q_pcts = Vec::with_capacity(args.len() - 1);
                for lvl in &args[..args.len() - 1] {
                    let q_raw = match lvl {
                        Expr::Literal(Literal::Float(f)) => *f,
                        Expr::Literal(Literal::Int(i)) => *i as f64,
                        _ => return None,
                    };
                    q_pcts.push(if q_raw <= 1.0 { q_raw * 100.0 } else { q_raw });
                }
                let val_arg = args.last()?;
                let arg_sql = format_expr_sql(val_arg)?;
                let arg_key = canonical_expr_key(val_arg)?;
                let map_idx = push_or_reuse_map_item(
                    format!("dds:{arg_key}"),
                    format!("DDSKETCH({arg_sql}) AS __tdb_dds_{seq}"),
                    DremelAggKind::DdSketch,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::Quantiles {
                    name: col_name,
                    map_idx,
                    q_pcts,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "QUANTILEIF" | "QUANTILE_IF" | "QUANTILEEXACTIF" | "QUANTILETDIGESTIF"
                if args.len() >= 3 =>
            {
                let q_raw = match &args[0] {
                    Expr::Literal(Literal::Float(f)) => *f,
                    Expr::Literal(Literal::Int(i)) => *i as f64,
                    _ => return None,
                };
                let q_pct = if q_raw <= 1.0 { q_raw * 100.0 } else { q_raw };
                let val_sql = format_expr_sql(&args[1])?;
                let cond_sql = format_expr_sql(&args[2])?;
                let val_key = canonical_expr_key(&args[1])?;
                let cond_key = canonical_expr_key(&args[2])?;
                let map_idx = push_or_reuse_map_item(
                    format!("dds_if:{val_key}:{cond_key}"),
                    format!(
                        "DDSKETCH(CASE WHEN ({cond_sql}) THEN ({val_sql}) ELSE NULL END) AS __tdb_ddsif_{seq}"
                    ),
                    DremelAggKind::DdSketch,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
            "QUANTILESIF" | "QUANTILES_IF" | "QUANTILESEXACTIF" | "QUANTILESTDIGESTIF"
                if args.len() >= 3 =>
            {
                let mut q_pcts = Vec::with_capacity(args.len() - 2);
                for lvl in &args[..args.len() - 2] {
                    let q_raw = match lvl {
                        Expr::Literal(Literal::Float(f)) => *f,
                        Expr::Literal(Literal::Int(i)) => *i as f64,
                        _ => return None,
                    };
                    q_pcts.push(if q_raw <= 1.0 { q_raw * 100.0 } else { q_raw });
                }
                let val_arg = &args[args.len() - 2];
                let cond_arg = args.last()?;
                let val_sql = format_expr_sql(val_arg)?;
                let cond_sql = format_expr_sql(cond_arg)?;
                let val_key = canonical_expr_key(val_arg)?;
                let cond_key = canonical_expr_key(cond_arg)?;
                let map_idx = push_or_reuse_map_item(
                    format!("dds_if:{val_key}:{cond_key}"),
                    format!(
                        "DDSKETCH(CASE WHEN ({cond_sql}) THEN ({val_sql}) ELSE NULL END) AS __tdb_ddsif_{seq}"
                    ),
                    DremelAggKind::DdSketch,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::Quantiles {
                    name: col_name,
                    map_idx,
                    q_pcts,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "CORR" | "COVARPOP" | "COVAR_POP" | "COVARSAMP" | "COVAR_SAMP"
                if args.len() >= 2 =>
            {
                let x_sql = format_expr_sql(&args[0])?;
                let y_sql = format_expr_sql(&args[1])?;
                let x_key = canonical_expr_key(&args[0])?;
                let y_key = canonical_expr_key(&args[1])?;
                let both_sql = format!(
                    "(TOFLOAT64ORNULL({x_sql}) IS NOT NULL AND TOFLOAT64ORNULL({y_sql}) IS NOT NULL)"
                );
                let pair_tag = format!("{x_key}:{y_key}");
                let n_idx = push_or_reuse_map_item(
                    format!("pebay_n:{pair_tag}"),
                    format!("COUNT_IF({both_sql}) AS __tdb_pb_n_{seq}"),
                    DremelAggKind::Count,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let sx_idx = push_or_reuse_map_item(
                    format!("pebay_sx:{pair_tag}"),
                    format!("SUM_IF({x_sql}, {both_sql}) AS __tdb_pb_sx_{seq}"),
                    DremelAggKind::Sum,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let sy_idx = push_or_reuse_map_item(
                    format!("pebay_sy:{pair_tag}"),
                    format!("SUM_IF({y_sql}, {both_sql}) AS __tdb_pb_sy_{seq}"),
                    DremelAggKind::Sum,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let vx_idx = push_or_reuse_map_item(
                    format!("pebay_vx:{pair_tag}"),
                    format!(
                        "VARPOP(CASE WHEN {both_sql} THEN ({x_sql}) ELSE NULL END) AS __tdb_pb_vx_{seq}"
                    ),
                    DremelAggKind::AnyVal,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let vy_idx = push_or_reuse_map_item(
                    format!("pebay_vy:{pair_tag}"),
                    format!(
                        "VARPOP(CASE WHEN {both_sql} THEN ({y_sql}) ELSE NULL END) AS __tdb_pb_vy_{seq}"
                    ),
                    DremelAggKind::AnyVal,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let cov_idx = push_or_reuse_map_item(
                    format!("pebay_cov:{pair_tag}"),
                    format!("COVARPOP({x_sql}, {y_sql}) AS __tdb_pb_cov_{seq}"),
                    DremelAggKind::PebayCov {
                        n_idx,
                        sx_idx,
                        sy_idx,
                        vx_idx,
                        vy_idx,
                    },
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let kind = match name.as_str() {
                    "COVARPOP" | "COVAR_POP" => BivarKind::CovarPop,
                    "COVARSAMP" | "COVAR_SAMP" => BivarKind::CovarSamp,
                    _ => BivarKind::Corr,
                };
                let spec = FinalColSpec::Bivar {
                    name: col_name,
                    cov_idx,
                    kind,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "ARGMAX" | "ARG_MAX" | "ARGMIN" | "ARG_MIN" | "ARGMAXIF" | "ARG_MAX_IF" | "ARGMINIF"
            | "ARG_MIN_IF" => {
                let is_if = name.ends_with("IF");
                let min_args = if is_if { 3 } else { 2 };
                if args.len() < min_args {
                    return None;
                }
                let want_max = name.contains("MAX");
                let val_sql = format_expr_sql(&args[0])?;
                let ord_sql = format_expr_sql(&args[1])?;
                let ord_key = canonical_expr_key(&args[1])?;
                let (ord_item_sql, ord_dedup, val_item_sql) = if is_if {
                    let cond_sql = format_expr_sql(&args[2])?;
                    let cond_key = canonical_expr_key(&args[2])?;
                    let ext_fn = if want_max { "MAXIF" } else { "MINIF" };
                    let arg_fn = if want_max { "ARGMAXIF" } else { "ARGMINIF" };
                    (
                        format!("{ext_fn}({ord_sql}, {cond_sql}) AS __tdb_argord_{seq}"),
                        format!("argord:{ext_fn}:{ord_key}:{cond_key}"),
                        format!("{arg_fn}({val_sql}, {ord_sql}, {cond_sql}) AS __tdb_argval_{seq}"),
                    )
                } else {
                    let ext_fn = if want_max { "MAX" } else { "MIN" };
                    let arg_fn = if want_max { "ARGMAX" } else { "ARGMIN" };
                    (
                        format!("{ext_fn}({ord_sql}) AS __tdb_argord_{seq}"),
                        format!("argord:{ext_fn}:{ord_key}"),
                        format!("{arg_fn}({val_sql}, {ord_sql}) AS __tdb_argval_{seq}"),
                    )
                };
                let ord_idx = push_or_reuse_map_item(
                    ord_dedup,
                    ord_item_sql,
                    if want_max {
                        DremelAggKind::Max
                    } else {
                        DremelAggKind::Min
                    },
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let agg_key = normalize_agg_key(name, args)?;
                let map_idx = push_or_reuse_map_item(
                    format!("argext:{agg_key}"),
                    val_item_sql,
                    DremelAggKind::ArgExtreme { ord_idx, want_max },
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::Direct {
                    name: col_name,
                    map_idx,
                };
                if !having_aggs.iter().any(|(k, _)| k == &agg_key) {
                    having_aggs.push((agg_key, spec.clone()));
                }
                Some(spec)
            }
            "GROUPARRAY" | "GROUP_ARRAY" | "ARRAY_AGG" | "GROUPARRAYIF" | "GROUP_ARRAY_IF" => {
                let is_if = name.ends_with("IF");
                let lim_idx = if is_if { 2 } else { 1 };
                let limit = args.get(lim_idx).and_then(|a| match a {
                    Expr::Literal(Literal::Int(i)) if *i >= 0 => Some(*i as usize),
                    _ => None,
                });
                let expr_sql = format_expr_sql(expr)?;
                let agg_key = normalize_agg_key(name, args)?;
                let map_idx = push_or_reuse_map_item(
                    format!("arr:{agg_key}"),
                    format!("{expr_sql} AS __tdb_arr_{seq}"),
                    DremelAggKind::ArrayConcat { limit },
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::Direct {
                    name: col_name,
                    map_idx,
                };
                if !having_aggs.iter().any(|(k, _)| k == &agg_key) {
                    having_aggs.push((agg_key, spec.clone()));
                }
                Some(spec)
            }
            "GROUPUNIQARRAY" | "GROUP_UNIQ_ARRAY" | "GROUPUNIQARRAYIF" | "GROUP_UNIQ_ARRAY_IF" => {
                let is_if = name.ends_with("IF");
                let lim_idx = if is_if { 2 } else { 1 };
                let limit = args.get(lim_idx).and_then(|a| match a {
                    Expr::Literal(Literal::Int(i)) if *i >= 0 => Some(*i as usize),
                    _ => None,
                });
                let expr_sql = format_expr_sql(expr)?;
                let agg_key = normalize_agg_key(name, args)?;
                let map_idx = push_or_reuse_map_item(
                    format!("uarr:{agg_key}"),
                    format!("{expr_sql} AS __tdb_uarr_{seq}"),
                    DremelAggKind::ArrayUniq { limit },
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::Direct {
                    name: col_name,
                    map_idx,
                };
                if !having_aggs.iter().any(|(k, _)| k == &agg_key) {
                    having_aggs.push((agg_key, spec.clone()));
                }
                Some(spec)
            }
            "STRING_AGG" | "GROUP_CONCAT" => {
                let val_arg = args.first()?;
                let val_sql = format_expr_sql(val_arg)?;
                let val_key = canonical_expr_key(val_arg)?;
                let sep = args
                    .get(1)
                    .and_then(|a| match a {
                        Expr::Literal(Literal::Str(s)) => Some(s.clone()),
                        _ => None,
                    })
                    .unwrap_or_else(|| ",".into());
                let map_idx = push_or_reuse_map_item(
                    format!("sagg:{val_key}"),
                    format!("GROUPARRAY({val_sql}) AS __tdb_sagg_{seq}"),
                    DremelAggKind::ArrayConcat { limit: None },
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::StringJoin {
                    name: col_name,
                    map_idx,
                    sep,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "TOPK" | "TOP_K" | "TOPKIF" | "TOP_K_IF" => {
                let is_if = name.ends_with("IF");
                let val_arg = args.first()?;
                let val_sql = format_expr_sql(val_arg)?;
                let val_key = canonical_expr_key(val_arg)?;
                let (k, map_sql_item, dedup_key) = if is_if {
                    if args.len() < 2 {
                        return None;
                    }
                    let cond_sql = format_expr_sql(&args[1])?;
                    let cond_key = canonical_expr_key(&args[1])?;
                    let k = args
                        .get(2)
                        .and_then(|a| match a {
                            Expr::Literal(Literal::Int(i)) if *i > 0 => Some(*i as usize),
                            _ => None,
                        })
                        .unwrap_or(5);
                    (
                        k,
                        format!("TOPK_COUNTS({val_sql}, {cond_sql}) AS __tdb_topk_{seq}"),
                        format!("topk_if:{val_key}:{cond_key}"),
                    )
                } else {
                    let k = args
                        .get(1)
                        .and_then(|a| match a {
                            Expr::Literal(Literal::Int(i)) if *i > 0 => Some(*i as usize),
                            _ => None,
                        })
                        .unwrap_or(5);
                    (
                        k,
                        format!("TOPK_COUNTS({val_sql}) AS __tdb_topk_{seq}"),
                        format!("topk:{val_key}"),
                    )
                };
                let map_idx = push_or_reuse_map_item(
                    dedup_key,
                    map_sql_item,
                    DremelAggKind::FreqMap,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::TopK {
                    name: col_name,
                    map_idx,
                    k,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "STDDEV" | "STDDEVPOP" | "STDDEV_POP" | "STDDEVSAMP" | "STDDEV_SAMP" | "VAR"
            | "VARPOP" | "VAR_POP" | "VARSAMP" | "VAR_SAMP" | "VARIANCE" => {
                let arg = args.first()?;
                let arg_sql = format_expr_sql(arg)?;
                let arg_key = canonical_expr_key(arg)?;
                // Chan's parallel variance merge: push SIMD-vectorized COUNT, SUM, VARPOP!
                let cnt_idx = push_or_reuse_map_item(
                    format!("cnt:{arg_key}"),
                    format!("COUNT({arg_sql}) AS __tdb_var_cnt_{seq}"),
                    DremelAggKind::Count,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let sum_idx = push_or_reuse_map_item(
                    format!("sum:{arg_key}"),
                    format!("SUM({arg_sql}) AS __tdb_var_sum_{seq}"),
                    DremelAggKind::Sum,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let var_idx = push_or_reuse_map_item(
                    format!("varpop:{arg_key}"),
                    format!("VARPOP({arg_sql}) AS __tdb_var_pop_{seq}"),
                    DremelAggKind::ChanVar { cnt_idx, sum_idx },
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let is_sample = matches!(
                    name.as_str(),
                    "STDDEVSAMP" | "STDDEV_SAMP" | "VARSAMP" | "VAR_SAMP"
                );
                let is_sqrt = matches!(
                    name.as_str(),
                    "STDDEV" | "STDDEVPOP" | "STDDEV_POP" | "STDDEVSAMP" | "STDDEV_SAMP"
                );
                let spec = FinalColSpec::Variance {
                    name: col_name,
                    var_idx,
                    is_sample,
                    is_sqrt,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "PASS_AT_K" | "PASS_POW_K" => {
                let arg = args.first()?;
                let arg_sql = format_expr_sql(arg)?;
                let arg_key = canonical_expr_key(arg)?;
                let k = args
                    .get(1)
                    .and_then(|a| match a {
                        Expr::Literal(Literal::Int(i)) if *i > 0 => Some((*i).min(1000) as usize),
                        _ => None,
                    })
                    .unwrap_or(1);
                let total_idx = push_or_reuse_map_item(
                    format!("pk_tot:{arg_key}"),
                    format!("PASS_TOTAL({arg_sql}) AS __tdb_pk_tot_{seq}"),
                    DremelAggKind::Count,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let pass_idx = push_or_reuse_map_item(
                    format!("pk_pass:{arg_key}"),
                    format!("PASS_COUNT({arg_sql}) AS __tdb_pk_pass_{seq}"),
                    DremelAggKind::Count,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::PassK {
                    name: col_name,
                    total_idx,
                    pass_idx,
                    k,
                    is_pow: name == "PASS_POW_K",
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "QUANTILEEXACTWEIGHTED" | "QUANTILEEXACTWEIGHTEDIF" => {
                let is_if = name == "QUANTILEEXACTWEIGHTEDIF";
                if args.len() < if is_if { 4 } else { 3 } {
                    return None;
                }
                let q_raw = match &args[0] {
                    Expr::Literal(Literal::Float(f)) => *f,
                    Expr::Literal(Literal::Int(i)) => *i as f64,
                    _ => return None,
                };
                let q_frac = if q_raw > 1.0 { q_raw / 100.0 } else { q_raw }.clamp(0.0, 1.0);
                let val_sql = format_expr_sql(&args[1])?;
                let w_sql = format_expr_sql(&args[2])?;
                let val_key = canonical_expr_key(&args[1])?;
                let w_key = canonical_expr_key(&args[2])?;
                let (dedup, map_sql_item) = if is_if {
                    let cond_sql = format_expr_sql(&args[3])?;
                    let cond_key = canonical_expr_key(&args[3])?;
                    (
                        format!("wp_if:{val_key}:{w_key}:{cond_key}"),
                        format!("WEIGHTED_PAIRS({val_sql}, {w_sql}, {cond_sql}) AS __tdb_wp_{seq}"),
                    )
                } else {
                    (
                        format!("wp:{val_key}:{w_key}"),
                        format!("WEIGHTED_PAIRS({val_sql}, {w_sql}) AS __tdb_wp_{seq}"),
                    )
                };
                let map_idx = push_or_reuse_map_item(
                    dedup,
                    map_sql_item,
                    DremelAggKind::WeightedPairs,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::WeightedQuantile {
                    name: col_name,
                    map_idx,
                    q_frac,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "QUANTILESEXACTWEIGHTED" | "QUANTILESEXACTWEIGHTEDIF" => {
                let is_if = name == "QUANTILESEXACTWEIGHTEDIF";
                let min_args = if is_if { 4 } else { 3 };
                if args.len() < min_args {
                    return None;
                }
                let tail = if is_if { 3 } else { 2 };
                let mut q_fracs = Vec::with_capacity(args.len() - tail);
                for lvl in &args[..args.len() - tail] {
                    let q_raw = match lvl {
                        Expr::Literal(Literal::Float(f)) => *f,
                        Expr::Literal(Literal::Int(i)) => *i as f64,
                        _ => return None,
                    };
                    q_fracs.push(if q_raw > 1.0 { q_raw / 100.0 } else { q_raw }.clamp(0.0, 1.0));
                }
                let val_arg = &args[args.len() - tail];
                let w_arg = &args[args.len() - tail + 1];
                let val_sql = format_expr_sql(val_arg)?;
                let w_sql = format_expr_sql(w_arg)?;
                let val_key = canonical_expr_key(val_arg)?;
                let w_key = canonical_expr_key(w_arg)?;
                let (dedup, map_sql_item) = if is_if {
                    let cond_arg = args.last()?;
                    let cond_sql = format_expr_sql(cond_arg)?;
                    let cond_key = canonical_expr_key(cond_arg)?;
                    (
                        format!("wp_if:{val_key}:{w_key}:{cond_key}"),
                        format!("WEIGHTED_PAIRS({val_sql}, {w_sql}, {cond_sql}) AS __tdb_wp_{seq}"),
                    )
                } else {
                    (
                        format!("wp:{val_key}:{w_key}"),
                        format!("WEIGHTED_PAIRS({val_sql}, {w_sql}) AS __tdb_wp_{seq}"),
                    )
                };
                let map_idx = push_or_reuse_map_item(
                    dedup,
                    map_sql_item,
                    DremelAggKind::WeightedPairs,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::WeightedQuantiles {
                    name: col_name,
                    map_idx,
                    q_fracs,
                };
                if let Some(key) = normalize_agg_key(name, args)
                    && !having_aggs.iter().any(|(k, _)| k == &key)
                {
                    having_aggs.push((key, spec.clone()));
                }
                Some(spec)
            }
            "GROUPARRAYSORTED" | "GROUP_ARRAY_SORTED" | "GROUPARRAYSORTEDIF"
            | "GROUP_ARRAY_SORTED_IF" => {
                let is_if = name.ends_with("IF");
                let lim_idx = if is_if { 2 } else { 1 };
                let limit = args.get(lim_idx).and_then(|a| match a {
                    Expr::Literal(Literal::Int(i)) if *i >= 0 => Some(*i as usize),
                    _ => None,
                });
                let expr_sql = format_expr_sql(expr)?;
                let agg_key = normalize_agg_key(name, args)?;
                let map_idx = push_or_reuse_map_item(
                    format!("sarr:{agg_key}"),
                    format!("{expr_sql} AS __tdb_sarr_{seq}"),
                    DremelAggKind::ArraySorted { limit },
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::Direct {
                    name: col_name,
                    map_idx,
                };
                if !having_aggs.iter().any(|(k, _)| k == &agg_key) {
                    having_aggs.push((agg_key, spec.clone()));
                }
                Some(spec)
            }
            "GROUPARRAYARRAY" | "GROUPARRAYARRAYIF" => {
                let expr_sql = format_expr_sql(expr)?;
                let agg_key = normalize_agg_key(name, args)?;
                let map_idx = push_or_reuse_map_item(
                    format!("arr:{agg_key}"),
                    format!("{expr_sql} AS __tdb_arra_{seq}"),
                    DremelAggKind::ArrayConcat { limit: None },
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::Direct {
                    name: col_name,
                    map_idx,
                };
                if !having_aggs.iter().any(|(k, _)| k == &agg_key) {
                    having_aggs.push((agg_key, spec.clone()));
                }
                Some(spec)
            }
            "GROUPUNIQARRAYARRAY" | "GROUPUNIQARRAYARRAYIF" => {
                let expr_sql = format_expr_sql(expr)?;
                let agg_key = normalize_agg_key(name, args)?;
                let map_idx = push_or_reuse_map_item(
                    format!("uarr:{agg_key}"),
                    format!("{expr_sql} AS __tdb_uarra_{seq}"),
                    DremelAggKind::ArrayUniq { limit: None },
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::Direct {
                    name: col_name,
                    map_idx,
                };
                if !having_aggs.iter().any(|(k, _)| k == &agg_key) {
                    having_aggs.push((agg_key, spec.clone()));
                }
                Some(spec)
            }
            "AVGARRAY" => {
                let arg = args.first()?;
                let arg_sql = format_expr_sql(arg)?;
                let arg_key = canonical_expr_key(arg)?;
                let sum_idx = push_or_reuse_map_item(
                    format!("sum_arr:{arg_key}"),
                    format!("SUMARRAY({arg_sql}) AS __tdb_aarr_sum_{seq}"),
                    DremelAggKind::Sum,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let cnt_idx = push_or_reuse_map_item(
                    format!("cnt_arr:{arg_key}"),
                    format!("COUNTARRAY({arg_sql}) AS __tdb_aarr_cnt_{seq}"),
                    DremelAggKind::Count,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
            "MINFOREACH" | "MAXFOREACH" | "SUMFOREACH" | "COUNTFOREACH"
            | "GROUPARRAYSORTEDFOREACH" | "GROUP_ARRAY_SORTED_FOR_EACH" => {
                let expr_sql = format_expr_sql(expr)?;
                let agg_key = normalize_agg_key(name, args)?;
                let op = match name.as_str() {
                    "MINFOREACH" => ForEachOp::Min,
                    "MAXFOREACH" => ForEachOp::Max,
                    "SUMFOREACH" => ForEachOp::Sum,
                    "COUNTFOREACH" => ForEachOp::Count,
                    _ => {
                        let limit = args.get(1).and_then(|a| match a {
                            Expr::Literal(Literal::Int(i)) if *i >= 0 => Some(*i as usize),
                            _ => None,
                        });
                        ForEachOp::Sorted { limit }
                    }
                };
                let map_idx = push_or_reuse_map_item(
                    format!("fe:{agg_key}"),
                    format!("{expr_sql} AS __tdb_fe_{seq}"),
                    DremelAggKind::ForEach(op),
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::Direct {
                    name: col_name,
                    map_idx,
                };
                if !having_aggs.iter().any(|(k, _)| k == &agg_key) {
                    having_aggs.push((agg_key, spec.clone()));
                }
                Some(spec)
            }
            "AVGFOREACH" => {
                let arg = args.first()?;
                let arg_sql = format_expr_sql(arg)?;
                let arg_key = canonical_expr_key(arg)?;
                let sum_idx = push_or_reuse_map_item(
                    format!("fe_sum:{arg_key}"),
                    format!("SUMFOREACH({arg_sql}) AS __tdb_fesum_{seq}"),
                    DremelAggKind::ForEach(ForEachOp::Sum),
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let cnt_idx = push_or_reuse_map_item(
                    format!("fe_cnt:{arg_key}"),
                    format!("COUNTFOREACH({arg_sql}) AS __tdb_fecnt_{seq}"),
                    DremelAggKind::ForEach(ForEachOp::Count),
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let spec = FinalColSpec::AvgForEach {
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
            "AVG" | "AVGORNULL" => {
                let arg = args.first()?;
                let arg_sql = format_expr_sql(arg)?;
                let arg_key = canonical_expr_key(arg)?;
                let sum_idx = push_or_reuse_map_item(
                    format!("sum:{arg_key}"),
                    format!("SUM({arg_sql}) AS __tdb_avg_sum_{seq}"),
                    DremelAggKind::Sum,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let cnt_idx = push_or_reuse_map_item(
                    format!("cnt:{arg_key}"),
                    format!("COUNT({arg_sql}) AS __tdb_avg_cnt_{seq}"),
                    DremelAggKind::Count,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
            "AVG_IF" | "AVGIF" | "AVGORNULLIF" | "AVGIFORNULL" if args.len() >= 2 => {
                let val_sql = format_expr_sql(&args[0])?;
                let cond_sql = format_expr_sql(&args[1])?;
                let val_key = canonical_expr_key(&args[0])?;
                let cond_key = canonical_expr_key(&args[1])?;
                let sum_idx = push_or_reuse_map_item(
                    format!("sum_if:{val_key}:{cond_key}"),
                    format!("SUM_IF({val_sql}, {cond_sql}) AS __tdb_aif_sum_{seq}"),
                    DremelAggKind::Sum,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
                let cnt_idx = push_or_reuse_map_item(
                    format!("cnt_if_nn:{val_key}:{cond_key}"),
                    format!(
                        "COUNT_IF(({cond_sql}) AND ({val_sql} IS NOT NULL)) AS __tdb_aif_cnt_{seq}"
                    ),
                    DremelAggKind::Count,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
            "COUNT" | "COUNTARRAY" | "COUNTMERGE" | "COUNTIFMERGE" | "SUM" | "SUMORNULL"
            | "SUMORNULLIF" | "SUMIFORNULL" | "SUMKAHAN" | "SUMKAHANIF" | "SUMARRAY"
            | "SUMMERGE" | "SUMIFMERGE" | "MIN" | "MAX" | "MINIF" | "MIN_IF" | "MINORNULL"
            | "MINORNULLIF" | "MINIFORNULL" | "MINARRAY" | "MINMERGE" | "MINIFMERGE" | "MAXIF"
            | "MAX_IF" | "MAXORNULL" | "MAXORNULLIF" | "MAXIFORNULL" | "MAXARRAY" | "MAXMERGE"
            | "MAXIFMERGE" | "COUNT_IF" | "COUNTIF" | "SUM_IF" | "SUMIF" | "ANY" | "ANYLAST"
            | "ANY_LAST" | "ANYHEAVY" | "ANYIF" | "ANY_IF" | "ANYLASTIF" | "ANY_LAST_IF" => {
                let expr_sql = format_expr_sql(expr)?;
                let kind = match name.as_str() {
                    "COUNT" | "COUNT_IF" | "COUNTIF" | "COUNTARRAY" | "COUNTMERGE"
                    | "COUNTIFMERGE" => DremelAggKind::Count,
                    "SUM" | "SUM_IF" | "SUMIF" | "SUMORNULL" | "SUMORNULLIF" | "SUMIFORNULL"
                    | "SUMKAHAN" | "SUMKAHANIF" | "SUMARRAY" | "SUMMERGE" | "SUMIFMERGE" => {
                        DremelAggKind::Sum
                    }
                    "MIN" | "MINIF" | "MIN_IF" | "MINORNULL" | "MINORNULLIF" | "MINIFORNULL"
                    | "MINARRAY" | "MINMERGE" | "MINIFMERGE" => DremelAggKind::Min,
                    "ANY" | "ANYHEAVY" | "ANYIF" | "ANY_IF" => DremelAggKind::AnyVal,
                    "ANYLAST" | "ANY_LAST" | "ANYLASTIF" | "ANY_LAST_IF" => {
                        DremelAggKind::AnyLastVal
                    }
                    _ => DremelAggKind::Max,
                };
                let dedup_key = match name.as_str() {
                    "COUNT" => {
                        if args.is_empty()
                            || matches!(args.first(), Some(Expr::Column(c)) if c == "*")
                        {
                            "cnt:*".to_string()
                        } else {
                            format!("cnt:{}", canonical_expr_key(args.first()?)?)
                        }
                    }
                    "SUM" => format!("sum:{}", canonical_expr_key(args.first()?)?),
                    _ => format!("leaf:{}", normalize_agg_key(name, args)?),
                };
                let sql_item = if let Some(al) = alias_opt {
                    format!("{expr_sql} AS {al}")
                } else {
                    format!("{expr_sql} AS __tdb_agg_{seq}")
                };
                let map_idx = push_or_reuse_map_item(
                    dedup_key,
                    sql_item,
                    kind,
                    map_items,
                    map_kinds,
                    map_dedup,
                );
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
    map_dedup: &mut HashMap<String, usize>,
    having_aggs: &mut Vec<(String, FinalColSpec)>,
) -> Option<()> {
    use crate::query::ast::Expr;
    match e {
        Expr::CountDistinct(inner) => {
            let key = format!("COUNT_DISTINCT({})", canonical_expr_key(inner)?);
            if !having_aggs.iter().any(|(k, _)| k == &key) {
                register_dremel_leaf_agg(e, key, None, map_items, map_kinds, map_dedup, having_aggs)?;
            }
            Some(())
        }
        Expr::Function { name, args } if is_dremel_leaf_agg_name(name.as_str()) => {
            let key = normalize_agg_key(name, args)?;
            if !having_aggs.iter().any(|(k, _)| k == &key) {
                register_dremel_leaf_agg(e, key, None, map_items, map_kinds, map_dedup, having_aggs)?;
            }
            Some(())
        }
        Expr::Function { args, .. } => {
            for a in args {
                collect_dremel_expr_leaves(a, map_items, map_kinds, map_dedup, having_aggs)?;
            }
            Some(())
        }
        Expr::Binary { left, right, .. } => {
            collect_dremel_expr_leaves(left, map_items, map_kinds, map_dedup, having_aggs)?;
            collect_dremel_expr_leaves(right, map_items, map_kinds, map_dedup, having_aggs)
        }
        Expr::Not(x)
        | Expr::UnaryNeg(x)
        | Expr::Cast { expr: x, .. }
        | Expr::IsNull { expr: x, .. }
        | Expr::InList { expr: x, .. }
        | Expr::NotInList { expr: x, .. } => {
            collect_dremel_expr_leaves(x, map_items, map_kinds, map_dedup, having_aggs)
        }
        Expr::Between {
            expr, low, high, ..
        } => {
            collect_dremel_expr_leaves(expr, map_items, map_kinds, map_dedup, having_aggs)?;
            collect_dremel_expr_leaves(low, map_items, map_kinds, map_dedup, having_aggs)?;
            collect_dremel_expr_leaves(high, map_items, map_kinds, map_dedup, having_aggs)
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            for (c, v) in branches {
                collect_dremel_expr_leaves(c, map_items, map_kinds, map_dedup, having_aggs)?;
                collect_dremel_expr_leaves(v, map_items, map_kinds, map_dedup, having_aggs)?;
            }
            if let Some(el) = else_expr {
                collect_dremel_expr_leaves(el, map_items, map_kinds, map_dedup, having_aggs)?;
            }
            Some(())
        }
        _ => Some(()),
    }
}

fn is_heavy_payload_any_agg(expr: &crate::query::ast::Expr) -> Option<bool> {
    use crate::query::ast::Expr;
    let Expr::Function { name, args } = expr else {
        return None;
    };
    let is_last = match name.as_str() {
        "ANY" | "ANYHEAVY" => false,
        "ANYLAST" => true,
        _ => return None,
    };
    if args.len() != 1 {
        return None;
    }
    let Expr::Column(col) = &args[0] else {
        return None;
    };
    let bare = col.rsplit('.').next().unwrap_or(col).to_ascii_lowercase();
    if matches!(
        bare.as_str(),
        "input" | "output" | "input_text" | "output_text" | "attributes" | "metadata" | "span_events"
    ) {
        Some(is_last)
    } else {
        None
    }
}

fn expr_refs_any_name_or_payload_agg(
    e: &crate::query::ast::Expr,
    names_lower: &[String],
) -> bool {
    use crate::query::ast::Expr;
    if is_heavy_payload_any_agg(e).is_some() {
        return true;
    }
    match e {
        Expr::Column(c) => names_lower.iter().any(|n| n.eq_ignore_ascii_case(c)),
        Expr::Binary { left, right, .. } => {
            expr_refs_any_name_or_payload_agg(left, names_lower)
                || expr_refs_any_name_or_payload_agg(right, names_lower)
        }
        Expr::Not(x)
        | Expr::UnaryNeg(x)
        | Expr::Cast { expr: x, .. }
        | Expr::IsNull { expr: x, .. }
        | Expr::InList { expr: x, .. }
        | Expr::NotInList { expr: x, .. }
        | Expr::CountDistinct(x) => expr_refs_any_name_or_payload_agg(x, names_lower),
        Expr::Between {
            expr, low, high, ..
        } => {
            expr_refs_any_name_or_payload_agg(expr, names_lower)
                || expr_refs_any_name_or_payload_agg(low, names_lower)
                || expr_refs_any_name_or_payload_agg(high, names_lower)
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            branches.iter().any(|(c, v)| {
                expr_refs_any_name_or_payload_agg(c, names_lower)
                    || expr_refs_any_name_or_payload_agg(v, names_lower)
            }) || else_expr
                .as_deref()
                .is_some_and(|el| expr_refs_any_name_or_payload_agg(el, names_lower))
        }
        Expr::Function { args, .. } => args
            .iter()
            .any(|a| expr_refs_any_name_or_payload_agg(a, names_lower)),
        _ => false,
    }
}

/// Detect whether `sel` qualifies for Exact 2-Pass Late-Payload Dremel Merge:
/// - Single-column `GROUP BY <col>` (projected in `SELECT`)
/// - Bounded `LIMIT K` (`K <= 2000`), no `JOIN`, no `DISTINCT`
/// - One or more direct `ANY(input|output|...)` / `ANYLAST(...)` payload projections
/// - None of those deferred payload columns are referenced by `HAVING`, `ORDER BY`, or other `PostExpr`s!
///
/// Returns `Some((group_col_sql, group_out_idx, deferred_proj_indices))`.
fn detect_late_payload_plan(
    sel: &crate::query::ast::SelectStmt,
) -> Option<(String, usize, HashSet<usize>)> {
    use crate::query::ast::{Expr, SelectItem};
    let lim = sel.limit?;
    if lim == 0 || lim > 2000 || !sel.joins.is_empty() || sel.distinct {
        return None;
    }
    let raw_gbs: Vec<Expr> = if !sel.group_by_exprs.is_empty() {
        sel.group_by_exprs.clone()
    } else {
        sel.group_by.iter().map(|g| Expr::Column(g.clone())).collect()
    };
    if raw_gbs.len() != 1 {
        return None;
    }
    let resolved_gb: Expr = match &raw_gbs[0] {
        Expr::Literal(crate::query::ast::Literal::Int(ord)) if *ord >= 1 => {
            match sel.projections.get((*ord - 1) as usize) {
                Some(SelectItem::Expr { expr, .. }) if !expr_contains_any_agg(expr) => expr.clone(),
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
            found.unwrap_or_else(|| raw_gbs[0].clone())
        }
        other => other.clone(),
    };
    let Expr::Column(ref gb_col) = resolved_gb else {
        return None;
    };
    let group_col_sql = gb_col.clone();
    // Group column must be directly projected so Pass-1 winning rows carry its value!
    let group_out_idx = sel.projections.iter().position(|p| match p {
        SelectItem::Expr {
            expr: Expr::Column(c),
            ..
        } => c.eq_ignore_ascii_case(gb_col),
        _ => false,
    })?;

    let mut deferred_indices = HashSet::new();
    let mut deferred_names = Vec::new();
    for (idx, p) in sel.projections.iter().enumerate() {
        if let SelectItem::Expr { expr, alias } = p
            && is_heavy_payload_any_agg(expr).is_some()
        {
            deferred_indices.insert(idx);
            if let Some(a) = alias {
                deferred_names.push(a.to_ascii_lowercase());
            }
            if let Some(s) = format_expr_sql(expr) {
                deferred_names.push(s.to_ascii_lowercase());
            }
        }
    }
    if deferred_indices.is_empty() {
        return None;
    }
    // Safety: NEVER defer if HAVING, ORDER BY, or any sibling PostExpr references a deferred column!
    if let Some(ref hav) = sel.having
        && expr_refs_any_name_or_payload_agg(hav, &deferred_names)
    {
        return None;
    }
    for ob in &sel.order_by {
        if let Some(Expr::Literal(crate::query::ast::Literal::Int(ord))) = &ob.expr
            && *ord >= 1
            && deferred_indices.contains(&((*ord - 1) as usize))
        {
            return None;
        }
        if deferred_names
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&ob.column))
        {
            return None;
        }
        if ob
            .expr
            .as_ref()
            .is_some_and(|e| expr_refs_any_name_or_payload_agg(e, &deferred_names))
        {
            return None;
        }
    }
    for (idx, p) in sel.projections.iter().enumerate() {
        if deferred_indices.contains(&idx) {
            continue;
        }
        if let SelectItem::Expr { expr, .. } = p
            && expr_refs_any_name_or_payload_agg(expr, &deferred_names)
        {
            return None;
        }
    }
    Some((group_col_sql, group_out_idx, deferred_indices))
}

fn build_dremel_plan(sql_text: &str, sel: &crate::query::ast::SelectStmt) -> Option<DremelPlan> {
    use crate::query::ast::{Expr, SelectItem};
    let has_group_by = !sel.group_by.is_empty() || !sel.group_by_exprs.is_empty();
    let has_unprojected_gb = if has_group_by {
        let proj_names: Vec<String> = sel
            .projections
            .iter()
            .filter_map(projection_output_name)
            .map(|s| s.to_ascii_lowercase())
            .collect();
        let proj_exprs: Vec<String> = sel
            .projections
            .iter()
            .filter_map(|p| match p {
                SelectItem::Expr { expr, .. } => canonical_expr_key(expr),
                _ => None,
            })
            .collect();
        let raw_gbs: Vec<Expr> = if !sel.group_by_exprs.is_empty() {
            sel.group_by_exprs.clone()
        } else {
            sel.group_by.iter().map(|g| Expr::Column(g.clone())).collect()
        };
        raw_gbs.iter().any(|ge| match ge {
            Expr::Literal(crate::query::ast::Literal::Int(ord)) if *ord >= 1 => {
                (*ord as usize) > sel.projections.len()
            }
            Expr::Column(name) => {
                let low = name.to_ascii_lowercase();
                !proj_names.contains(&low) && !proj_exprs.contains(&low)
            }
            other => canonical_expr_key(other).is_none_or(|k| !proj_exprs.contains(&k)),
        })
    } else {
        false
    };
    let needs_dremel = sel.having.is_some()
        || has_unprojected_gb
        || sel.projections.iter().any(|p| match p {
            SelectItem::Expr { expr, .. } => match expr {
                Expr::CountDistinct(_) => true,
                Expr::Function { name, .. } => {
                    (is_dremel_leaf_agg_name(name.as_str())
                        && !matches!(name.as_str(), "COUNT" | "SUM" | "MIN" | "MAX"))
                        || (!is_dremel_leaf_agg_name(name.as_str()) && expr_contains_any_agg(expr))
                }
                other => expr_contains_any_agg(other),
            },
            _ => false,
        });
    if !needs_dremel {
        return None;
    }
    let from_where_slice = extract_from_to_where_slice(sql_text)?;
    let late_payload_info = detect_late_payload_plan(sel);
    let mut map_items: Vec<String> = Vec::new();
    let mut map_kinds: Vec<DremelAggKind> = Vec::new();
    let mut map_dedup: HashMap<String, usize> = HashMap::new();
    let mut final_specs: Vec<FinalColSpec> = Vec::new();
    let mut having_aggs: Vec<(String, FinalColSpec)> = Vec::new();
    let mut group_key_map: Vec<(String, usize)> = Vec::new();
    let mut projected_gb_sqls: Vec<String> = Vec::new();
    let mut deferred_payload_cols: Vec<(usize, String, bool)> = Vec::new();

    for (proj_idx, proj) in sel.projections.iter().enumerate() {
        let SelectItem::Expr { expr, alias } = proj else {
            return None;
        };
        let col_name = alias
            .clone()
            .or_else(|| format_expr_sql(expr))
            .unwrap_or_else(|| "expr".into());
        if let Some((_, _, ref defer_set)) = late_payload_info
            && defer_set.contains(&proj_idx)
            && let Some(is_last) = is_heavy_payload_any_agg(expr)
        {
            let agg_sql = format_expr_sql(expr)?;
            deferred_payload_cols.push((proj_idx, agg_sql, is_last));
            final_specs.push(FinalColSpec::DeferredNull { name: col_name });
            continue;
        }
        if let Some(spec) = register_dremel_leaf_agg(
            expr,
            col_name.clone(),
            alias.as_deref(),
            &mut map_items,
            &mut map_kinds,
            &mut map_dedup,
            &mut having_aggs,
        ) {
            final_specs.push(spec);
        } else if expr_contains_any_agg(expr) {
            // Post-aggregate expression (e.g. `CASE WHEN count() = 0 THEN 0.0 ELSE ... END`,
            // `avg(sc.value_num) * 100.0`, `COALESCE(P95(latency_ms), 0.0)`, `COUNT_IF(...) / greatest(count(), 1)`)
            collect_dremel_expr_leaves(
                expr,
                &mut map_items,
                &mut map_kinds,
                &mut map_dedup,
                &mut having_aggs,
            )?;
            final_specs.push(FinalColSpec::PostExpr {
                name: col_name,
                expr: expr.clone(),
            });
        } else {
            let expr_sql = format_expr_sql(expr)?;
            let map_idx = map_items.len();
            if let Some(al) = alias {
                map_items.push(format!("{expr_sql} AS {al}"));
                group_key_map.push((al.to_ascii_lowercase(), map_idx));
            } else {
                map_items.push(expr_sql.clone());
            }
            if let Some(ck) = canonical_expr_key(expr) {
                group_key_map.push((ck, map_idx));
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
            if let Some(ck) = canonical_expr_key(&resolved) {
                group_key_map.push((ck, seq));
            }
            projected_gb_sqls.push(gb_low);
        }
        gb_sql_items.push(gb_sql);
    }

    if let Some(ref hav) = sel.having {
        collect_dremel_expr_leaves(
            hav,
            &mut map_items,
            &mut map_kinds,
            &mut map_dedup,
            &mut having_aggs,
        )?;
    }

    let gb_clause = if gb_sql_items.is_empty() {
        String::new()
    } else {
        format!(" GROUP BY {}", gb_sql_items.join(", "))
    };
    let map_sql = format!("SELECT {} {from_where_slice}{gb_clause}", map_items.join(", "));
    let late_payload = late_payload_info.and_then(|(group_col_sql, group_out_idx, _)| {
        if deferred_payload_cols.is_empty() {
            None
        } else {
            Some(LatePayloadPass {
                group_col_sql,
                group_out_idx,
                from_where_slice,
                payload_cols: deferred_payload_cols,
            })
        }
    });
    Some(DremelPlan {
        map_sql,
        map_kinds,
        final_specs,
        having: sel.having.clone(),
        having_aggs,
        group_key_map,
        has_group_by,
        late_payload,
    })
}

/// Split `FROM ... [WHERE ...]` at the top-level `WHERE` keyword (respecting quotes & parens)
/// so Pass-2 can safely wrap `(<orig_where>) AND <group_col> IN (...)` without `OR` precedence bugs.
fn split_from_and_where(from_where_slice: &str) -> (&str, Option<&str>) {
    let bytes = from_where_slice.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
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
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                let prev_ws = i == 0 || bytes[i - 1].is_ascii_whitespace();
                if prev_ws {
                    let rem = &from_where_slice[i..];
                    if rem.len() > 5
                        && rem[..5].eq_ignore_ascii_case("WHERE")
                        && rem.as_bytes()[5].is_ascii_whitespace()
                    {
                        return (
                            from_where_slice[..i].trim_end(),
                            Some(rem[5..].trim()),
                        );
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
    (from_where_slice.trim_end(), None)
}

fn json_val_to_sql_literal(v: &JsonValue) -> Option<String> {
    match v {
        JsonValue::String(s) => Some(sql_quote_string_literal(s)),
        JsonValue::Int(i) => Some(i.to_string()),
        JsonValue::Float(f) if f.is_finite() => Some(format!("{f}")),
        JsonValue::Bool(b) => Some(if *b { "TRUE" } else { "FALSE" }.to_string()),
        _ => None,
    }
}

/// Execute Pass-2 targeted payload hydration for ONLY the `<= K` winning groups from Pass 1,
/// stitching hydrated `ANY(input|output)` / `ANYLAST(...)` values back into `merged_rows`!
fn execute_late_payload_pass2(
    state: &CoordinatorState,
    shards: &[(u32, Vec<String>)],
    fwd_hdrs: &[(String, String)],
    lp: &LatePayloadPass,
    columns: &[String],
    merged_rows: &mut [Vec<JsonValue>],
) -> std::result::Result<(i64, i64), (u16, String)> {
    if lp.group_out_idx >= columns.len() {
        return Ok((0, 0));
    }
    let mut has_null_key = false;
    let mut seen_canon: HashSet<String> = HashSet::with_capacity(merged_rows.len());
    let mut key_lits: Vec<String> = Vec::with_capacity(merged_rows.len());
    for row in merged_rows.iter() {
        let cell = row.get(lp.group_out_idx).unwrap_or(&JsonValue::Null);
        let canon = cell.to_canonical_string();
        if !seen_canon.insert(canon) {
            continue;
        }
        if matches!(cell, JsonValue::Null) {
            has_null_key = true;
        } else if let Some(lit) = json_val_to_sql_literal(cell) {
            key_lits.push(lit);
        }
    }
    if key_lits.is_empty() && !has_null_key {
        return Ok((0, 0));
    }

    let (from_part, orig_where_opt) = split_from_and_where(&lp.from_where_slice);
    let mut select_items = Vec::with_capacity(lp.payload_cols.len() + 1);
    select_items.push(format!("{} AS __tdb_lp_key", lp.group_col_sql));
    for (p_idx, (_, agg_sql, _)) in lp.payload_cols.iter().enumerate() {
        select_items.push(format!("{agg_sql} AS __tdb_lp_{p_idx}"));
    }
    let select_list = select_items.join(", ");

    // Build chunked Pass-2 SQL statements (<= 500 keys per IN-list)
    let mut pass2_sqls: Vec<String> = Vec::new();
    if key_lits.is_empty() {
        let key_pred = format!("({} IS NULL)", lp.group_col_sql);
        let where_clause = match orig_where_opt {
            Some(ow) if !ow.is_empty() => format!("WHERE ({ow}) AND {key_pred}"),
            _ => format!("WHERE {key_pred}"),
        };
        pass2_sqls.push(format!(
            "SELECT {select_list} {from_part} {where_clause} GROUP BY {}",
            lp.group_col_sql
        ));
    } else {
        for (chunk_idx, chunk) in key_lits.chunks(500).enumerate() {
            let in_pred = format!("{} IN ({})", lp.group_col_sql, chunk.join(", "));
            let key_pred = if chunk_idx == 0 && has_null_key {
                format!("({in_pred} OR {} IS NULL)", lp.group_col_sql)
            } else {
                format!("({in_pred})")
            };
            let where_clause = match orig_where_opt {
                Some(ow) if !ow.is_empty() => format!("WHERE ({ow}) AND {key_pred}"),
                _ => format!("WHERE {key_pred}"),
            };
            pass2_sqls.push(format!(
                "SELECT {select_list} {from_part} {where_clause} GROUP BY {}",
                lp.group_col_sql
            ));
        }
    }

    let mut hydrated_by_key: HashMap<String, Vec<JsonValue>> =
        HashMap::with_capacity(seen_canon.len());
    let mut total_scanned = 0i64;
    let mut total_pruned = 0i64;
    let per_shard_cap = state.max_fanin_bytes;
    let max_fanin = state.max_fanin_bytes as u64;
    let worker_count = shards.len().clamp(1, MAX_FANOUT_WORKERS);
    let shard_hdrs = build_internal_tdbr_headers(fwd_hdrs);

    for p2_sql in &pass2_sqls {
        let mut req_map = BTreeMap::new();
        req_map.insert("query".into(), JsonValue::String(p2_sql.clone()));
        let body = JsonValue::Object(req_map).to_canonical_string().into_bytes();
        let fanin_bytes = AtomicU64::new(0);
        let next_idx = AtomicUsize::new(0);
        type Pass2ShardItem = (usize, std::result::Result<ShardQueryPayload, (u16, String)>);
        let batches: Vec<Vec<Pass2ShardItem>> = thread::scope(|scope| {
            let handles: Vec<_> = (0..worker_count)
                .map(|_| {
                    let b = &body;
                    let fb = &fanin_bytes;
                    let next_ref = &next_idx;
                    let hdrs_ref = &shard_hdrs;
                    scope.spawn(move || {
                        let mut local = Vec::new();
                        loop {
                            let idx = next_ref.fetch_add(1, Ordering::Relaxed);
                            if idx >= shards.len() {
                                break;
                            }
                            let (_, ref eps) = shards[idx];
                            let res = (|| {
                                let (code, rbody) = send_with_safe_failover_budgeted(
                                    state,
                                    eps,
                                    "POST",
                                    "/api/v1/query",
                                    b,
                                    hdrs_ref,
                                    true,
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
                                            "shard pass-2 late-payload HTTP {code}: {}",
                                            String::from_utf8_lossy(&rbody)
                                        ),
                                    ));
                                }
                                decode_shard_query_response(&rbody, per_shard_cap, None)
                            })();
                            local.push((idx, res));
                        }
                        local
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| vec![(usize::MAX, Err((500, "pass2 worker panicked".into())))])
                })
                .collect()
        });
        let mut flat: Vec<Pass2ShardItem> = batches.into_iter().flatten().collect();
        flat.sort_by_key(|(idx, _)| *idx);
        for (_, res) in flat {
            let p = res?;
            total_scanned += p.segments_scanned;
            total_pruned += p.segments_pruned;
            for r in p.rows.into_json_rows() {
                let key_val = r.first().unwrap_or(&JsonValue::Null);
                let canon = key_val.to_canonical_string();
                let entry = hydrated_by_key
                    .entry(canon)
                    .or_insert_with(|| vec![JsonValue::Null; lp.payload_cols.len()]);
                for (p_idx, (_, _, is_last)) in lp.payload_cols.iter().enumerate() {
                    let val = r.get(p_idx + 1).cloned().unwrap_or(JsonValue::Null);
                    let val_is_null = matches!(val, JsonValue::Null);
                    let val_is_empty_str = matches!(&val, JsonValue::String(s) if s.is_empty());
                    let cur_is_null = matches!(entry[p_idx], JsonValue::Null);
                    let cur_is_empty_str =
                        matches!(&entry[p_idx], JsonValue::String(s) if s.is_empty());
                    if !val_is_null
                        && (cur_is_null
                            || (cur_is_empty_str && !val_is_empty_str)
                            || (*is_last && !val_is_empty_str))
                    {
                        entry[p_idx] = val;
                    }
                }
            }
        }
    }

    // Stitch hydrated payload values into the winning Pass-1 rows
    for row in merged_rows.iter_mut() {
        let canon = row
            .get(lp.group_out_idx)
            .unwrap_or(&JsonValue::Null)
            .to_canonical_string();
        if let Some(vals) = hydrated_by_key.get(&canon) {
            for (p_idx, &(final_col_idx, _, _)) in lp.payload_cols.iter().enumerate() {
                if let Some(slot) = row.get_mut(final_col_idx) {
                    *slot = vals[p_idx].clone();
                }
            }
        }
    }

    Ok((total_scanned, total_pruned))
}

/// Result of validating whether a SQL/ATQL query is accepted by multi-shard Coordinator
/// scatter-gather execution (and which distributed plan path it takes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoordinatorQueryPlanKind {
    SingleShardMetadata,
    SingleShardPinned { shard_key: String },
    HybridSearchScatter { limit: usize },
    ExplainScatter { is_analyze: bool, is_estimate: bool },
    DerivedSubquery,
    ShuffleJoin,
    ShuffleEntity,
    ColocatedTraceGroupByTopK,
    DremelMapReduce { map_sql: String },
    SimpleScatterGather { distinct: bool },
}

/// Validate and classify a SQL/ATQL query through the Coordinator's exact multi-shard admission
/// and Dremel planning logic without requiring live shards (useful for static corpus verification).
pub fn validate_coordinator_multi_shard_sql(
    sql_text: &str,
) -> std::result::Result<CoordinatorQueryPlanKind, String> {
    let stmt = crate::query::parser::parse_query(sql_text)
        .map_err(|e| format!("SQL parse error: {e}"))?;
    let parsed_opt = Some(stmt.clone());
    if is_single_shard_metadata_sql(sql_text, &parsed_opt) {
        return Ok(CoordinatorQueryPlanKind::SingleShardMetadata);
    }
    if let Some(shard_key) = extract_pinned_trace_id_from_stmt(&stmt) {
        return Ok(CoordinatorQueryPlanKind::SingleShardPinned { shard_key });
    }
    match stmt {
        crate::query::ast::Statement::HybridSearch { limit, .. } => {
            Ok(CoordinatorQueryPlanKind::HybridSearchScatter { limit })
        }
        crate::query::ast::Statement::Explain(inner) if is_sql_readonly_statement(&inner) => {
            Ok(CoordinatorQueryPlanKind::ExplainScatter {
                is_analyze: false,
                is_estimate: false,
            })
        }
        crate::query::ast::Statement::ExplainAnalyze(inner) if is_sql_readonly_statement(&inner) => {
            Ok(CoordinatorQueryPlanKind::ExplainScatter {
                is_analyze: true,
                is_estimate: false,
            })
        }
        crate::query::ast::Statement::ExplainEstimate(inner)
            if is_sql_readonly_statement(&inner) =>
        {
            Ok(CoordinatorQueryPlanKind::ExplainScatter {
                is_analyze: false,
                is_estimate: true,
            })
        }
        crate::query::ast::Statement::Stats => {
            Ok(CoordinatorQueryPlanKind::SimpleScatterGather { distinct: false })
        }
        crate::query::ast::Statement::SetOp { .. } => {
            Ok(CoordinatorQueryPlanKind::SimpleScatterGather { distinct: false })
        }
        crate::query::ast::Statement::Select(sel) => {
            if can_exec_derived_subquery(&sel) {
                let inner_sql = extract_derived_subquery_sql(sql_text)
                    .ok_or_else(|| "failed to extract derived-table subquery SQL".to_string())?;
                validate_coordinator_multi_shard_sql(&inner_sql)?;
                return Ok(CoordinatorQueryPlanKind::DerivedSubquery);
            }
            let has_agg_or_gb = !sel.group_by.is_empty()
                || !sel.group_by_exprs.is_empty()
                || sel.projections.iter().any(|p| match p {
                    crate::query::ast::SelectItem::Expr { expr, .. } => expr_contains_any_agg(expr),
                    _ => false,
                });
            let colocated_join = is_trace_colocated_join(&sel)
                && !select_has_any_subquery(&sel)
                && !select_has_unmergeable_cross_shard_ops(&sel)
                && (!has_agg_or_gb || build_dremel_plan(sql_text, &sel).is_some());
            let can_shuffle_join =
                !sel.joins.is_empty() && !colocated_join && !select_has_any_subquery(&sel);
            if can_shuffle_join {
                return Ok(CoordinatorQueryPlanKind::ShuffleJoin);
            }
            let can_shuffle_entity = sel.joins.is_empty()
                && matches!(
                    sel.from,
                    crate::query::ast::TableRef::Users | crate::query::ast::TableRef::Conversations
                )
                && !select_has_any_subquery(&sel);
            if can_shuffle_entity {
                return Ok(CoordinatorQueryPlanKind::ShuffleEntity);
            }
            if select_has_unmergeable_cross_shard_ops(&sel) {
                return Err(
                    "distributed scatter-gather rejects non-associative cross-shard WINDOW/SUBQUERY/CTE/ROLLUP".into(),
                );
            }
            if is_trace_colocated_group_by_topk(&sel) {
                return Ok(CoordinatorQueryPlanKind::ColocatedTraceGroupByTopK);
            }
            if let Some(plan) = build_dremel_plan(sql_text, &sel) {
                crate::query::parser::parse_query(&plan.map_sql)
                    .map_err(|e| format!("Dremel map_sql parse error ({e}): {}", plan.map_sql))?;
                return Ok(CoordinatorQueryPlanKind::DremelMapReduce {
                    map_sql: plan.map_sql,
                });
            }
            Ok(CoordinatorQueryPlanKind::SimpleScatterGather {
                distinct: sel.distinct,
            })
        }
        _ => Err(
            "distributed scatter-gather only allows read-only SELECT, HYBRID SEARCH, EXPLAIN, EXPLAIN ANALYZE, and STATS statements across multiple shards".into(),
        ),
    }
}

fn seed_dremel_acc_cells(
    mut row: Vec<DremelCell>,
    col_kinds: &[DremelAggKind],
    has_cross_col_ref: bool,
) -> Vec<DremelAcc> {
    if row.len() < col_kinds.len() {
        row.resize_with(col_kinds.len(), || DremelCell::Json(JsonValue::Null));
    }
    if !has_cross_col_ref {
        return row
            .into_iter()
            .zip(col_kinds.iter())
            .map(|(cell, &k)| DremelAcc::from_dremel_cell_owned(k, cell))
            .collect();
    }
    // Pass 1: evaluate cross-column accumulators (`ChanVar`, `ArgExtreme`, `PebayCov`) on untouched `&row`.
    let mut prebuilt: Vec<Option<DremelAcc>> = col_kinds
        .iter()
        .enumerate()
        .map(|(ci, &k)| DremelAcc::from_cross_col_slice(k, ci, &row))
        .collect();
    // Pass 2: move remaining cells with zero clones (including pre-decoded `Hll` / `Dd` sketches!).
    row.into_iter()
        .zip(col_kinds.iter())
        .zip(prebuilt.iter_mut())
        .map(|((cell, &k), slot)| {
            slot.take()
                .unwrap_or_else(|| DremelAcc::from_dremel_cell_owned(k, cell))
        })
        .collect()
}

fn merge_row_into_dremel_acc_cells(
    acc: &mut [DremelAcc],
    row: &[DremelCell],
    col_kinds: &[DremelAggKind],
) {
    let cell_json = |idx: usize| -> &JsonValue {
        row.get(idx)
            .and_then(DremelCell::as_json)
            .unwrap_or(&JsonValue::Null)
    };
    for (ci, &k) in col_kinds.iter().enumerate() {
        match k {
            DremelAggKind::GroupKey => continue,
            DremelAggKind::Hll => {
                if let DremelAcc::Hll(ref mut dst) = acc[ci] {
                    match row.get(ci) {
                        Some(DremelCell::Hll(src)) => dst.merge(src),
                        Some(DremelCell::Json(v)) => {
                            if let Some(s) = v.as_str()
                                && let Ok(src) = HllSketch::from_wire_b64(s)
                            {
                                dst.merge(&src);
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }
            DremelAggKind::DdSketch => {
                if let DremelAcc::Dd(ref mut dst) = acc[ci] {
                    match row.get(ci) {
                        Some(DremelCell::Dd(src)) => dst.merge(src),
                        Some(DremelCell::Json(v)) => {
                            if let Some(s) = v.as_str()
                                && let Ok(src) = DdSketch::from_wire_b64(s)
                            {
                                dst.merge(&src);
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }
            DremelAggKind::ExactDistinct => {
                if let DremelAcc::ExactDistinct {
                    ref mut set,
                    ref mut hll,
                } = acc[ci]
                {
                    match row.get(ci) {
                        Some(DremelCell::Hll(src)) => {
                            let sk = hll.get_or_insert_with(|| {
                                let mut fresh = HllSketch::new();
                                for k_s in set.drain() {
                                    fresh.insert_bytes(k_s.as_bytes());
                                }
                                Box::new(fresh)
                            });
                            sk.merge(src);
                        }
                        Some(DremelCell::Json(JsonValue::Array(arr))) => {
                            for item in arr {
                                let key: std::borrow::Cow<'_, str> = match item {
                                    JsonValue::String(s) => std::borrow::Cow::Borrowed(s.as_str()),
                                    JsonValue::Null => continue,
                                    other => std::borrow::Cow::Owned(other.to_canonical_string()),
                                };
                                if let Some(ref mut sk) = *hll {
                                    sk.insert_bytes(key.as_bytes());
                                } else if !set.contains(key.as_ref()) {
                                    set.insert(key.into_owned());
                                    if set.len() > DREMEL_EXACT_DISTINCT_CAP {
                                        let mut sk = HllSketch::new();
                                        for k_s in set.drain() {
                                            sk.insert_bytes(k_s.as_bytes());
                                        }
                                        *hll = Some(Box::new(sk));
                                    }
                                }
                            }
                        }
                        Some(DremelCell::Json(JsonValue::String(s))) => {
                            if let Ok(src) = HllSketch::from_wire_b64(s) {
                                let sk = hll.get_or_insert_with(|| {
                                    let mut fresh = HllSketch::new();
                                    for k_s in set.drain() {
                                        fresh.insert_bytes(k_s.as_bytes());
                                    }
                                    Box::new(fresh)
                                });
                                sk.merge(&src);
                            }
                        }
                        _ => {}
                    }
                }
                continue;
            }
            _ => {}
        }

        let incoming = cell_json(ci);
        match k {
            DremelAggKind::GroupKey
            | DremelAggKind::Hll
            | DremelAggKind::DdSketch
            | DremelAggKind::ExactDistinct => {}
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
                    acc[ci] = DremelAcc::Cell(incoming.clone());
                } else if let (JsonValue::Int(a), JsonValue::Int(b)) =
                    (acc[ci].as_cell(), incoming)
                {
                    acc[ci] = DremelAcc::Cell(JsonValue::Int(a.saturating_add(*b)));
                } else {
                    let a = acc[ci].as_cell().as_f64().unwrap_or(0.0);
                    let b = incoming.as_f64().unwrap_or(0.0);
                    acc[ci] = DremelAcc::Cell(JsonValue::Float(a + b));
                }
            }
            DremelAggKind::Min => {
                if matches!(acc[ci].as_cell(), JsonValue::Null) {
                    if !matches!(incoming, JsonValue::Null) {
                        acc[ci] = DremelAcc::Cell(incoming.clone());
                    }
                } else if !matches!(incoming, JsonValue::Null) {
                    match (acc[ci].as_cell(), incoming) {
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
                    if !matches!(incoming, JsonValue::Null) {
                        acc[ci] = DremelAcc::Cell(incoming.clone());
                    }
                } else if !matches!(incoming, JsonValue::Null) {
                    match (acc[ci].as_cell(), incoming) {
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
            DremelAggKind::AnyVal => {
                if matches!(acc[ci].as_cell(), JsonValue::Null)
                    && !matches!(incoming, JsonValue::Null)
                {
                    acc[ci] = DremelAcc::Cell(incoming.clone());
                }
            }
            DremelAggKind::AnyLastVal => {
                if !matches!(incoming, JsonValue::Null) {
                    acc[ci] = DremelAcc::Cell(incoming.clone());
                }
            }
            DremelAggKind::WeightedPairs => {
                if let (DremelAcc::WeightedPairs(dst), JsonValue::Array(pairs)) =
                    (&mut acc[ci], incoming)
                {
                    for p in pairs {
                        if let JsonValue::Array(ab) = p
                            && ab.len() >= 2
                            && let (Some(val), Some(w)) = (ab[0].as_f64(), ab[1].as_f64())
                            && val.is_finite()
                            && w.is_finite()
                            && w > 0.0
                        {
                            let key = if val == 0.0 {
                                0.0f64.to_bits()
                            } else {
                                val.to_bits()
                            };
                            dst.entry(key)
                                .and_modify(|e| e.1 += w)
                                .or_insert((val, w));
                        }
                    }
                }
            }
            DremelAggKind::ChanVar { cnt_idx, sum_idx } => {
                let nb = cell_json(cnt_idx).as_i64().unwrap_or(0).max(0) as u64;
                if nb > 0
                    && let DremelAcc::ChanVar {
                        ref mut n,
                        ref mut mean,
                        ref mut m2,
                    } = acc[ci]
                {
                    let sb = cell_json(sum_idx).as_f64().unwrap_or(0.0);
                    let vb = incoming.as_f64().unwrap_or(0.0).max(0.0);
                    let nbf = nb as f64;
                    let mb = sb / nbf;
                    let m2b = vb * nbf;
                    if *n == 0 {
                        *n = nb;
                        *mean = mb;
                        *m2 = m2b;
                    } else {
                        let naf = *n as f64;
                        let ntf = naf + nbf;
                        let delta = mb - *mean;
                        *mean += delta * (nbf / ntf);
                        *m2 += m2b + delta * delta * (naf * nbf / ntf);
                        *n = n.saturating_add(nb);
                    }
                }
            }
            DremelAggKind::ArgExtreme { ord_idx, want_max } => {
                let cand_ord = cell_json(ord_idx);
                if !matches!(cand_ord, JsonValue::Null)
                    && let DremelAcc::ArgExtreme {
                        ref mut val,
                        ref mut ord,
                    } = acc[ci]
                {
                    let take = match ord {
                        None => true,
                        Some(best_ord) => {
                            let cmp = cell_sort_cmp(cand_ord, best_ord);
                            if want_max {
                                match cmp {
                                    std::cmp::Ordering::Greater => true,
                                    std::cmp::Ordering::Equal => match (&*val, incoming) {
                                        (JsonValue::Null, JsonValue::Null) => false,
                                        (JsonValue::Null, _) => true,
                                        (_, JsonValue::Null) => false,
                                        _ => {
                                            cell_sort_cmp(incoming, val)
                                                == std::cmp::Ordering::Greater
                                        }
                                    },
                                    std::cmp::Ordering::Less => false,
                                }
                            } else {
                                match cmp {
                                    std::cmp::Ordering::Less => true,
                                    std::cmp::Ordering::Equal => match (&*val, incoming) {
                                        (JsonValue::Null, JsonValue::Null) => false,
                                        (JsonValue::Null, _) => true,
                                        (_, JsonValue::Null) => false,
                                        _ => {
                                            cell_sort_cmp(incoming, val)
                                                == std::cmp::Ordering::Less
                                        }
                                    },
                                    std::cmp::Ordering::Greater => false,
                                }
                            }
                        }
                    };
                    if take {
                        *ord = Some(cand_ord.clone());
                        *val = incoming.clone();
                    }
                }
            }
            DremelAggKind::ArrayConcat { limit } => {
                let cap = limit
                    .unwrap_or(DREMEL_MAX_ARRAY_ELEMS)
                    .min(DREMEL_MAX_ARRAY_ELEMS);
                if let (DremelAcc::Array(dst), JsonValue::Array(src)) = (&mut acc[ci], incoming) {
                    for item in src {
                        if dst.len() >= cap {
                            break;
                        }
                        if !matches!(item, JsonValue::Null) {
                            dst.push(item.clone());
                        }
                    }
                }
            }
            DremelAggKind::ArraySorted { limit } => {
                let cap = limit
                    .unwrap_or(DREMEL_MAX_ARRAY_ELEMS)
                    .min(DREMEL_MAX_ARRAY_ELEMS);
                if let (DremelAcc::Array(dst), JsonValue::Array(src)) = (&mut acc[ci], incoming) {
                    for item in src {
                        if !matches!(item, JsonValue::Null) {
                            dst.push(item.clone());
                        }
                    }
                    dst.sort_by(cell_sort_cmp);
                    if dst.len() > cap {
                        dst.truncate(cap);
                    }
                }
            }
            DremelAggKind::ForEach(op) => {
                if let (DremelAcc::ForEachCells(cells), JsonValue::Array(src)) =
                    (&mut acc[ci], incoming)
                {
                    if src.len() > cells.len() {
                        cells.resize(src.len(), JsonValue::Null);
                    }
                    for (pos, item) in src.iter().enumerate() {
                        if matches!(item, JsonValue::Null) {
                            continue;
                        }
                        match op {
                            ForEachOp::Min => {
                                if matches!(cells[pos], JsonValue::Null)
                                    || cell_sort_cmp(item, &cells[pos])
                                        == std::cmp::Ordering::Less
                                {
                                    cells[pos] = item.clone();
                                }
                            }
                            ForEachOp::Max => {
                                if matches!(cells[pos], JsonValue::Null)
                                    || cell_sort_cmp(item, &cells[pos])
                                        == std::cmp::Ordering::Greater
                                {
                                    cells[pos] = item.clone();
                                }
                            }
                            ForEachOp::Count => {
                                let a = cells[pos].as_i64().unwrap_or(0);
                                let b = item.as_i64().unwrap_or(0);
                                cells[pos] = JsonValue::Int(a + b);
                            }
                            ForEachOp::Sum => {
                                if matches!(cells[pos], JsonValue::Null) {
                                    cells[pos] = item.clone();
                                } else if let (Some(a), Some(b)) =
                                    (cells[pos].as_f64(), item.as_f64())
                                {
                                    cells[pos] = JsonValue::Float(a + b);
                                }
                            }
                            ForEachOp::Sorted { limit } => {
                                let cap = limit
                                    .unwrap_or(DREMEL_MAX_ARRAY_ELEMS)
                                    .min(DREMEL_MAX_ARRAY_ELEMS);
                                let mut cur = match std::mem::replace(
                                    &mut cells[pos],
                                    JsonValue::Null,
                                ) {
                                    JsonValue::Array(a) => a,
                                    _ => Vec::new(),
                                };
                                if let JsonValue::Array(more) = item {
                                    cur.extend(
                                        more.iter()
                                            .filter(|v| !matches!(v, JsonValue::Null))
                                            .cloned(),
                                    );
                                }
                                cur.sort_by(cell_sort_cmp);
                                if cur.len() > cap {
                                    cur.truncate(cap);
                                }
                                cells[pos] = JsonValue::Array(cur);
                            }
                        }
                    }
                }
            }
            DremelAggKind::ArrayUniq { limit } => {
                let cap = limit
                    .unwrap_or(DREMEL_MAX_ARRAY_ELEMS)
                    .min(DREMEL_MAX_ARRAY_ELEMS);
                if let (DremelAcc::ArrayUniq { vals, seen }, JsonValue::Array(src)) =
                    (&mut acc[ci], incoming)
                {
                    for item in src {
                        if vals.len() >= cap {
                            break;
                        }
                        if matches!(item, JsonValue::Null) {
                            continue;
                        }
                        if seen.insert(item.to_canonical_string()) {
                            vals.push(item.clone());
                        }
                    }
                }
            }
            DremelAggKind::FreqMap => {
                if let (DremelAcc::FreqMap(dst), JsonValue::Object(src)) =
                    (&mut acc[ci], incoming)
                {
                    for (k, v) in src {
                        if let Some(c) = v.as_i64()
                            && c > 0
                        {
                            if let Some(cur) = dst.get_mut(k.as_str()) {
                                *cur = cur.saturating_add(c as u64);
                            } else if dst.len() < DREMEL_MAX_ARRAY_ELEMS {
                                dst.insert(k.clone(), c as u64);
                            }
                        }
                    }
                }
            }
            DremelAggKind::PebayCov {
                n_idx,
                sx_idx,
                sy_idx,
                vx_idx,
                vy_idx,
            } => {
                let nb = cell_json(n_idx).as_i64().unwrap_or(0).max(0) as u64;
                if nb > 0
                    && let DremelAcc::PebayCov {
                        ref mut n,
                        ref mut mean_x,
                        ref mut mean_y,
                        ref mut m2_x,
                        ref mut m2_y,
                        ref mut c_xy,
                    } = acc[ci]
                {
                    let nbf = nb as f64;
                    let sxb = cell_json(sx_idx).as_f64().unwrap_or(0.0);
                    let syb = cell_json(sy_idx).as_f64().unwrap_or(0.0);
                    let vxb = cell_json(vx_idx).as_f64().unwrap_or(0.0).max(0.0);
                    let vyb = cell_json(vy_idx).as_f64().unwrap_or(0.0).max(0.0);
                    let covb = incoming.as_f64().unwrap_or(0.0);
                    let mxb = sxb / nbf;
                    let myb = syb / nbf;
                    let m2xb = vxb * nbf;
                    let m2yb = vyb * nbf;
                    let cxyb = covb * nbf;
                    if *n == 0 {
                        *n = nb;
                        *mean_x = mxb;
                        *mean_y = myb;
                        *m2_x = m2xb;
                        *m2_y = m2yb;
                        *c_xy = cxyb;
                    } else {
                        let naf = *n as f64;
                        let ntf = naf + nbf;
                        let dx = mxb - *mean_x;
                        let dy = myb - *mean_y;
                        let w = (naf * nbf) / ntf;
                        *mean_x += dx * (nbf / ntf);
                        *mean_y += dy * (nbf / ntf);
                        *m2_x += m2xb + dx * dx * w;
                        *m2_y += m2yb + dy * dy * w;
                        *c_xy += cxyb + dx * dy * w;
                        *n = n.saturating_add(nb);
                    }
                }
            }
        }
    }
}

#[inline(always)]
fn mix_u64_partition(mut x: u64) -> usize {
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^= x >> 31;
    x as usize
}

fn dremel_partition_count(total_rows: usize, has_heavy_sketch: bool) -> usize {
    if total_rows < 2_048 && !(has_heavy_sketch && total_rows >= 128) {
        return 1;
    }
    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    if avail >= 8 && (total_rows >= 4_096 || (has_heavy_sketch && total_rows >= 256)) {
        8
    } else if avail >= 4 {
        4
    } else if avail >= 2 {
        2
    } else {
        1
    }
}

fn reduce_single_key_chunks(
    chunks: Vec<Vec<Vec<DremelCell>>>,
    gci: usize,
    col_kinds: &[DremelAggKind],
    has_cross_col_ref: bool,
) -> Vec<Vec<DremelAcc>> {
    use crate::query::executor::{FastBuildHasher, FastHashMap};
    let total_rows: usize = chunks.iter().map(Vec::len).sum();
    if total_rows == 0 {
        return Vec::new();
    }
    let est_cap = (total_rows / 4).clamp(16, 16_384);
    let mut str_groups: FastHashMap<String, Vec<DremelAcc>> =
        HashMap::with_hasher(FastBuildHasher::new());
    let mut int_groups: FastHashMap<i64, Vec<DremelAcc>> =
        HashMap::with_hasher(FastBuildHasher::new());
    let mut other_groups: FastHashMap<String, Vec<DremelAcc>> =
        HashMap::with_hasher(FastBuildHasher::new());
    if let Some(first_row) = chunks.iter().find_map(|c| c.first()) {
        match first_row
            .get(gci)
            .and_then(DremelCell::as_json)
            .unwrap_or(&JsonValue::Null)
        {
            JsonValue::String(_) => str_groups.reserve(est_cap),
            JsonValue::Int(_) => int_groups.reserve(est_cap),
            _ => other_groups.reserve(est_cap),
        }
    }
    for rows in chunks {
        for row in rows {
            match row
                .get(gci)
                .and_then(DremelCell::as_json)
                .unwrap_or(&JsonValue::Null)
            {
                JsonValue::String(s) => {
                    if let Some(acc) = str_groups.get_mut(s.as_str()) {
                        merge_row_into_dremel_acc_cells(acc, &row, col_kinds);
                    } else {
                        let key = s.clone();
                        let seed = seed_dremel_acc_cells(row, col_kinds, has_cross_col_ref);
                        str_groups.insert(key, seed);
                    }
                }
                JsonValue::Int(k) => {
                    let k = *k;
                    if let Some(acc) = int_groups.get_mut(&k) {
                        merge_row_into_dremel_acc_cells(acc, &row, col_kinds);
                    } else {
                        let seed = seed_dremel_acc_cells(row, col_kinds, has_cross_col_ref);
                        int_groups.insert(k, seed);
                    }
                }
                other => {
                    let key = other.to_canonical_string();
                    if let Some(acc) = other_groups.get_mut(key.as_str()) {
                        merge_row_into_dremel_acc_cells(acc, &row, col_kinds);
                    } else {
                        let seed = seed_dremel_acc_cells(row, col_kinds, has_cross_col_ref);
                        other_groups.insert(key, seed);
                    }
                }
            }
        }
    }
    let mut out = Vec::with_capacity(str_groups.len() + int_groups.len() + other_groups.len());
    out.extend(str_groups.into_values());
    out.extend(int_groups.into_values());
    out.extend(other_groups.into_values());
    out
}

fn reduce_single_key_partition(
    rows: Vec<Vec<DremelCell>>,
    gci: usize,
    col_kinds: &[DremelAggKind],
    has_cross_col_ref: bool,
) -> Vec<Vec<DremelAcc>> {
    if rows.is_empty() {
        return Vec::new();
    }
    reduce_single_key_chunks(vec![rows], gci, col_kinds, has_cross_col_ref)
}

/// Zero-copy transpose of `S` shards × `P` pre-partitioned buckets into `P` partition chunk lists
/// (`S * P` pointer moves = `< 1 µs`, ZERO flat 32K-row copy and ZERO single-threaded hash loop!).
fn transpose_shard_prepartitioned_chunks(
    payloads: Vec<ShardQueryPayload>,
    pp: ShardPrePartitionCfg,
) -> Vec<Vec<Vec<Vec<DremelCell>>>> {
    let part_mask = pp.num_parts - 1;
    let mut part_chunks: Vec<Vec<Vec<Vec<DremelCell>>>> = (0..pp.num_parts)
        .map(|_| Vec::with_capacity(payloads.len()))
        .collect();
    for p in payloads {
        match p.rows {
            ShardRows::PartitionedDremel(buckets) if buckets.len() == pp.num_parts => {
                for (pi, b) in buckets.into_iter().enumerate() {
                    if !b.is_empty() {
                        part_chunks[pi].push(b);
                    }
                }
            }
            other => {
                let dremel_rows = other.into_dremel_rows();
                if dremel_rows.is_empty() {
                    continue;
                }
                let mut local: Vec<Vec<Vec<DremelCell>>> =
                    (0..pp.num_parts).map(|_| Vec::new()).collect();
                for row in dremel_rows {
                    let b = single_key_partition_bucket(row.get(pp.gci), &pp.part_bh, part_mask);
                    local[b].push(row);
                }
                for (pi, b) in local.into_iter().enumerate() {
                    if !b.is_empty() {
                        part_chunks[pi].push(b);
                    }
                }
            }
        }
    }
    part_chunks
}

/// Parallel merge + finalize directly over shard-thread pre-partitioned single-key chunks (`C4`/`C8`).
fn reduce_and_finalize_prepartitioned_dremel_plan(
    part_chunks: Vec<Vec<Vec<Vec<DremelCell>>>>,
    total_rows: usize,
    gci: usize,
    plan: &DremelPlan,
) -> Vec<Vec<JsonValue>> {
    let col_kinds = &plan.map_kinds;
    if total_rows == 0 {
        if !plan.has_group_by {
            let zero_acc: Vec<DremelAcc> = col_kinds
                .iter()
                .map(|&k| DremelAcc::zero_for_kind(k))
                .collect();
            return finalize_dremel_groups(vec![zero_acc], plan);
        }
        return Vec::new();
    }
    let has_heavy_sketch = col_kinds.iter().any(|k| {
        matches!(
            k,
            DremelAggKind::Hll | DremelAggKind::DdSketch | DremelAggKind::ExactDistinct
        )
    });
    if dremel_partition_count(total_rows, has_heavy_sketch) <= 1 {
        let mut out = Vec::new();
        for chunks in part_chunks {
            if chunks.is_empty() {
                continue;
            }
            let local_groups = reduce_single_key_chunks(chunks, gci, col_kinds, false);
            out.extend(finalize_dremel_groups(local_groups, plan));
        }
        return out;
    }
    let part_outputs: Vec<Vec<Vec<JsonValue>>> = thread::scope(|scope| {
        let handles: Vec<_> = part_chunks
            .into_iter()
            .filter(|c| !c.is_empty())
            .map(|chunks| {
                scope.spawn(move || {
                    let local_groups = reduce_single_key_chunks(chunks, gci, col_kinds, false);
                    finalize_dremel_groups(local_groups, plan)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let total_out: usize = part_outputs.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total_out);
    for p in part_outputs {
        out.extend(p);
    }
    out
}

/// Parallel merge + JSON cell conversion directly over shard-thread pre-partitioned single-key
/// chunks for simple associative aggregations (`C7` `GROUP BY end_user_id` `COUNT`/`SUM`/`MAX`!).
fn reduce_prepartitioned_simple_agg(
    part_chunks: Vec<Vec<Vec<Vec<DremelCell>>>>,
    total_rows: usize,
    gci: usize,
    col_kinds: &[DremelAggKind],
) -> Vec<Vec<JsonValue>> {
    if total_rows == 0 {
        return Vec::new();
    }
    if dremel_partition_count(total_rows, false) <= 1 {
        let mut out = Vec::new();
        for chunks in part_chunks {
            if chunks.is_empty() {
                continue;
            }
            let local_groups = reduce_single_key_chunks(chunks, gci, col_kinds, false);
            out.extend(
                local_groups
                    .into_iter()
                    .map(|accs| accs.into_iter().map(|a| a.into_json()).collect()),
            );
        }
        return out;
    }
    let part_outputs: Vec<Vec<Vec<JsonValue>>> = thread::scope(|scope| {
        let handles: Vec<_> = part_chunks
            .into_iter()
            .filter(|c| !c.is_empty())
            .map(|chunks| {
                scope.spawn(move || {
                    let local_groups = reduce_single_key_chunks(chunks, gci, col_kinds, false);
                    local_groups
                        .into_iter()
                        .map(|accs| accs.into_iter().map(|a| a.into_json()).collect())
                        .collect()
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let total_out: usize = part_outputs.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total_out);
    for p in part_outputs {
        out.extend(p);
    }
    out
}

/// Resolve `SELECT ... ORDER BY` clauses to `(column_idx, desc)` pairs matching ordinals,
/// hidden order aliases, column names/aliases, and projected expression SQL.
fn resolve_select_order_by_specs(
    sel: &crate::query::ast::SelectStmt,
    columns: &[String],
    hidden_order_aliases: &[(usize, String)],
) -> Vec<(usize, bool)> {
    let proj_expr_sqls: Vec<Option<String>> = sel
        .projections
        .iter()
        .map(|p| match p {
            crate::query::ast::SelectItem::Expr { expr, .. } => {
                format_expr_sql(expr).map(|s| s.to_ascii_lowercase())
            }
            _ => None,
        })
        .collect();
    sel.order_by
        .iter()
        .enumerate()
        .filter_map(|(ob_idx, ob)| {
            if let Some(crate::query::ast::Expr::Literal(crate::query::ast::Literal::Int(ord))) =
                &ob.expr
                && *ord >= 1
            {
                let idx = (*ord - 1) as usize;
                if idx < columns.len() {
                    return Some((idx, ob.desc));
                }
            }
            if let Some((_, alias)) = hidden_order_aliases.iter().find(|(i, _)| *i == ob_idx)
                && let Some(idx) = columns.iter().position(|c| c == alias)
            {
                return Some((idx, ob.desc));
            }
            if let Some(idx) = columns
                .iter()
                .position(|c| c.eq_ignore_ascii_case(&ob.column))
            {
                return Some((idx, ob.desc));
            }
            if let Some(ob_sql) = ob
                .expr
                .as_ref()
                .and_then(format_expr_sql)
                .map(|s| s.to_ascii_lowercase())
                && let Some(idx) = proj_expr_sqls
                    .iter()
                    .position(|pe| pe.as_deref() == Some(ob_sql.as_str()))
                && idx < columns.len()
            {
                return Some((idx, ob.desc));
            }
            None
        })
        .collect()
}

// ── Zero-Copy Direct-from-TDBR Streaming Coordinator Reducer (R5) ───────────────────────────────
// Streams directly over shard `RawTdbrFrame` byte buffers across 4 threads (matching
// `MALLOC_ARENA_MAX=4`) using flat columnar arenas (`FastHashMap<&str|i64, u32>`, `Vec<&str|i64>`,
// `Vec<InlineScalarAcc>`, `Vec<HllSketch>`) + `HllSketch::merge_wire_b64_with_scratch` +
// per-partition Top-K BEFORE `JsonValue::String` materialization!

#[derive(Clone, Copy)]
enum RawCellRef<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(&'a str),
}

#[derive(Debug)]
enum RawTdbrErr {
    Malformed(String),
    Unsupported,
}

#[derive(Clone, Copy)]
enum InlineScalarAcc<'a> {
    Empty,
    Int(i64),
    Float(f64),
    Bool(bool),
    Str(&'a str),
}

impl<'a> InlineScalarAcc<'a> {
    #[inline]
    fn merge_cell(
        &mut self,
        kind: DremelAggKind,
        cell: RawCellRef<'a>,
    ) -> std::result::Result<(), RawTdbrErr> {
        if matches!(cell, RawCellRef::Null) {
            return Ok(());
        }
        match kind {
            DremelAggKind::Count => match (*self, cell) {
                (InlineScalarAcc::Empty, RawCellRef::Int(b)) => {
                    *self = InlineScalarAcc::Int(b);
                    Ok(())
                }
                (InlineScalarAcc::Int(a), RawCellRef::Int(b)) => {
                    *self = InlineScalarAcc::Int(a + b);
                    Ok(())
                }
                _ => Err(RawTdbrErr::Unsupported),
            },
            DremelAggKind::Sum => match (*self, cell) {
                (InlineScalarAcc::Empty, RawCellRef::Int(b)) => {
                    *self = InlineScalarAcc::Int(b);
                    Ok(())
                }
                (InlineScalarAcc::Empty, RawCellRef::Float(b)) => {
                    *self = InlineScalarAcc::Float(b);
                    Ok(())
                }
                (InlineScalarAcc::Int(a), RawCellRef::Int(b)) => {
                    *self = InlineScalarAcc::Int(a.saturating_add(b));
                    Ok(())
                }
                (InlineScalarAcc::Int(a), RawCellRef::Float(b)) => {
                    *self = InlineScalarAcc::Float((a as f64) + b);
                    Ok(())
                }
                (InlineScalarAcc::Float(a), RawCellRef::Int(b)) => {
                    *self = InlineScalarAcc::Float(a + (b as f64));
                    Ok(())
                }
                (InlineScalarAcc::Float(a), RawCellRef::Float(b)) => {
                    *self = InlineScalarAcc::Float(a + b);
                    Ok(())
                }
                _ => Err(RawTdbrErr::Unsupported),
            },
            DremelAggKind::Min => match (*self, cell) {
                (InlineScalarAcc::Empty, RawCellRef::Int(b)) => {
                    *self = InlineScalarAcc::Int(b);
                    Ok(())
                }
                (InlineScalarAcc::Empty, RawCellRef::Float(b)) => {
                    *self = InlineScalarAcc::Float(b);
                    Ok(())
                }
                (InlineScalarAcc::Empty, RawCellRef::Bool(b)) => {
                    *self = InlineScalarAcc::Bool(b);
                    Ok(())
                }
                (InlineScalarAcc::Empty, RawCellRef::Str(b)) => {
                    *self = InlineScalarAcc::Str(b);
                    Ok(())
                }
                (InlineScalarAcc::Int(a), RawCellRef::Int(b)) => {
                    *self = InlineScalarAcc::Int(a.min(b));
                    Ok(())
                }
                (InlineScalarAcc::Float(a), RawCellRef::Float(b)) => {
                    *self = InlineScalarAcc::Float(a.min(b));
                    Ok(())
                }
                (InlineScalarAcc::Int(a), RawCellRef::Float(b)) => {
                    *self = InlineScalarAcc::Float((a as f64).min(b));
                    Ok(())
                }
                (InlineScalarAcc::Float(a), RawCellRef::Int(b)) => {
                    *self = InlineScalarAcc::Float(a.min(b as f64));
                    Ok(())
                }
                (InlineScalarAcc::Str(a), RawCellRef::Str(b)) => {
                    if b < a {
                        *self = InlineScalarAcc::Str(b);
                    }
                    Ok(())
                }
                (InlineScalarAcc::Bool(a), RawCellRef::Bool(b)) => {
                    *self = InlineScalarAcc::Bool(a && b);
                    Ok(())
                }
                _ => Err(RawTdbrErr::Unsupported),
            },
            DremelAggKind::Max => match (*self, cell) {
                (InlineScalarAcc::Empty, RawCellRef::Int(b)) => {
                    *self = InlineScalarAcc::Int(b);
                    Ok(())
                }
                (InlineScalarAcc::Empty, RawCellRef::Float(b)) => {
                    *self = InlineScalarAcc::Float(b);
                    Ok(())
                }
                (InlineScalarAcc::Empty, RawCellRef::Bool(b)) => {
                    *self = InlineScalarAcc::Bool(b);
                    Ok(())
                }
                (InlineScalarAcc::Empty, RawCellRef::Str(b)) => {
                    *self = InlineScalarAcc::Str(b);
                    Ok(())
                }
                (InlineScalarAcc::Int(a), RawCellRef::Int(b)) => {
                    *self = InlineScalarAcc::Int(a.max(b));
                    Ok(())
                }
                (InlineScalarAcc::Float(a), RawCellRef::Float(b)) => {
                    *self = InlineScalarAcc::Float(a.max(b));
                    Ok(())
                }
                (InlineScalarAcc::Int(a), RawCellRef::Float(b)) => {
                    *self = InlineScalarAcc::Float((a as f64).max(b));
                    Ok(())
                }
                (InlineScalarAcc::Float(a), RawCellRef::Int(b)) => {
                    *self = InlineScalarAcc::Float(a.max(b as f64));
                    Ok(())
                }
                (InlineScalarAcc::Str(a), RawCellRef::Str(b)) => {
                    if b > a {
                        *self = InlineScalarAcc::Str(b);
                    }
                    Ok(())
                }
                (InlineScalarAcc::Bool(a), RawCellRef::Bool(b)) => {
                    *self = InlineScalarAcc::Bool(a || b);
                    Ok(())
                }
                _ => Err(RawTdbrErr::Unsupported),
            },
            _ => Err(RawTdbrErr::Unsupported),
        }
    }

    #[inline]
    fn as_i64(self) -> Option<i64> {
        match self {
            InlineScalarAcc::Int(v) => Some(v),
            InlineScalarAcc::Float(f)
                if f.fract() == 0.0 && f >= i64::MIN as f64 && f <= i64::MAX as f64 =>
            {
                Some(f as i64)
            }
            _ => None,
        }
    }

    #[inline]
    fn as_f64(self) -> Option<f64> {
        match self {
            InlineScalarAcc::Float(f) => Some(f),
            InlineScalarAcc::Int(i) => Some(i as f64),
            _ => None,
        }
    }

    #[inline]
    fn to_json(self) -> JsonValue {
        match self {
            InlineScalarAcc::Empty => JsonValue::Null,
            InlineScalarAcc::Int(v) => JsonValue::Int(v),
            InlineScalarAcc::Float(v) => JsonValue::Float(v),
            InlineScalarAcc::Bool(v) => JsonValue::Bool(v),
            InlineScalarAcc::Str(s) => JsonValue::String(s.to_string()),
        }
    }

    #[inline]
    fn as_sort_val(self) -> InlineSortVal<'a> {
        match self {
            InlineScalarAcc::Empty => InlineSortVal::Null,
            InlineScalarAcc::Int(v) => InlineSortVal::Int(v),
            InlineScalarAcc::Float(v) => InlineSortVal::Float(v),
            InlineScalarAcc::Bool(v) => InlineSortVal::Bool(v),
            InlineScalarAcc::Str(s) => InlineSortVal::Str(s),
        }
    }
}

#[derive(Clone, Copy)]
enum InlineSortVal<'a> {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(&'a str),
}

#[inline]
fn inline_sort_cmp(a: InlineSortVal<'_>, b: InlineSortVal<'_>) -> std::cmp::Ordering {
    match (a, b) {
        (InlineSortVal::Null, InlineSortVal::Null) => std::cmp::Ordering::Equal,
        (InlineSortVal::Null, _) => std::cmp::Ordering::Less,
        (_, InlineSortVal::Null) => std::cmp::Ordering::Greater,
        (InlineSortVal::Int(x), InlineSortVal::Int(y)) => x.cmp(&y),
        (InlineSortVal::Str(x), InlineSortVal::Str(y)) => x.cmp(y),
        (InlineSortVal::Bool(x), InlineSortVal::Bool(y)) => x.cmp(&y),
        (InlineSortVal::Float(x), InlineSortVal::Float(y)) => {
            if x == y {
                std::cmp::Ordering::Equal
            } else {
                x.total_cmp(&y)
            }
        }
        (InlineSortVal::Int(x), InlineSortVal::Float(y)) => {
            let xf = x as f64;
            if xf == y {
                std::cmp::Ordering::Equal
            } else {
                xf.total_cmp(&y)
            }
        }
        (InlineSortVal::Float(x), InlineSortVal::Int(y)) => {
            let yf = y as f64;
            if x == yf {
                std::cmp::Ordering::Equal
            } else {
                x.total_cmp(&yf)
            }
        }
        _ => a
            .to_canonical_fallback()
            .cmp(&b.to_canonical_fallback()),
    }
}

impl InlineSortVal<'_> {
    fn to_canonical_fallback(self) -> String {
        match self {
            InlineSortVal::Null => "null".into(),
            InlineSortVal::Bool(b) => JsonValue::Bool(b).to_canonical_string(),
            InlineSortVal::Int(v) => JsonValue::Int(v).to_canonical_string(),
            InlineSortVal::Float(v) => JsonValue::Float(v).to_canonical_string(),
            InlineSortVal::Str(s) => JsonValue::String(s.to_string()).to_canonical_string(),
        }
    }
}

#[inline]
fn tdbr_skip_cell(bytes: &[u8], pos: &mut usize) -> std::result::Result<(), RawTdbrErr> {
    let tag = tdbr_read_u8(bytes, pos).map_err(RawTdbrErr::Malformed)?;
    match tag {
        TDBR_TAG_NULL => Ok(()),
        TDBR_TAG_BOOL => {
            let b = tdbr_read_u8(bytes, pos).map_err(RawTdbrErr::Malformed)?;
            if b > 1 {
                return Err(RawTdbrErr::Malformed(format!("TDBR invalid bool byte: {b}")));
            }
            Ok(())
        }
        TDBR_TAG_INT | TDBR_TAG_FLOAT => {
            let next = pos
                .checked_add(8)
                .ok_or_else(|| RawTdbrErr::Malformed("TDBR offset overflow".into()))?;
            if next > bytes.len() {
                return Err(RawTdbrErr::Malformed("TDBR truncated 8-byte scalar".into()));
            }
            *pos = next;
            Ok(())
        }
        TDBR_TAG_STR | TDBR_TAG_JSON => {
            let len = tdbr_read_u32(bytes, pos).map_err(RawTdbrErr::Malformed)? as usize;
            if len > TDBR_MAX_CELL_BYTES {
                return Err(RawTdbrErr::Malformed(format!(
                    "TDBR string len {len} exceeds limit {TDBR_MAX_CELL_BYTES}"
                )));
            }
            let next = pos
                .checked_add(len)
                .ok_or_else(|| RawTdbrErr::Malformed("TDBR string offset overflow".into()))?;
            if next > bytes.len() {
                return Err(RawTdbrErr::Malformed("TDBR truncated string payload".into()));
            }
            *pos = next;
            Ok(())
        }
        other => Err(RawTdbrErr::Malformed(format!(
            "TDBR unknown cell tag: {other}"
        ))),
    }
}

#[inline]
fn tdbr_read_raw_cell<'a>(
    bytes: &'a [u8],
    pos: &mut usize,
) -> std::result::Result<RawCellRef<'a>, RawTdbrErr> {
    let tag = tdbr_read_u8(bytes, pos).map_err(RawTdbrErr::Malformed)?;
    match tag {
        TDBR_TAG_NULL => Ok(RawCellRef::Null),
        TDBR_TAG_BOOL => match tdbr_read_u8(bytes, pos).map_err(RawTdbrErr::Malformed)? {
            0 => Ok(RawCellRef::Bool(false)),
            1 => Ok(RawCellRef::Bool(true)),
            other => Err(RawTdbrErr::Malformed(format!(
                "TDBR invalid bool byte: {other}"
            ))),
        },
        TDBR_TAG_INT => Ok(RawCellRef::Int(
            tdbr_read_i64(bytes, pos).map_err(RawTdbrErr::Malformed)?,
        )),
        TDBR_TAG_FLOAT => Ok(RawCellRef::Float(
            tdbr_read_f64(bytes, pos).map_err(RawTdbrErr::Malformed)?,
        )),
        TDBR_TAG_STR => Ok(RawCellRef::Str(
            tdbr_read_str(bytes, pos, TDBR_MAX_CELL_BYTES).map_err(RawTdbrErr::Malformed)?,
        )),
        TDBR_TAG_JSON => {
            let _ = tdbr_read_str(bytes, pos, TDBR_MAX_CELL_BYTES).map_err(RawTdbrErr::Malformed)?;
            Err(RawTdbrErr::Unsupported)
        }
        other => Err(RawTdbrErr::Malformed(format!(
            "TDBR unknown cell tag: {other}"
        ))),
    }
}

#[derive(Clone, Copy)]
enum InlineFinalMode<'a> {
    SimpleAgg,
    DremelPlan(&'a DremelPlan),
}

enum InlineKeys<'a> {
    Str(Vec<&'a str>),
    Int(Vec<i64>),
}

impl<'a> InlineKeys<'a> {
    #[inline]
    fn len(&self) -> usize {
        match self {
            InlineKeys::Str(v) => v.len(),
            InlineKeys::Int(v) => v.len(),
        }
    }

    #[inline]
    fn sort_val(&self, gid: usize) -> InlineSortVal<'a> {
        match self {
            InlineKeys::Str(v) => InlineSortVal::Str(v[gid]),
            InlineKeys::Int(v) => InlineSortVal::Int(v[gid]),
        }
    }

    #[inline]
    fn to_json(&self, gid: usize) -> JsonValue {
        match self {
            InlineKeys::Str(v) => JsonValue::String(v[gid].to_string()),
            InlineKeys::Int(v) => JsonValue::Int(v[gid]),
        }
    }
}

fn detect_raw_tdbr_key_tag(
    frames: &[&RawTdbrFrame],
    gci: usize,
) -> std::result::Result<Option<u8>, RawTdbrErr> {
    for frame in frames {
        if frame.num_rows == 0 {
            if frame.rows_offset != frame.bytes.len() {
                return Err(RawTdbrErr::Malformed(format!(
                    "TDBR trailing garbage on 0-row frame: {} vs {}",
                    frame.rows_offset,
                    frame.bytes.len()
                )));
            }
            continue;
        }
        let bytes = frame.bytes.as_slice();
        let mut pos = frame.rows_offset;
        for _ in 0..gci {
            tdbr_skip_cell(bytes, &mut pos)?;
        }
        let tag = tdbr_read_u8(bytes, &mut pos).map_err(RawTdbrErr::Malformed)?;
        return match tag {
            TDBR_TAG_STR | TDBR_TAG_INT => Ok(Some(tag)),
            TDBR_TAG_NULL | TDBR_TAG_BOOL | TDBR_TAG_FLOAT | TDBR_TAG_JSON => {
                Err(RawTdbrErr::Unsupported)
            }
            other => Err(RawTdbrErr::Malformed(format!(
                "TDBR unknown key tag: {other}"
            ))),
        };
    }
    Ok(None)
}

#[allow(clippy::too_many_arguments)]
fn reduce_raw_tdbr_str_partition<'a>(
    frames: &[&'a RawTdbrFrame],
    est_groups: usize,
    gci: usize,
    col_kinds: &[DremelAggKind],
    scalar_slot: &[Option<usize>],
    hll_slot: &[Option<usize>],
    num_scalars: usize,
    num_hlls: usize,
    part_idx: usize,
    num_parts: usize,
    part_bh: crate::query::executor::FastBuildHasher,
) -> std::result::Result<
    (
        InlineKeys<'a>,
        Vec<InlineScalarAcc<'a>>,
        Vec<crate::cluster::hll::HllBatchAcc>,
    ),
    RawTdbrErr,
> {
    use crate::query::executor::{FastBuildHasher, FastHashMap};
    use std::hash::{BuildHasher, Hasher};

    let num_cols = col_kinds.len();
    let part_mask = num_parts - 1;
    let cap = est_groups.clamp(16, 16_384);
    let mut map: FastHashMap<&'a str, u32> =
        HashMap::with_capacity_and_hasher(cap, FastBuildHasher::new());
    let mut keys: Vec<&'a str> = Vec::with_capacity(cap);
    let mut scalars: Vec<InlineScalarAcc<'a>> = Vec::with_capacity(cap * num_scalars);
    let mut hlls: Vec<crate::cluster::hll::HllBatchAcc> = if num_hlls > 0 {
        Vec::with_capacity(cap * num_hlls)
    } else {
        Vec::new()
    };
    let mut raw_buf: Vec<u8> = Vec::new();
    let mut dec_buf: Vec<u8> = Vec::new();
    let mut row_scratch: Vec<RawCellRef<'a>> = if gci > 0 {
        Vec::with_capacity(num_cols)
    } else {
        Vec::new()
    };

    for frame in frames {
        let bytes = frame.bytes.as_slice();
        let mut pos = frame.rows_offset;
        if gci == 0 {
            for _ in 0..frame.num_rows {
                let key_tag = tdbr_read_u8(bytes, &mut pos).map_err(RawTdbrErr::Malformed)?;
                if key_tag != TDBR_TAG_STR {
                    return Err(RawTdbrErr::Unsupported);
                }
                let klen = tdbr_read_u32(bytes, &mut pos).map_err(RawTdbrErr::Malformed)? as usize;
                if klen > TDBR_MAX_CELL_BYTES {
                    return Err(RawTdbrErr::Malformed(format!(
                        "TDBR string len {klen} exceeds limit {TDBR_MAX_CELL_BYTES}"
                    )));
                }
                let knext = pos
                    .checked_add(klen)
                    .ok_or_else(|| RawTdbrErr::Malformed("TDBR string offset overflow".into()))?;
                if knext > bytes.len() {
                    return Err(RawTdbrErr::Malformed("TDBR truncated string key".into()));
                }
                let kbytes = &bytes[pos..knext];
                pos = knext;

                if num_parts > 1 {
                    let mut h = part_bh.build_hasher();
                    h.write(kbytes);
                    if ((h.finish() as usize) & part_mask) != part_idx {
                        for _ in 1..num_cols {
                            tdbr_skip_cell(bytes, &mut pos)?;
                        }
                        continue;
                    }
                }

                let key_str = std::str::from_utf8(kbytes)
                    .map_err(|_| RawTdbrErr::Malformed("TDBR invalid UTF-8 key".into()))?;
                let gid = if let Some(&existing) = map.get(key_str) {
                    existing as usize
                } else {
                    let id = keys.len();
                    keys.push(key_str);
                    scalars.resize(scalars.len() + num_scalars, InlineScalarAcc::Empty);
                    if num_hlls > 0 {
                        hlls.resize_with(hlls.len() + num_hlls, crate::cluster::hll::HllBatchAcc::default);
                    }
                    map.insert(key_str, id as u32);
                    id
                };
                let sc_base = gid * num_scalars;
                let hll_base = gid * num_hlls;
                for ci in 1..num_cols {
                    if let Some(hi) = hll_slot[ci] {
                        let tag = tdbr_read_u8(bytes, &mut pos).map_err(RawTdbrErr::Malformed)?;
                        match tag {
                            TDBR_TAG_NULL => {}
                            TDBR_TAG_STR => {
                                let s = tdbr_read_str(bytes, &mut pos, TDBR_MAX_CELL_BYTES)
                                    .map_err(RawTdbrErr::Malformed)?;
                                let _ = hlls[hll_base + hi].merge_wire_b64_with_scratch(
                                    s,
                                    &mut raw_buf,
                                    &mut dec_buf,
                                );
                            }
                            TDBR_TAG_BOOL => {
                                let b =
                                    tdbr_read_u8(bytes, &mut pos).map_err(RawTdbrErr::Malformed)?;
                                if b > 1 {
                                    return Err(RawTdbrErr::Malformed(format!(
                                        "TDBR invalid bool byte: {b}"
                                    )));
                                }
                            }
                            TDBR_TAG_INT | TDBR_TAG_FLOAT => {
                                let next = pos.checked_add(8).ok_or_else(|| {
                                    RawTdbrErr::Malformed("TDBR offset overflow".into())
                                })?;
                                if next > bytes.len() {
                                    return Err(RawTdbrErr::Malformed(
                                        "TDBR truncated scalar".into(),
                                    ));
                                }
                                pos = next;
                            }
                            TDBR_TAG_JSON => {
                                let _ = tdbr_read_str(bytes, &mut pos, TDBR_MAX_CELL_BYTES)
                                    .map_err(RawTdbrErr::Malformed)?;
                            }
                            other => {
                                return Err(RawTdbrErr::Malformed(format!(
                                    "TDBR unknown cell tag: {other}"
                                )));
                            }
                        }
                    } else if let Some(si) = scalar_slot[ci] {
                        let cell = tdbr_read_raw_cell(bytes, &mut pos)?;
                        scalars[sc_base + si].merge_cell(col_kinds[ci], cell)?;
                    } else {
                        tdbr_skip_cell(bytes, &mut pos)?;
                    }
                }
            }
        } else {
            for _ in 0..frame.num_rows {
                row_scratch.clear();
                for _ in 0..num_cols {
                    row_scratch.push(tdbr_read_raw_cell(bytes, &mut pos)?);
                }
                let RawCellRef::Str(key_str) = row_scratch[gci] else {
                    return Err(RawTdbrErr::Unsupported);
                };
                if num_parts > 1 {
                    let mut h = part_bh.build_hasher();
                    h.write(key_str.as_bytes());
                    if ((h.finish() as usize) & part_mask) != part_idx {
                        continue;
                    }
                }
                let gid = if let Some(&existing) = map.get(key_str) {
                    existing as usize
                } else {
                    let id = keys.len();
                    keys.push(key_str);
                    scalars.resize(scalars.len() + num_scalars, InlineScalarAcc::Empty);
                    if num_hlls > 0 {
                        hlls.resize_with(hlls.len() + num_hlls, crate::cluster::hll::HllBatchAcc::default);
                    }
                    map.insert(key_str, id as u32);
                    id
                };
                let sc_base = gid * num_scalars;
                let hll_base = gid * num_hlls;
                for (ci, &cell) in row_scratch.iter().enumerate() {
                    if ci == gci {
                        continue;
                    }
                    if let Some(hi) = hll_slot[ci] {
                        if let RawCellRef::Str(s) = cell {
                            let _ = hlls[hll_base + hi].merge_wire_b64_with_scratch(
                                s,
                                &mut raw_buf,
                                &mut dec_buf,
                            );
                        }
                    } else if let Some(si) = scalar_slot[ci] {
                        scalars[sc_base + si].merge_cell(col_kinds[ci], cell)?;
                    }
                }
            }
        }
        if pos != bytes.len() {
            return Err(RawTdbrErr::Malformed(format!(
                "TDBR trailing garbage: decoded {pos} of {} bytes",
                bytes.len()
            )));
        }
    }
    Ok((InlineKeys::Str(keys), scalars, hlls))
}

#[allow(clippy::too_many_arguments)]
fn reduce_raw_tdbr_int_partition<'a>(
    frames: &[&'a RawTdbrFrame],
    est_groups: usize,
    gci: usize,
    col_kinds: &[DremelAggKind],
    scalar_slot: &[Option<usize>],
    hll_slot: &[Option<usize>],
    num_scalars: usize,
    num_hlls: usize,
    part_idx: usize,
    num_parts: usize,
) -> std::result::Result<
    (
        InlineKeys<'a>,
        Vec<InlineScalarAcc<'a>>,
        Vec<crate::cluster::hll::HllBatchAcc>,
    ),
    RawTdbrErr,
> {
    use crate::query::executor::{FastBuildHasher, FastHashMap};

    let num_cols = col_kinds.len();
    let part_mask = num_parts - 1;
    let cap = est_groups.clamp(16, 16_384);
    let mut map: FastHashMap<i64, u32> =
        HashMap::with_capacity_and_hasher(cap, FastBuildHasher::new());
    let mut keys: Vec<i64> = Vec::with_capacity(cap);
    let mut scalars: Vec<InlineScalarAcc<'a>> = Vec::with_capacity(cap * num_scalars);
    let mut hlls: Vec<crate::cluster::hll::HllBatchAcc> = if num_hlls > 0 {
        Vec::with_capacity(cap * num_hlls)
    } else {
        Vec::new()
    };
    let mut raw_buf: Vec<u8> = Vec::new();
    let mut dec_buf: Vec<u8> = Vec::new();
    let mut row_scratch: Vec<RawCellRef<'a>> = if gci > 0 {
        Vec::with_capacity(num_cols)
    } else {
        Vec::new()
    };

    for frame in frames {
        let bytes = frame.bytes.as_slice();
        let mut pos = frame.rows_offset;
        if gci == 0 {
            for _ in 0..frame.num_rows {
                let key_tag = tdbr_read_u8(bytes, &mut pos).map_err(RawTdbrErr::Malformed)?;
                if key_tag != TDBR_TAG_INT {
                    return Err(RawTdbrErr::Unsupported);
                }
                let k = tdbr_read_i64(bytes, &mut pos).map_err(RawTdbrErr::Malformed)?;
                if num_parts > 1 && (mix_u64_partition(k as u64) & part_mask) != part_idx {
                    for _ in 1..num_cols {
                        tdbr_skip_cell(bytes, &mut pos)?;
                    }
                    continue;
                }
                let gid = if let Some(&existing) = map.get(&k) {
                    existing as usize
                } else {
                    let id = keys.len();
                    keys.push(k);
                    scalars.resize(scalars.len() + num_scalars, InlineScalarAcc::Empty);
                    if num_hlls > 0 {
                        hlls.resize_with(hlls.len() + num_hlls, crate::cluster::hll::HllBatchAcc::default);
                    }
                    map.insert(k, id as u32);
                    id
                };
                let sc_base = gid * num_scalars;
                let hll_base = gid * num_hlls;
                for ci in 1..num_cols {
                    if let Some(hi) = hll_slot[ci] {
                        let tag = tdbr_read_u8(bytes, &mut pos).map_err(RawTdbrErr::Malformed)?;
                        match tag {
                            TDBR_TAG_NULL => {}
                            TDBR_TAG_STR => {
                                let s = tdbr_read_str(bytes, &mut pos, TDBR_MAX_CELL_BYTES)
                                    .map_err(RawTdbrErr::Malformed)?;
                                let _ = hlls[hll_base + hi].merge_wire_b64_with_scratch(
                                    s,
                                    &mut raw_buf,
                                    &mut dec_buf,
                                );
                            }
                            TDBR_TAG_BOOL => {
                                let b =
                                    tdbr_read_u8(bytes, &mut pos).map_err(RawTdbrErr::Malformed)?;
                                if b > 1 {
                                    return Err(RawTdbrErr::Malformed(format!(
                                        "TDBR invalid bool byte: {b}"
                                    )));
                                }
                            }
                            TDBR_TAG_INT | TDBR_TAG_FLOAT => {
                                let next = pos.checked_add(8).ok_or_else(|| {
                                    RawTdbrErr::Malformed("TDBR offset overflow".into())
                                })?;
                                if next > bytes.len() {
                                    return Err(RawTdbrErr::Malformed(
                                        "TDBR truncated scalar".into(),
                                    ));
                                }
                                pos = next;
                            }
                            TDBR_TAG_JSON => {
                                let _ = tdbr_read_str(bytes, &mut pos, TDBR_MAX_CELL_BYTES)
                                    .map_err(RawTdbrErr::Malformed)?;
                            }
                            other => {
                                return Err(RawTdbrErr::Malformed(format!(
                                    "TDBR unknown cell tag: {other}"
                                )));
                            }
                        }
                    } else if let Some(si) = scalar_slot[ci] {
                        let cell = tdbr_read_raw_cell(bytes, &mut pos)?;
                        scalars[sc_base + si].merge_cell(col_kinds[ci], cell)?;
                    } else {
                        tdbr_skip_cell(bytes, &mut pos)?;
                    }
                }
            }
        } else {
            for _ in 0..frame.num_rows {
                row_scratch.clear();
                for _ in 0..num_cols {
                    row_scratch.push(tdbr_read_raw_cell(bytes, &mut pos)?);
                }
                let RawCellRef::Int(k) = row_scratch[gci] else {
                    return Err(RawTdbrErr::Unsupported);
                };
                if num_parts > 1 && (mix_u64_partition(k as u64) & part_mask) != part_idx {
                    continue;
                }
                let gid = if let Some(&existing) = map.get(&k) {
                    existing as usize
                } else {
                    let id = keys.len();
                    keys.push(k);
                    scalars.resize(scalars.len() + num_scalars, InlineScalarAcc::Empty);
                    if num_hlls > 0 {
                        hlls.resize_with(hlls.len() + num_hlls, crate::cluster::hll::HllBatchAcc::default);
                    }
                    map.insert(k, id as u32);
                    id
                };
                let sc_base = gid * num_scalars;
                let hll_base = gid * num_hlls;
                for (ci, &cell) in row_scratch.iter().enumerate() {
                    if ci == gci {
                        continue;
                    }
                    if let Some(hi) = hll_slot[ci] {
                        if let RawCellRef::Str(s) = cell {
                            let _ = hlls[hll_base + hi].merge_wire_b64_with_scratch(
                                s,
                                &mut raw_buf,
                                &mut dec_buf,
                            );
                        }
                    } else if let Some(si) = scalar_slot[ci] {
                        scalars[sc_base + si].merge_cell(col_kinds[ci], cell)?;
                    }
                }
            }
        }
        if pos != bytes.len() {
            return Err(RawTdbrErr::Malformed(format!(
                "TDBR trailing garbage: decoded {pos} of {} bytes",
                bytes.len()
            )));
        }
    }
    Ok((InlineKeys::Int(keys), scalars, hlls))
}

#[allow(clippy::too_many_arguments)]
fn materialize_inline_partition<'a>(
    keys: InlineKeys<'a>,
    scalars: Vec<InlineScalarAcc<'a>>,
    mut hlls: Vec<crate::cluster::hll::HllBatchAcc>,
    gci: usize,
    col_kinds: &[DremelAggKind],
    scalar_slot: &[Option<usize>],
    hll_slot: &[Option<usize>],
    num_scalars: usize,
    num_hlls: usize,
    final_mode: InlineFinalMode<'_>,
    top_k_opt: Option<(usize, &[(usize, bool)])>,
) -> Vec<Vec<JsonValue>> {
    let n_groups = keys.len();
    if n_groups == 0 {
        return Vec::new();
    }
    let num_cols = col_kinds.len();

    match final_mode {
        InlineFinalMode::SimpleAgg => {
            if let Some((keep, order_specs)) = top_k_opt {
                if keep == 0 {
                    return Vec::new();
                }
                if n_groups > keep && !order_specs.is_empty() {
                    let mut indices: Vec<u32> = (0..n_groups as u32).collect();
                    let sort_val_simple = |gid: usize, col_idx: usize| -> InlineSortVal<'a> {
                        if col_idx == gci {
                            keys.sort_val(gid)
                        } else if let Some(Some(si)) = scalar_slot.get(col_idx) {
                            scalars[gid * num_scalars + si].as_sort_val()
                        } else {
                            InlineSortVal::Null
                        }
                    };
                    indices.select_nth_unstable_by(keep - 1, |&ia, &ib| {
                        let ga = ia as usize;
                        let gb = ib as usize;
                        for &(ci, desc) in order_specs {
                            let ord = inline_sort_cmp(
                                sort_val_simple(ga, ci),
                                sort_val_simple(gb, ci),
                            );
                            if ord != std::cmp::Ordering::Equal {
                                return if desc { ord.reverse() } else { ord };
                            }
                        }
                        std::cmp::Ordering::Equal
                    });
                    indices.truncate(keep);
                    let mut out = Vec::with_capacity(indices.len());
                    for idx in indices {
                        let gid = idx as usize;
                        let sc_base = gid * num_scalars;
                        let mut row = Vec::with_capacity(num_cols);
                        for (ci, &si_opt) in scalar_slot.iter().enumerate().take(num_cols) {
                            if ci == gci {
                                row.push(keys.to_json(gid));
                            } else if let Some(si) = si_opt {
                                row.push(scalars[sc_base + si].to_json());
                            } else {
                                row.push(JsonValue::Null);
                            }
                        }
                        out.push(row);
                    }
                    return out;
                }
            }
            let mut out = Vec::with_capacity(n_groups);
            for gid in 0..n_groups {
                let sc_base = gid * num_scalars;
                let mut row = Vec::with_capacity(num_cols);
                for (ci, &si_opt) in scalar_slot.iter().enumerate().take(num_cols) {
                    if ci == gci {
                        row.push(keys.to_json(gid));
                    } else if let Some(si) = si_opt {
                        row.push(scalars[sc_base + si].to_json());
                    } else {
                        row.push(JsonValue::Null);
                    }
                }
                out.push(row);
            }
            out
        }
        InlineFinalMode::DremelPlan(plan) => {
            let can_fast_finalize = plan.having.is_none()
                && plan.final_specs.iter().all(|sp| {
                    matches!(
                        sp,
                        FinalColSpec::Direct { .. }
                            | FinalColSpec::Avg { .. }
                            | FinalColSpec::HllCount { .. }
                            | FinalColSpec::DeferredNull { .. }
                    )
                });
            if can_fast_finalize {
                let eval_spec_sort =
                    |gid: usize, sp: &FinalColSpec, cached_ests: Option<&[u64]>| -> InlineSortVal<'a> {
                        match sp {
                            FinalColSpec::Direct { map_idx, .. } => {
                                if *map_idx == gci {
                                    keys.sort_val(gid)
                                } else if let Some(Some(si)) = scalar_slot.get(*map_idx) {
                                    scalars[gid * num_scalars + si].as_sort_val()
                                } else {
                                    InlineSortVal::Null
                                }
                            }
                            FinalColSpec::Avg {
                                sum_idx, cnt_idx, ..
                            } => {
                                let cnt = scalar_slot
                                    .get(*cnt_idx)
                                    .and_then(|o| *o)
                                    .and_then(|si| scalars[gid * num_scalars + si].as_i64())
                                    .unwrap_or(0);
                                if cnt <= 0 {
                                    InlineSortVal::Null
                                } else {
                                    let sum = scalar_slot
                                        .get(*sum_idx)
                                        .and_then(|o| *o)
                                        .and_then(|si| scalars[gid * num_scalars + si].as_f64())
                                        .unwrap_or(0.0);
                                    InlineSortVal::Float(sum / (cnt as f64))
                                }
                            }
                            FinalColSpec::HllCount { map_idx, .. } => {
                                if let Some(Some(hi)) = hll_slot.get(*map_idx) {
                                    let est = if let Some(ests) = cached_ests {
                                        ests[gid * num_hlls + hi]
                                    } else {
                                        0
                                    };
                                    InlineSortVal::Int(est as i64)
                                } else {
                                    InlineSortVal::Int(0)
                                }
                            }
                            FinalColSpec::DeferredNull { .. } => InlineSortVal::Null,
                            _ => InlineSortVal::Null,
                        }
                    };

                let selected_gids: Vec<u32> = if let Some((keep, order_specs)) = top_k_opt {
                    if keep == 0 {
                        return Vec::new();
                    }
                    if n_groups > keep && !order_specs.is_empty() {
                        let order_uses_hll = order_specs.iter().any(|&(ci, _)| {
                            matches!(plan.final_specs.get(ci), Some(FinalColSpec::HllCount { .. }))
                        });
                        let cached_ests: Option<Vec<u64>> = if order_uses_hll && num_hlls > 0 {
                            Some(
                                hlls.iter_mut()
                                    .map(crate::cluster::hll::HllBatchAcc::estimate_mut)
                                    .collect(),
                            )
                        } else {
                            None
                        };
                        let mut indices: Vec<u32> = (0..n_groups as u32).collect();
                        indices.select_nth_unstable_by(keep - 1, |&ia, &ib| {
                            let ga = ia as usize;
                            let gb = ib as usize;
                            for &(ci, desc) in order_specs {
                                let sp = &plan.final_specs[ci];
                                let ord = inline_sort_cmp(
                                    eval_spec_sort(ga, sp, cached_ests.as_deref()),
                                    eval_spec_sort(gb, sp, cached_ests.as_deref()),
                                );
                                if ord != std::cmp::Ordering::Equal {
                                    return if desc { ord.reverse() } else { ord };
                                }
                            }
                            std::cmp::Ordering::Equal
                        });
                        indices.truncate(keep);
                        indices
                    } else {
                        (0..n_groups as u32).collect()
                    }
                } else {
                    (0..n_groups as u32).collect()
                };

                let mut out = Vec::with_capacity(selected_gids.len());
                for idx in selected_gids {
                    let gid = idx as usize;
                    let sc_base = gid * num_scalars;
                    let hll_base = gid * num_hlls;
                    let mut vals = Vec::with_capacity(plan.final_specs.len());
                    for sp in &plan.final_specs {
                        let v = match sp {
                            FinalColSpec::Direct { map_idx, .. } => {
                                if *map_idx == gci {
                                    keys.to_json(gid)
                                } else if let Some(Some(si)) = scalar_slot.get(*map_idx) {
                                    scalars[sc_base + si].to_json()
                                } else {
                                    JsonValue::Null
                                }
                            }
                            FinalColSpec::Avg {
                                sum_idx, cnt_idx, ..
                            } => {
                                let cnt = scalar_slot
                                    .get(*cnt_idx)
                                    .and_then(|o| *o)
                                    .and_then(|si| scalars[sc_base + si].as_i64())
                                    .unwrap_or(0);
                                if cnt <= 0 {
                                    JsonValue::Null
                                } else {
                                    let sum = scalar_slot
                                        .get(*sum_idx)
                                        .and_then(|o| *o)
                                        .and_then(|si| scalars[sc_base + si].as_f64())
                                        .unwrap_or(0.0);
                                    JsonValue::Float(sum / (cnt as f64))
                                }
                            }
                            FinalColSpec::HllCount { map_idx, .. } => {
                                if let Some(Some(hi)) = hll_slot.get(*map_idx) {
                                    JsonValue::Int(hlls[hll_base + hi].estimate_mut() as i64)
                                } else {
                                    JsonValue::Int(0)
                                }
                            }
                            FinalColSpec::DeferredNull { .. } => JsonValue::Null,
                            _ => JsonValue::Null,
                        };
                        vals.push(v);
                    }
                    out.push(vals);
                }
                return out;
            }

            // General `DremelPlan` with `HAVING` or `PostExpr` (e.g. C4 error-rate `CASE WHEN ...`):
            // convert each reduced group (only 24–168 groups on C4!) into `Vec<DremelAcc>` and
            // run exact `eval_dremel_having` + `eval_final_spec_guarded` in parallel!
            let has_post_expr = plan
                .final_specs
                .iter()
                .any(|sp| matches!(sp, FinalColSpec::PostExpr { .. }));
            let mut active_specs = if has_post_expr {
                std::collections::HashSet::with_capacity(plan.final_specs.len())
            } else {
                std::collections::HashSet::new()
            };
            let mut acc_buf: Vec<DremelAcc> = Vec::with_capacity(num_cols);
            let mut out = Vec::with_capacity(n_groups);
            for gid in 0..n_groups {
                acc_buf.clear();
                let sc_base = gid * num_scalars;
                let hll_base = gid * num_hlls;
                for ci in 0..num_cols {
                    if ci == gci {
                        acc_buf.push(DremelAcc::Cell(keys.to_json(gid)));
                    } else if let Some(hi) = hll_slot[ci] {
                        let sk = std::mem::take(&mut hlls[hll_base + hi]).into_sketch();
                        acc_buf.push(DremelAcc::Hll(Box::new(sk)));
                    } else if let Some(si) = scalar_slot[ci] {
                        acc_buf.push(DremelAcc::Cell(scalars[sc_base + si].to_json()));
                    } else {
                        acc_buf.push(DremelAcc::Cell(JsonValue::Null));
                    }
                }
                if let Some(ref hav) = plan.having
                    && !eval_dremel_having(hav, &acc_buf, plan)
                {
                    continue;
                }
                let mut vals = Vec::with_capacity(plan.final_specs.len());
                for (idx, sp) in plan.final_specs.iter().enumerate() {
                    if has_post_expr {
                        active_specs.clear();
                    }
                    vals.push(eval_final_spec_guarded(
                        Some(idx),
                        sp,
                        &acc_buf,
                        plan,
                        &mut active_specs,
                        0,
                    ));
                }
                out.push(vals);
            }
            out
        }
    }
}

/// Zero-copy direct-from-TDBR streaming coordinator reducer across up to 4 parallel threads
/// (`MALLOC_ARENA_MAX=4`-friendly, ZERO per-row `Vec<DremelCell>` / `String` / `Box<HllSketch>` allocs!).
fn reduce_raw_tdbr_single_key(
    frames: &[&RawTdbrFrame],
    total_rows: usize,
    gci: usize,
    col_kinds: &[DremelAggKind],
    final_mode: InlineFinalMode<'_>,
    top_k_opt: Option<(usize, &[(usize, bool)])>,
) -> std::result::Result<Vec<Vec<JsonValue>>, RawTdbrErr> {
    let key_tag_opt = detect_raw_tdbr_key_tag(frames, gci)?;
    let Some(key_tag) = key_tag_opt else {
        // All frames had 0 rows (and passed trailing-byte validation above)
        if let InlineFinalMode::DremelPlan(plan) = final_mode
            && !plan.has_group_by
        {
            let zero_acc: Vec<DremelAcc> = col_kinds
                .iter()
                .map(|&k| DremelAcc::zero_for_kind(k))
                .collect();
            return Ok(finalize_dremel_groups(vec![zero_acc], plan));
        }
        return Ok(Vec::new());
    };

    let num_cols = col_kinds.len();
    let mut scalar_slot = vec![None; num_cols];
    let mut hll_slot = vec![None; num_cols];
    let mut num_scalars = 0usize;
    let mut num_hlls = 0usize;
    for (ci, &k) in col_kinds.iter().enumerate() {
        match k {
            DremelAggKind::GroupKey => {}
            DremelAggKind::Hll => {
                hll_slot[ci] = Some(num_hlls);
                num_hlls += 1;
            }
            DremelAggKind::Count
            | DremelAggKind::Sum
            | DremelAggKind::Min
            | DremelAggKind::Max => {
                scalar_slot[ci] = Some(num_scalars);
                num_scalars += 1;
            }
            _ => return Err(RawTdbrErr::Unsupported),
        }
    }

    let avail = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let num_parts: usize = if total_rows < 64 && !(num_hlls > 0 && total_rows >= 32) {
        1
    } else if avail >= 4 && (total_rows >= 256 || (num_hlls > 0 && total_rows >= 64)) {
        4
    } else if avail >= 2 && (total_rows >= 128 || (num_hlls > 0 && total_rows >= 32)) {
        2
    } else {
        1
    };

    let part_bh = crate::query::executor::FastBuildHasher::new();
    let est_per_part = (total_rows / (num_parts * 4).max(1)).clamp(16, 4_096);

    if num_parts == 1 {
        let (keys, scalars, hlls) = match key_tag {
            TDBR_TAG_STR => reduce_raw_tdbr_str_partition(
                frames,
                est_per_part,
                gci,
                col_kinds,
                &scalar_slot,
                &hll_slot,
                num_scalars,
                num_hlls,
                0,
                1,
                part_bh,
            )?,
            TDBR_TAG_INT => reduce_raw_tdbr_int_partition(
                frames,
                est_per_part,
                gci,
                col_kinds,
                &scalar_slot,
                &hll_slot,
                num_scalars,
                num_hlls,
                0,
                1,
            )?,
            _ => return Err(RawTdbrErr::Unsupported),
        };
        return Ok(materialize_inline_partition(
            keys,
            scalars,
            hlls,
            gci,
            col_kinds,
            &scalar_slot,
            &hll_slot,
            num_scalars,
            num_hlls,
            final_mode,
            top_k_opt,
        ));
    }

    let sc_ref = &scalar_slot;
    let hll_ref = &hll_slot;
    let results: Vec<std::result::Result<Vec<Vec<JsonValue>>, RawTdbrErr>> =
        thread::scope(|scope| {
            let handles: Vec<_> = (0..num_parts)
                .map(|part_idx| {
                    scope.spawn(move || {
                        let (keys, scalars, hlls) = match key_tag {
                            TDBR_TAG_STR => reduce_raw_tdbr_str_partition(
                                frames,
                                est_per_part,
                                gci,
                                col_kinds,
                                sc_ref,
                                hll_ref,
                                num_scalars,
                                num_hlls,
                                part_idx,
                                num_parts,
                                part_bh,
                            )?,
                            TDBR_TAG_INT => reduce_raw_tdbr_int_partition(
                                frames,
                                est_per_part,
                                gci,
                                col_kinds,
                                sc_ref,
                                hll_ref,
                                num_scalars,
                                num_hlls,
                                part_idx,
                                num_parts,
                            )?,
                            _ => return Err(RawTdbrErr::Unsupported),
                        };
                        Ok(materialize_inline_partition(
                            keys,
                            scalars,
                            hlls,
                            gci,
                            col_kinds,
                            sc_ref,
                            hll_ref,
                            num_scalars,
                            num_hlls,
                            final_mode,
                            top_k_opt,
                        ))
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .unwrap_or_else(|_| Err(RawTdbrErr::Malformed("raw TDBR worker panicked".into())))
                })
                .collect()
        });

    let mut batches = Vec::with_capacity(results.len());
    let mut total_out = 0usize;
    for r in results {
        let rows = r?;
        total_out += rows.len();
        batches.push(rows);
    }
    let mut out = Vec::with_capacity(total_out);
    for b in batches {
        out.extend(b);
    }
    Ok(out)
}

fn reduce_multi_key_partition(
    rows: Vec<Vec<DremelCell>>,
    gk_indices: &[usize],
    col_kinds: &[DremelAggKind],
    has_cross_col_ref: bool,
) -> Vec<Vec<DremelAcc>> {
    use crate::query::executor::{FastBuildHasher, FastHashMap};
    if rows.is_empty() {
        return Vec::new();
    }
    let est_cap = (rows.len() / 4).clamp(16, 16_384);
    let mut groups: FastHashMap<Vec<String>, Vec<DremelAcc>> =
        HashMap::with_capacity_and_hasher(est_cap, FastBuildHasher::new());
    let mut gkey_scratch: Vec<String> = Vec::with_capacity(gk_indices.len());
    for row in rows {
        gkey_scratch.clear();
        for &ci in gk_indices {
            let s = row
                .get(ci)
                .and_then(DremelCell::as_json)
                .map(|v| v.to_canonical_string())
                .unwrap_or_else(|| "null".to_string());
            gkey_scratch.push(s);
        }
        if let Some(acc) = groups.get_mut(&gkey_scratch) {
            merge_row_into_dremel_acc_cells(acc, &row, col_kinds);
        } else {
            let key = gkey_scratch.clone();
            let seed = seed_dremel_acc_cells(row, col_kinds, has_cross_col_ref);
            groups.insert(key, seed);
        }
    }
    groups.into_values().collect()
}

fn partition_dremel_rows(
    rows: Vec<Vec<DremelCell>>,
    gk_indices: &[usize],
    num_parts: usize,
) -> Vec<Vec<Vec<DremelCell>>> {
    use crate::query::executor::FastBuildHasher;
    use std::hash::{BuildHasher, Hasher};

    debug_assert!(num_parts.is_power_of_two());
    let part_mask = num_parts - 1;
    let per_part = (rows.len() / num_parts).saturating_add(16);
    let mut buckets: Vec<Vec<Vec<DremelCell>>> = (0..num_parts)
        .map(|_| Vec::with_capacity(per_part))
        .collect();
    let part_bh = FastBuildHasher::new();

    if gk_indices.len() == 1 {
        let gci = gk_indices[0];
        for row in rows {
            let bucket = match row.get(gci).and_then(DremelCell::as_json) {
                Some(JsonValue::String(s)) => {
                    let mut h = part_bh.build_hasher();
                    h.write(s.as_bytes());
                    (h.finish() as usize) & part_mask
                }
                Some(JsonValue::Int(k)) => mix_u64_partition(*k as u64) & part_mask,
                Some(other) => {
                    let mut h = part_bh.build_hasher();
                    h.write(other.to_canonical_string().as_bytes());
                    (h.finish() as usize) & part_mask
                }
                None => {
                    let mut h = part_bh.build_hasher();
                    h.write(b"null");
                    (h.finish() as usize) & part_mask
                }
            };
            buckets[bucket].push(row);
        }
    } else {
        for row in rows {
            let mut h = part_bh.build_hasher();
            for &ci in gk_indices {
                h.write_u8(0xff);
                match row.get(ci).and_then(DremelCell::as_json) {
                    Some(JsonValue::String(s))
                        if !s.bytes().any(|b| b == b'"' || b == b'\\' || b < 0x20) =>
                    {
                        h.write_u8(b'"');
                        h.write(s.as_bytes());
                        h.write_u8(b'"');
                    }
                    Some(JsonValue::Null) | None => {
                        h.write(b"null");
                    }
                    Some(JsonValue::Bool(true)) => {
                        h.write(b"true");
                    }
                    Some(JsonValue::Bool(false)) => {
                        h.write(b"false");
                    }
                    Some(other) => {
                        h.write(other.to_canonical_string().as_bytes());
                    }
                }
            }
            let bucket = (h.finish() as usize) & part_mask;
            buckets[bucket].push(row);
        }
    }
    buckets
}

fn finalize_dremel_groups(
    groups: Vec<Vec<DremelAcc>>,
    plan: &DremelPlan,
) -> Vec<Vec<JsonValue>> {
    let has_post_expr = plan
        .final_specs
        .iter()
        .any(|sp| matches!(sp, FinalColSpec::PostExpr { .. }));
    let mut active_specs = if has_post_expr {
        std::collections::HashSet::with_capacity(plan.final_specs.len())
    } else {
        std::collections::HashSet::new()
    };
    let mut out_rows = Vec::with_capacity(groups.len());
    for acc in groups {
        if let Some(ref hav) = plan.having
            && !eval_dremel_having(hav, &acc, plan)
        {
            continue;
        }
        let mut vals: Vec<JsonValue> = Vec::with_capacity(plan.final_specs.len());
        for (idx, sp) in plan.final_specs.iter().enumerate() {
            if has_post_expr {
                active_specs.clear();
            }
            vals.push(eval_final_spec_guarded(
                Some(idx),
                sp,
                &acc,
                plan,
                &mut active_specs,
                0,
            ));
        }
        out_rows.push(vals);
    }
    out_rows
}

fn reduce_dremel_rows_with_parts(
    rows: Vec<Vec<DremelCell>>,
    col_kinds: &[DremelAggKind],
    forced_parts: Option<usize>,
) -> Vec<Vec<DremelAcc>> {
    if rows.is_empty() {
        return Vec::new();
    }
    let gk_indices: Vec<usize> = col_kinds
        .iter()
        .enumerate()
        .filter_map(|(ci, k)| matches!(k, DremelAggKind::GroupKey).then_some(ci))
        .collect();
    let has_cross_col_ref = col_kinds.iter().any(|k| {
        matches!(
            k,
            DremelAggKind::ChanVar { .. }
                | DremelAggKind::ArgExtreme { .. }
                | DremelAggKind::PebayCov { .. }
        )
    });

    // Fast Path 0: Ungrouped global aggregate (0 hash lookups, 0 key allocations!).
    if gk_indices.is_empty() {
        let mut single: Option<Vec<DremelAcc>> = None;
        for row in rows {
            if let Some(ref mut acc) = single {
                merge_row_into_dremel_acc_cells(acc, &row, col_kinds);
            } else {
                single = Some(seed_dremel_acc_cells(row, col_kinds, has_cross_col_ref));
            }
        }
        return single.into_iter().collect();
    }

    let has_heavy_sketch = col_kinds.iter().any(|k| {
        matches!(
            k,
            DremelAggKind::Hll | DremelAggKind::DdSketch | DremelAggKind::ExactDistinct
        )
    });
    let num_parts = forced_parts.unwrap_or_else(|| dremel_partition_count(rows.len(), has_heavy_sketch));

    if num_parts <= 1 {
        return if gk_indices.len() == 1 {
            reduce_single_key_partition(rows, gk_indices[0], col_kinds, has_cross_col_ref)
        } else {
            reduce_multi_key_partition(rows, &gk_indices, col_kinds, has_cross_col_ref)
        };
    }

    // Parallel Partitioned Dremel Merge across `4` (or `8` on 8+-core hosts) disjoint hash partitions!
    let buckets = partition_dremel_rows(rows, &gk_indices, num_parts);
    let gk_ref = &gk_indices;
    let part_outputs: Vec<Vec<Vec<DremelAcc>>> = thread::scope(|scope| {
        let handles: Vec<_> = buckets
            .into_iter()
            .filter(|b| !b.is_empty())
            .map(|part_rows| {
                scope.spawn(move || {
                    if gk_ref.len() == 1 {
                        reduce_single_key_partition(
                            part_rows,
                            gk_ref[0],
                            col_kinds,
                            has_cross_col_ref,
                        )
                    } else {
                        reduce_multi_key_partition(
                            part_rows,
                            gk_ref,
                            col_kinds,
                            has_cross_col_ref,
                        )
                    }
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let total_groups: usize = part_outputs.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total_groups);
    for p in part_outputs {
        out.extend(p);
    }
    out
}

fn reduce_dremel_rows(
    rows: Vec<Vec<DremelCell>>,
    col_kinds: &[DremelAggKind],
) -> Vec<Vec<DremelAcc>> {
    reduce_dremel_rows_with_parts(rows, col_kinds, None)
}

/// Parallel Partitioned Dremel Reduce + Parallel `HAVING` / `FinalColSpec` Finalization
/// (parallelizes `HllSketch::merge` + `estimate()`, `DdSketch::merge` + `quantile()`, and
/// thread-local accumulator deallocation across 4–8 cores with ZERO `BTreeMap`s!).
fn reduce_and_finalize_dremel_plan(
    rows: Vec<Vec<DremelCell>>,
    plan: &DremelPlan,
) -> Vec<Vec<JsonValue>> {
    let col_kinds = &plan.map_kinds;
    if rows.is_empty() {
        if !plan.has_group_by {
            let zero_acc: Vec<DremelAcc> = col_kinds
                .iter()
                .map(|&k| DremelAcc::zero_for_kind(k))
                .collect();
            return finalize_dremel_groups(vec![zero_acc], plan);
        }
        return Vec::new();
    }

    let gk_indices: Vec<usize> = col_kinds
        .iter()
        .enumerate()
        .filter_map(|(ci, k)| matches!(k, DremelAggKind::GroupKey).then_some(ci))
        .collect();
    let has_cross_col_ref = col_kinds.iter().any(|k| {
        matches!(
            k,
            DremelAggKind::ChanVar { .. }
                | DremelAggKind::ArgExtreme { .. }
                | DremelAggKind::PebayCov { .. }
        )
    });

    if gk_indices.is_empty() {
        let mut single: Option<Vec<DremelAcc>> = None;
        for row in rows {
            if let Some(ref mut acc) = single {
                merge_row_into_dremel_acc_cells(acc, &row, col_kinds);
            } else {
                single = Some(seed_dremel_acc_cells(row, col_kinds, has_cross_col_ref));
            }
        }
        let mut groups: Vec<Vec<DremelAcc>> = single.into_iter().collect();
        if !plan.has_group_by && groups.is_empty() {
            groups.push(
                col_kinds
                    .iter()
                    .map(|&k| DremelAcc::zero_for_kind(k))
                    .collect(),
            );
        }
        return finalize_dremel_groups(groups, plan);
    }

    let has_heavy_sketch = col_kinds.iter().any(|k| {
        matches!(
            k,
            DremelAggKind::Hll | DremelAggKind::DdSketch | DremelAggKind::ExactDistinct
        )
    });
    let num_parts = dremel_partition_count(rows.len(), has_heavy_sketch);

    if num_parts <= 1 {
        let groups = if gk_indices.len() == 1 {
            reduce_single_key_partition(rows, gk_indices[0], col_kinds, has_cross_col_ref)
        } else {
            reduce_multi_key_partition(rows, &gk_indices, col_kinds, has_cross_col_ref)
        };
        return finalize_dremel_groups(groups, plan);
    }

    let buckets = partition_dremel_rows(rows, &gk_indices, num_parts);
    let gk_ref = &gk_indices;
    let part_outputs: Vec<Vec<Vec<JsonValue>>> = thread::scope(|scope| {
        let handles: Vec<_> = buckets
            .into_iter()
            .filter(|b| !b.is_empty())
            .map(|part_rows| {
                scope.spawn(move || {
                    let local_groups = if gk_ref.len() == 1 {
                        reduce_single_key_partition(
                            part_rows,
                            gk_ref[0],
                            col_kinds,
                            has_cross_col_ref,
                        )
                    } else {
                        reduce_multi_key_partition(
                            part_rows,
                            gk_ref,
                            col_kinds,
                            has_cross_col_ref,
                        )
                    };
                    finalize_dremel_groups(local_groups, plan)
                })
            })
            .collect();
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });
    let total_rows: usize = part_outputs.iter().map(Vec::len).sum();
    let mut out = Vec::with_capacity(total_rows);
    for p in part_outputs {
        out.extend(p);
    }
    out
}

#[cfg(test)]
fn reduce_map_rows(
    columns: &[String],
    merged_rows: Vec<JsonValue>,
    col_kinds: &[DremelAggKind],
) -> Vec<Vec<DremelAcc>> {
    let cell_rows: Vec<Vec<DremelCell>> = merged_rows
        .into_iter()
        .map(|row| match row {
            JsonValue::Array(arr) => arr.into_iter().map(DremelCell::Json).collect(),
            JsonValue::Object(mut m) => columns
                .iter()
                .map(|c| DremelCell::Json(m.remove(c).unwrap_or(JsonValue::Null)))
                .collect(),
            other => vec![DremelCell::Json(other)],
        })
        .collect();
    reduce_dremel_rows(cell_rows, col_kinds)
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
    let track_cycle = matches!(spec, FinalColSpec::PostExpr { .. });
    if track_cycle
        && let Some(idx) = spec_idx
        && !active_specs.insert(idx)
    {
        return JsonValue::Null;
    }
    let out = match spec {
        FinalColSpec::Direct { map_idx, .. } => acc
            .get(*map_idx)
            .map(DremelAcc::to_final_json)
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
        FinalColSpec::Quantiles { map_idx, q_pcts, .. } => match acc.get(*map_idx) {
            Some(DremelAcc::Dd(d)) if !d.is_empty() => JsonValue::Array(
                q_pcts
                    .iter()
                    .map(|&p| JsonValue::Float(d.quantile((p / 100.0).clamp(0.0, 1.0))))
                    .collect(),
            ),
            _ => JsonValue::Array(vec![JsonValue::Null; q_pcts.len()]),
        },
        FinalColSpec::Variance {
            var_idx,
            is_sample,
            is_sqrt,
            ..
        } => match acc.get(*var_idx) {
            Some(DremelAcc::ChanVar { n, m2, .. }) => {
                if *n == 0 || (*is_sample && *n < 2) {
                    JsonValue::Null
                } else {
                    let denom = if *is_sample {
                        (*n - 1) as f64
                    } else {
                        *n as f64
                    };
                    let var = (*m2 / denom).max(0.0);
                    JsonValue::Float(if *is_sqrt { var.sqrt() } else { var })
                }
            }
            _ => JsonValue::Null,
        },
        FinalColSpec::PassK {
            total_idx,
            pass_idx,
            k,
            is_pow,
            ..
        } => {
            let n = acc
                .get(*total_idx)
                .and_then(|a| a.as_cell().as_i64())
                .unwrap_or(0)
                .max(0) as usize;
            let c = acc
                .get(*pass_idx)
                .and_then(|a| a.as_cell().as_i64())
                .unwrap_or(0)
                .max(0) as usize;
            let val = if *is_pow {
                if n == 0 {
                    0.0
                } else {
                    (c as f64 / n as f64).powi(*k as i32)
                }
            } else if n == 0 || c == 0 {
                0.0
            } else if n.saturating_sub(c) < *k {
                1.0
            } else {
                let mut prod = 1.0f64;
                for i in 0..*k {
                    prod *= ((n - c - i) as f64) / ((n - i) as f64);
                }
                (1.0 - prod).clamp(0.0, 1.0)
            };
            JsonValue::Float(val)
        }
        FinalColSpec::StringJoin { map_idx, sep, .. } => match acc.get(*map_idx) {
            Some(DremelAcc::Array(vals)) => {
                let parts: Vec<String> = vals
                    .iter()
                    .filter(|v| !matches!(v, JsonValue::Null))
                    .map(json_val_to_string)
                    .collect();
                JsonValue::String(parts.join(sep))
            }
            _ => JsonValue::String(String::new()),
        },
        FinalColSpec::TopK { map_idx, k, .. } => match acc.get(*map_idx) {
            Some(DremelAcc::FreqMap(freq)) => {
                let mut items: Vec<(&String, &u64)> = freq.iter().collect();
                items.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
                JsonValue::Array(
                    items
                        .into_iter()
                        .take(*k)
                        .map(|(s, _)| JsonValue::String(s.clone()))
                        .collect(),
                )
            }
            _ => JsonValue::Array(Vec::new()),
        },
        FinalColSpec::Bivar { cov_idx, kind, .. } => match acc.get(*cov_idx) {
            Some(DremelAcc::PebayCov {
                n,
                m2_x,
                m2_y,
                c_xy,
                ..
            }) => match kind {
                BivarKind::CovarPop => {
                    if *n == 0 {
                        JsonValue::Null
                    } else {
                        JsonValue::Float(*c_xy / (*n as f64))
                    }
                }
                BivarKind::CovarSamp => {
                    if *n < 2 {
                        JsonValue::Null
                    } else {
                        JsonValue::Float(*c_xy / ((*n - 1) as f64))
                    }
                }
                BivarKind::Corr => {
                    if *n < 2 {
                        JsonValue::Null
                    } else {
                        let denom = (m2_x.max(0.0) * m2_y.max(0.0)).sqrt();
                        if denom == 0.0 || !denom.is_finite() {
                            JsonValue::Null
                        } else {
                            JsonValue::Float((*c_xy / denom).clamp(-1.0, 1.0))
                        }
                    }
                }
            },
            _ => JsonValue::Null,
        },
        FinalColSpec::WeightedQuantile {
            map_idx, q_frac, ..
        } => match acc.get(*map_idx) {
            Some(DremelAcc::WeightedPairs(m)) if !m.is_empty() => {
                let mut pairs: Vec<(f64, f64)> = m.values().copied().collect();
                crate::query::executor::weighted_exact_quantile(&mut pairs, *q_frac)
                    .map(JsonValue::Float)
                    .unwrap_or(JsonValue::Null)
            }
            _ => JsonValue::Null,
        },
        FinalColSpec::WeightedQuantiles {
            map_idx, q_fracs, ..
        } => match acc.get(*map_idx) {
            Some(DremelAcc::WeightedPairs(m)) if !m.is_empty() => {
                let mut pairs: Vec<(f64, f64)> = m.values().copied().collect();
                JsonValue::Array(
                    q_fracs
                        .iter()
                        .map(|&q| {
                            crate::query::executor::weighted_exact_quantile(&mut pairs, q)
                                .map(JsonValue::Float)
                                .unwrap_or(JsonValue::Null)
                        })
                        .collect(),
                )
            }
            _ => JsonValue::Array(vec![JsonValue::Null; q_fracs.len()]),
        },
        FinalColSpec::AvgForEach {
            sum_idx, cnt_idx, ..
        } => {
            let sums = match acc.get(*sum_idx) {
                Some(DremelAcc::ForEachCells(cells)) => cells.as_slice(),
                _ => &[],
            };
            let cnts = match acc.get(*cnt_idx) {
                Some(DremelAcc::ForEachCells(cells)) => cells.as_slice(),
                _ => &[],
            };
            let n = sums.len().max(cnts.len());
            let mut out = Vec::with_capacity(n);
            for i in 0..n {
                let c = cnts.get(i).and_then(|v| v.as_i64()).unwrap_or(0);
                if c <= 0 {
                    out.push(JsonValue::Null);
                } else {
                    let s = sums.get(i).and_then(|v| v.as_f64()).unwrap_or(0.0);
                    out.push(JsonValue::Float(s / (c as f64)));
                }
            }
            JsonValue::Array(out)
        }
        FinalColSpec::PostExpr { expr, .. } => {
            eval_having_val_guarded(expr, acc, plan, active_specs, depth + 1)
        }
        FinalColSpec::DeferredNull { .. } => JsonValue::Null,
    };
    if track_cycle && let Some(idx) = spec_idx {
        active_specs.remove(&idx);
    }
    out
}

fn json_val_is_truthy(v: &JsonValue) -> bool {
    match v {
        JsonValue::Bool(b) => *b,
        JsonValue::Int(i) => *i != 0,
        JsonValue::Float(f) => *f != 0.0 && !f.is_nan(),
        _ => false,
    }
}

fn json_val_to_string(v: &JsonValue) -> String {
    match v {
        JsonValue::String(s) => s.clone(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format!("{f}"),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Null => String::new(),
        other => other.to_canonical_string(),
    }
}

fn eval_dremel_cast(v: JsonValue, target_type: &str) -> JsonValue {
    if matches!(v, JsonValue::Null) {
        return JsonValue::Null;
    }
    let mut t = target_type.trim().to_ascii_uppercase();
    while let Some(inner) = t
        .strip_prefix("NULLABLE(")
        .or_else(|| t.strip_prefix("LOWCARDINALITY("))
        .and_then(|s| s.strip_suffix(')'))
    {
        t = inner.trim().to_string();
    }
    if matches!(
        t.as_str(),
        "FLOAT" | "FLOAT32" | "FLOAT64" | "DOUBLE" | "DOUBLE PRECISION" | "REAL"
    ) || t.starts_with("DECIMAL")
        || t.starts_with("NUMERIC")
    {
        return match v {
            JsonValue::Bool(b) => JsonValue::Float(if b { 1.0 } else { 0.0 }),
            other => other
                .as_f64()
                .map(JsonValue::Float)
                .unwrap_or(JsonValue::Null),
        };
    }
    if matches!(
        t.as_str(),
        "INT"
            | "INTEGER"
            | "BIGINT"
            | "SMALLINT"
            | "TINYINT"
            | "INT8"
            | "INT16"
            | "INT32"
            | "INT64"
            | "UINT8"
            | "UINT16"
            | "UINT32"
            | "UINT64"
    ) {
        return match v {
            JsonValue::Int(i) => JsonValue::Int(i),
            JsonValue::Float(f) if f.is_finite() => JsonValue::Int(f as i64),
            JsonValue::Bool(b) => JsonValue::Int(i64::from(b)),
            JsonValue::String(s) => s
                .trim()
                .parse::<i64>()
                .map(JsonValue::Int)
                .or_else(|_| {
                    s.trim()
                        .parse::<f64>()
                        .map(|f| JsonValue::Int(f as i64))
                })
                .unwrap_or(JsonValue::Null),
            _ => JsonValue::Null,
        };
    }
    if matches!(t.as_str(), "BOOL" | "BOOLEAN") {
        return JsonValue::Bool(match v {
            JsonValue::Bool(b) => b,
            JsonValue::Int(i) => i != 0,
            JsonValue::Float(f) => f != 0.0 && !f.is_nan(),
            JsonValue::String(s) => matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "1" | "t" | "yes"),
            _ => false,
        });
    }
    if matches!(t.as_str(), "STRING" | "TEXT" | "UUID")
        || t.starts_with("VARCHAR")
        || t.starts_with("CHAR")
    {
        return JsonValue::String(json_val_to_string(&v));
    }
    v
}

fn eval_dremel_scalar_fn(name: &str, args: Vec<JsonValue>) -> JsonValue {
    match name {
        "COALESCE" | "IFNULL" | "NVL" => args
            .into_iter()
            .find(|v| !matches!(v, JsonValue::Null))
            .unwrap_or(JsonValue::Null),
        "NULLIF" => {
            if args.len() < 2 {
                return args.into_iter().next().unwrap_or(JsonValue::Null);
            }
            if !matches!(args[0], JsonValue::Null)
                && !matches!(args[1], JsonValue::Null)
                && cell_sort_cmp(&args[0], &args[1]) == std::cmp::Ordering::Equal
            {
                JsonValue::Null
            } else {
                args.into_iter().next().unwrap_or(JsonValue::Null)
            }
        }
        "ROUND" => {
            let Some(f) = args.first().and_then(|v| v.as_f64()) else {
                return JsonValue::Null;
            };
            let digits = args.get(1).and_then(|v| v.as_i64()).unwrap_or(0).clamp(-12, 12) as i32;
            if digits == 0 {
                JsonValue::Float(f.round())
            } else {
                let scale = 10f64.powi(digits);
                JsonValue::Float((f * scale).round() / scale)
            }
        }
        "ABS" => match args.first() {
            Some(JsonValue::Int(i)) => JsonValue::Int(i.saturating_abs()),
            Some(v) => v.as_f64().map(|f| JsonValue::Float(f.abs())).unwrap_or(JsonValue::Null),
            None => JsonValue::Null,
        },
        "FLOOR" => args
            .first()
            .and_then(|v| v.as_f64())
            .map(|f| JsonValue::Float(f.floor()))
            .unwrap_or(JsonValue::Null),
        "CEIL" | "CEILING" => args
            .first()
            .and_then(|v| v.as_f64())
            .map(|f| JsonValue::Float(f.ceil()))
            .unwrap_or(JsonValue::Null),
        "SQRT" => args
            .first()
            .and_then(|v| v.as_f64())
            .filter(|f| *f >= 0.0)
            .map(|f| JsonValue::Float(f.sqrt()))
            .unwrap_or(JsonValue::Null),
        "LN" | "LOG" => args
            .first()
            .and_then(|v| v.as_f64())
            .filter(|f| *f > 0.0)
            .map(|f| JsonValue::Float(f.ln()))
            .unwrap_or(JsonValue::Null),
        "LOG10" => args
            .first()
            .and_then(|v| v.as_f64())
            .filter(|f| *f > 0.0)
            .map(|f| JsonValue::Float(f.log10()))
            .unwrap_or(JsonValue::Null),
        "EXP" => args
            .first()
            .and_then(|v| v.as_f64())
            .map(|f| JsonValue::Float(f.exp()))
            .unwrap_or(JsonValue::Null),
        "POW" | "POWER" => {
            if let (Some(a), Some(b)) = (
                args.first().and_then(|v| v.as_f64()),
                args.get(1).and_then(|v| v.as_f64()),
            ) {
                let res = a.powf(b);
                if res.is_finite() {
                    JsonValue::Float(res)
                } else {
                    JsonValue::Null
                }
            } else {
                JsonValue::Null
            }
        }
        "GREATEST" => {
            let mut best: Option<JsonValue> = None;
            for v in args {
                if matches!(v, JsonValue::Null) {
                    continue;
                }
                if best
                    .as_ref()
                    .is_none_or(|b| cell_sort_cmp(&v, b) == std::cmp::Ordering::Greater)
                {
                    best = Some(v);
                }
            }
            best.unwrap_or(JsonValue::Null)
        }
        "LEAST" => {
            let mut best: Option<JsonValue> = None;
            for v in args {
                if matches!(v, JsonValue::Null) {
                    continue;
                }
                if best
                    .as_ref()
                    .is_none_or(|b| cell_sort_cmp(&v, b) == std::cmp::Ordering::Less)
                {
                    best = Some(v);
                }
            }
            best.unwrap_or(JsonValue::Null)
        }
        "TOFLOAT64" | "TOFLOAT32" | "TOFLOAT64ORNULL" => args
            .into_iter()
            .next()
            .map(|v| eval_dremel_cast(v, "FLOAT64"))
            .unwrap_or(JsonValue::Null),
        "TOFLOAT64ORZERO" => args
            .into_iter()
            .next()
            .and_then(|v| eval_dremel_cast(v, "FLOAT64").as_f64())
            .map(JsonValue::Float)
            .unwrap_or(JsonValue::Float(0.0)),
        "TOINT64" | "TOINT32" | "TOUINT64" | "TOINT64ORNULL" => args
            .into_iter()
            .next()
            .map(|v| eval_dremel_cast(v, "INT64"))
            .unwrap_or(JsonValue::Null),
        "TOINT64ORZERO" => args
            .into_iter()
            .next()
            .and_then(|v| eval_dremel_cast(v, "INT64").as_i64())
            .map(JsonValue::Int)
            .unwrap_or(JsonValue::Int(0)),
        "TOSTRING" => args
            .into_iter()
            .next()
            .map(|v| eval_dremel_cast(v, "STRING"))
            .unwrap_or(JsonValue::Null),
        "LOWER" | "LOWERUTF8" => args
            .first()
            .filter(|v| !matches!(v, JsonValue::Null))
            .map(|v| JsonValue::String(json_val_to_string(v).to_lowercase()))
            .unwrap_or(JsonValue::Null),
        "UPPER" | "UPPERUTF8" => args
            .first()
            .filter(|v| !matches!(v, JsonValue::Null))
            .map(|v| JsonValue::String(json_val_to_string(v).to_uppercase()))
            .unwrap_or(JsonValue::Null),
        "TRIM" => args
            .first()
            .filter(|v| !matches!(v, JsonValue::Null))
            .map(|v| JsonValue::String(json_val_to_string(v).trim().to_string()))
            .unwrap_or(JsonValue::Null),
        "LENGTH" | "LEN" => match args.first() {
            Some(JsonValue::Array(a)) => JsonValue::Int(a.len() as i64),
            Some(JsonValue::Null) | None => JsonValue::Null,
            Some(v) => JsonValue::Int(json_val_to_string(v).chars().count() as i64),
        },
        "ARRAYLENGTH" | "ARRAY_LENGTH" => match args.first() {
            Some(JsonValue::Array(a)) => JsonValue::Int(a.len() as i64),
            _ => JsonValue::Int(0),
        },
        "ARRAYSORT" | "ARRAY_SORT" => match args.into_iter().next() {
            Some(JsonValue::Array(mut a)) => {
                a.sort_by(cell_sort_cmp);
                JsonValue::Array(a)
            }
            Some(other) => other,
            None => JsonValue::Array(Vec::new()),
        },
        "ARRAYDISTINCT" | "ARRAY_DISTINCT" => match args.into_iter().next() {
            Some(JsonValue::Array(a)) => {
                let mut seen = HashSet::new();
                let mut out = Vec::with_capacity(a.len());
                for item in a {
                    if seen.insert(item.to_canonical_string()) {
                        out.push(item);
                    }
                }
                JsonValue::Array(out)
            }
            Some(other) => other,
            None => JsonValue::Array(Vec::new()),
        },
        "ARRAYREVERSE" | "ARRAY_REVERSE" => match args.into_iter().next() {
            Some(JsonValue::Array(mut a)) => {
                a.reverse();
                JsonValue::Array(a)
            }
            Some(other) => other,
            None => JsonValue::Array(Vec::new()),
        },
        "ARRAYCONCAT" | "ARRAY_CONCAT" => {
            let mut out = Vec::new();
            for v in args {
                if let JsonValue::Array(a) = v {
                    out.extend(a);
                }
            }
            JsonValue::Array(out)
        }
        "ARRAYSLICE" | "ARRAY_SLICE" => {
            let Some(JsonValue::Array(a)) = args.first() else {
                return JsonValue::Array(Vec::new());
            };
            let len = a.len() as i64;
            let offset_raw = args.get(1).and_then(|v| v.as_i64()).unwrap_or(1);
            let start = if offset_raw > 0 {
                (offset_raw - 1).min(len) as usize
            } else if offset_raw < 0 {
                (len + offset_raw).max(0).min(len) as usize
            } else {
                0
            };
            let take = args
                .get(2)
                .and_then(|v| v.as_i64())
                .map(|n| n.max(0) as usize)
                .unwrap_or(a.len().saturating_sub(start));
            JsonValue::Array(a.iter().skip(start).take(take).cloned().collect())
        }
        "CONCAT" => {
            if args.iter().any(|v| matches!(v, JsonValue::Null)) {
                return JsonValue::Null;
            }
            let mut s = String::new();
            for v in &args {
                s.push_str(&json_val_to_string(v));
            }
            JsonValue::String(s)
        }
        "STARTSWITH" | "STARTS_WITH" => {
            if args.len() < 2 || matches!(args[0], JsonValue::Null) || matches!(args[1], JsonValue::Null) {
                return JsonValue::Bool(false);
            }
            JsonValue::Bool(json_val_to_string(&args[0]).starts_with(&json_val_to_string(&args[1])))
        }
        "ENDSWITH" | "ENDS_WITH" => {
            if args.len() < 2 || matches!(args[0], JsonValue::Null) || matches!(args[1], JsonValue::Null) {
                return JsonValue::Bool(false);
            }
            JsonValue::Bool(json_val_to_string(&args[0]).ends_with(&json_val_to_string(&args[1])))
        }
        "CONTAINS" => {
            if args.len() < 2 || matches!(args[0], JsonValue::Null) || matches!(args[1], JsonValue::Null) {
                return JsonValue::Bool(false);
            }
            JsonValue::Bool(json_val_to_string(&args[0]).contains(&json_val_to_string(&args[1])))
        }
        "SUBSTR" | "SUBSTRING" => {
            if args.len() < 2 || matches!(args[0], JsonValue::Null) {
                return JsonValue::Null;
            }
            let s = json_val_to_string(&args[0]);
            let start = args[1].as_i64().unwrap_or(1).max(1) as usize - 1;
            let len_opt = args.get(2).and_then(|v| v.as_i64()).map(|n| n.max(0) as usize);
            let chars: Vec<char> = s.chars().collect();
            if start >= chars.len() {
                JsonValue::String(String::new())
            } else {
                let end = len_opt
                    .map(|l| start.saturating_add(l).min(chars.len()))
                    .unwrap_or(chars.len());
                JsonValue::String(chars[start..end].iter().collect())
            }
        }
        _ => JsonValue::Null,
    }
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
        Expr::Column(c) => {
            if let Some((idx, sp)) = plan
                .final_specs
                .iter()
                .enumerate()
                .find(|(_, sp)| sp.name().eq_ignore_ascii_case(c))
            {
                return eval_final_spec_guarded(Some(idx), sp, acc, plan, active_specs, depth + 1);
            }
            let low = c.to_ascii_lowercase();
            plan.group_key_map
                .iter()
                .find(|(k, _)| k == &low)
                .and_then(|(_, mi)| acc.get(*mi).map(|a| a.as_cell().clone()))
                .unwrap_or(JsonValue::Null)
        }
        Expr::JsonExtract { .. } => canonical_expr_key(e)
            .and_then(|ck| {
                plan.group_key_map
                    .iter()
                    .find(|(k, _)| k == &ck)
                    .and_then(|(_, mi)| acc.get(*mi).map(|a| a.as_cell().clone()))
            })
            .unwrap_or(JsonValue::Null),
        Expr::CountDistinct(inner) => canonical_expr_key(inner)
            .and_then(|s| {
                let key = format!("COUNT_DISTINCT({s})");
                plan.having_aggs
                    .iter()
                    .find(|(k, _)| k == &key)
                    .map(|(_, sp)| {
                        eval_final_spec_guarded(None, sp, acc, plan, active_specs, depth + 1)
                    })
            })
            .unwrap_or(JsonValue::Null),
        Expr::Function { name, args } => {
            if is_dremel_leaf_agg_name(name.as_str()) {
                return normalize_agg_key(name, args)
                    .and_then(|key| {
                        plan.having_aggs
                            .iter()
                            .find(|(k, _)| k == &key)
                            .map(|(_, sp)| {
                                eval_final_spec_guarded(
                                    None,
                                    sp,
                                    acc,
                                    plan,
                                    active_specs,
                                    depth + 1,
                                )
                            })
                    })
                    .unwrap_or(JsonValue::Null);
            }
            // Check if this non-aggregate function expression is a projected/hidden GROUP BY key!
            if let Some(ck) = canonical_expr_key(e)
                && let Some((_, mi)) = plan.group_key_map.iter().find(|(k, _)| k == &ck)
                && let Some(a) = acc.get(*mi)
            {
                return a.as_cell().clone();
            }
            // Short-circuit `IF(cond, then_val, else_val)` so untaken branch avoids div-by-zero
            if name.eq_ignore_ascii_case("IF") && args.len() >= 3 {
                let cond = eval_having_val_guarded(&args[0], acc, plan, active_specs, depth + 1);
                return if json_val_is_truthy(&cond) {
                    eval_having_val_guarded(&args[1], acc, plan, active_specs, depth + 1)
                } else {
                    eval_having_val_guarded(&args[2], acc, plan, active_specs, depth + 1)
                };
            }
            let eval_args: Vec<JsonValue> = args
                .iter()
                .map(|a| eval_having_val_guarded(a, acc, plan, active_specs, depth + 1))
                .collect();
            eval_dremel_scalar_fn(&name.to_ascii_uppercase(), eval_args)
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            for (cond, val) in branches {
                let cv = eval_having_val_guarded(cond, acc, plan, active_specs, depth + 1);
                if json_val_is_truthy(&cv) {
                    return eval_having_val_guarded(val, acc, plan, active_specs, depth + 1);
                }
            }
            match else_expr {
                Some(el) => eval_having_val_guarded(el, acc, plan, active_specs, depth + 1),
                None => JsonValue::Null,
            }
        }
        Expr::Cast { expr, target_type } => {
            let v = eval_having_val_guarded(expr, acc, plan, active_specs, depth + 1);
            eval_dremel_cast(v, target_type)
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => {
            let v = eval_having_val_guarded(expr, acc, plan, active_specs, depth + 1);
            let lo = eval_having_val_guarded(low, acc, plan, active_specs, depth + 1);
            let hi = eval_having_val_guarded(high, acc, plan, active_specs, depth + 1);
            if matches!(v, JsonValue::Null)
                || matches!(lo, JsonValue::Null)
                || matches!(hi, JsonValue::Null)
            {
                return JsonValue::Null;
            }
            let inside = cell_sort_cmp(&v, &lo) != std::cmp::Ordering::Less
                && cell_sort_cmp(&v, &hi) != std::cmp::Ordering::Greater;
            JsonValue::Bool(if *negated { !inside } else { inside })
        }
        Expr::InList { expr, list } => {
            let v = eval_having_val_guarded(expr, acc, plan, active_specs, depth + 1);
            if matches!(v, JsonValue::Null) {
                return JsonValue::Null;
            }
            let found = list.iter().any(|lit| {
                let lv = eval_having_val_guarded(
                    &Expr::Literal(lit.clone()),
                    acc,
                    plan,
                    active_specs,
                    depth + 1,
                );
                !matches!(lv, JsonValue::Null)
                    && cell_sort_cmp(&v, &lv) == std::cmp::Ordering::Equal
            });
            JsonValue::Bool(found)
        }
        Expr::NotInList { expr, list } => {
            let v = eval_having_val_guarded(expr, acc, plan, active_specs, depth + 1);
            if matches!(v, JsonValue::Null) {
                return JsonValue::Null;
            }
            let found = list.iter().any(|lit| {
                let lv = eval_having_val_guarded(
                    &Expr::Literal(lit.clone()),
                    acc,
                    plan,
                    active_specs,
                    depth + 1,
                );
                !matches!(lv, JsonValue::Null)
                    && cell_sort_cmp(&v, &lv) == std::cmp::Ordering::Equal
            });
            JsonValue::Bool(!found)
        }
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
                        JsonValue::Bool(json_val_is_truthy(&lv) && json_val_is_truthy(&rv))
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
                BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
                    let (Some(a), Some(b)) = (lv.as_f64(), rv.as_f64()) else {
                        return JsonValue::Null;
                    };
                    match op {
                        BinOp::Add => JsonValue::Float(a + b),
                        BinOp::Sub => JsonValue::Float(a - b),
                        BinOp::Mul => JsonValue::Float(a * b),
                        BinOp::Div if b != 0.0 => JsonValue::Float(a / b),
                        BinOp::Mod if b != 0.0 => JsonValue::Float(a % b),
                        _ => JsonValue::Null,
                    }
                }
                BinOp::Concat => {
                    if matches!(lv, JsonValue::Null) || matches!(rv, JsonValue::Null) {
                        return JsonValue::Null;
                    }
                    JsonValue::String(format!("{}{}", json_val_to_string(&lv), json_val_to_string(&rv)))
                }
                BinOp::Like | BinOp::ILike | BinOp::NotLike | BinOp::NotILike => {
                    if matches!(lv, JsonValue::Null) || matches!(rv, JsonValue::Null) {
                        return JsonValue::Null;
                    }
                    let hay = json_val_to_string(&lv);
                    let pat = json_val_to_string(&rv);
                    let ci = matches!(op, BinOp::ILike | BinOp::NotILike);
                    let matched = dremel_sql_like_match(&hay, &pat, ci);
                    let negated = matches!(op, BinOp::NotLike | BinOp::NotILike);
                    JsonValue::Bool(if negated { !matched } else { matched })
                }
                BinOp::Regex | BinOp::IRegex | BinOp::NotRegex | BinOp::NotIRegex => {
                    if matches!(lv, JsonValue::Null) || matches!(rv, JsonValue::Null) {
                        return JsonValue::Null;
                    }
                    let hay = json_val_to_string(&lv);
                    let pat = json_val_to_string(&rv);
                    let ci = matches!(op, BinOp::IRegex | BinOp::NotIRegex);
                    let matched = if ci {
                        hay.to_lowercase().contains(&pat.to_lowercase())
                    } else {
                        hay.contains(&pat)
                    };
                    let negated = matches!(op, BinOp::NotRegex | BinOp::NotIRegex);
                    JsonValue::Bool(if negated { !matched } else { matched })
                }
            }
        }
        _ => JsonValue::Null,
    }
}

fn dremel_sql_like_match(text: &str, pattern: &str, case_insensitive: bool) -> bool {
    let t: Vec<char> = if case_insensitive {
        text.to_lowercase().chars().collect()
    } else {
        text.chars().collect()
    };
    let p: Vec<char> = if case_insensitive {
        pattern.to_lowercase().chars().collect()
    } else {
        pattern.chars().collect()
    };
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None, 0usize);
    while ti < t.len() {
        if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
        } else if pi < p.len() && p[pi] == '%' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
        } else if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

/// Split a top-level `UNION [ALL|DISTINCT] | INTERSECT | EXCEPT` query into `(op, branch_sql)`
/// segments ignoring quoted strings and parenthesized subqueries, then execute each branch via
/// full Coordinator scatter-gather and combine rows with exact SQL set semantics!
fn execute_distributed_set_op(
    state: &CoordinatorState,
    sql_text: &str,
    fwd_hdrs: &[(String, String)],
    start: Instant,
    subquery_depth: usize,
) -> std::result::Result<MergedQueryResult, (u16, String)> {
    use crate::query::ast::SetOpKind;
    let trimmed = sql_text.trim().trim_end_matches(';');
    let bytes = trimmed.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut depth = 0usize;
    let mut parts: Vec<(Option<SetOpKind>, String)> = Vec::new();
    let mut seg_start = 0usize;
    let mut pending_op: Option<SetOpKind> = None;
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
        if in_double {
            if b == b'"' {
                if i + 1 < bytes.len() && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 && (i == 0 || bytes[i - 1].is_ascii_whitespace()) => {
                let rem = &trimmed[i..];
                let kw = |k: &str| {
                    rem.len() > k.len()
                        && rem[..k.len()].eq_ignore_ascii_case(k)
                        && rem.as_bytes()[k.len()].is_ascii_whitespace()
                };
                let matched = if kw("UNION") {
                    let after = rem[5..].trim_start();
                    let advance_base = 5 + (rem.len() - 5 - after.len());
                    if after.len() > 3
                        && after[..3].eq_ignore_ascii_case("ALL")
                        && after.as_bytes()[3].is_ascii_whitespace()
                    {
                        Some((SetOpKind::UnionAll, advance_base + 3))
                    } else if after.len() > 8
                        && after[..8].eq_ignore_ascii_case("DISTINCT")
                        && after.as_bytes()[8].is_ascii_whitespace()
                    {
                        Some((SetOpKind::Union, advance_base + 8))
                    } else {
                        Some((SetOpKind::Union, 5))
                    }
                } else if kw("INTERSECT") {
                    Some((SetOpKind::Intersect, 9))
                } else if kw("EXCEPT") {
                    Some((SetOpKind::Except, 6))
                } else {
                    None
                };
                if let Some((op, adv)) = matched {
                    parts.push((pending_op, trimmed[seg_start..i].trim().to_string()));
                    pending_op = Some(op);
                    i += adv;
                    seg_start = i;
                    continue;
                }
            }
            _ => {}
        }
        i += 1;
    }
    parts.push((pending_op, trimmed[seg_start..].trim().to_string()));
    if parts.len() < 2 {
        return Err((400, "malformed distributed set operation".into()));
    }

    let mut columns: Vec<String> = Vec::new();
    let mut rows: Vec<JsonValue> = Vec::new();
    let mut total_shards = 0usize;
    let mut total_scanned = 0i64;
    let mut total_pruned = 0i64;

    for (idx, (op_opt, branch_sql)) in parts.into_iter().enumerate() {
        let b_res = execute_scatter_gather_sql_depth(
            state,
            &branch_sql,
            None,
            fwd_hdrs,
            subquery_depth + 1,
        )?;
        total_shards = total_shards.max(b_res.shards_queried);
        total_scanned += b_res.segments_scanned;
        total_pruned += b_res.segments_pruned;
        if idx == 0 {
            columns = b_res.columns;
            rows = b_res.rows;
            continue;
        }
        let op = op_opt.unwrap_or(SetOpKind::UnionAll);
        match op {
            SetOpKind::UnionAll => {
                rows.extend(b_res.rows);
            }
            SetOpKind::Union => {
                let mut seen: HashSet<String> = rows.iter().map(|r| r.to_canonical_string()).collect();
                let mut deduped = Vec::with_capacity(rows.len() + b_res.rows.len());
                let mut left_seen = HashSet::with_capacity(rows.len());
                for r in rows {
                    if left_seen.insert(r.to_canonical_string()) {
                        deduped.push(r);
                    }
                }
                for r in b_res.rows {
                    if seen.insert(r.to_canonical_string()) {
                        deduped.push(r);
                    }
                }
                rows = deduped;
            }
            SetOpKind::Intersect => {
                let right_set: HashSet<String> =
                    b_res.rows.iter().map(|r| r.to_canonical_string()).collect();
                let mut seen = HashSet::new();
                rows.retain(|r| {
                    let k = r.to_canonical_string();
                    right_set.contains(&k) && seen.insert(k)
                });
            }
            SetOpKind::Except => {
                let right_set: HashSet<String> =
                    b_res.rows.iter().map(|r| r.to_canonical_string()).collect();
                let mut seen = HashSet::new();
                rows.retain(|r| {
                    let k = r.to_canonical_string();
                    !right_set.contains(&k) && seen.insert(k)
                });
            }
        }
    }

    Ok(MergedQueryResult {
        columns,
        rows,
        rows_as_arrays: false,
        shards_queried: total_shards,
        segments_scanned: total_scanned,
        segments_pruned: total_pruned,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    })
}

fn eval_dremel_having(
    e: &crate::query::ast::Expr,
    acc: &[DremelAcc],
    plan: &DremelPlan,
) -> bool {
    let mut active = std::collections::HashSet::new();
    json_val_is_truthy(&eval_having_val_guarded(e, acc, plan, &mut active, 0))
}

// ── Derived-Table Subquery Engine (`SELECT ... FROM (<inner SELECT>) [AS alias]`) ───────────
// Executes `<inner SELECT>` through Coordinator distributed scatter-gather (supporting full
// Dremel MapReduce, single-shard routing, nested derived tables, etc.), then evaluates the
// outer `SELECT` (WHERE / GROUP BY / AVG / STDDEV / VAR / MIN / MAX / COUNT / P25..P99 /
// HAVING / DISTINCT / ORDER BY / OFFSET / LIMIT) directly in memory over the merged rows.

fn can_exec_derived_subquery(sel: &crate::query::ast::SelectStmt) -> bool {
    use crate::query::ast::{SelectItem, TableRef};
    if !matches!(sel.from, TableRef::Subquery(_)) {
        return false;
    }
    if !sel.joins.is_empty()
        || !sel.ctes.is_empty()
        || !sel.array_joins.is_empty()
        || !sel.set_ops.is_empty()
        || sel.with_rollup
        || sel.limit_by.is_some()
        || select_has_any_subquery(sel)
    {
        return false;
    }
    if sel
        .where_clause
        .as_ref()
        .is_some_and(expr_has_unmergeable_agg)
        || sel.having.as_ref().is_some_and(expr_has_unmergeable_agg)
        || sel.group_by_exprs.iter().any(expr_has_unmergeable_agg)
        || sel
            .order_by
            .iter()
            .any(|ob| ob.expr.as_ref().is_some_and(expr_has_unmergeable_agg))
    {
        return false;
    }
    for p in &sel.projections {
        if let SelectItem::Expr { expr, .. } = p
            && expr_has_unmergeable_agg(expr)
        {
            return false;
        }
    }
    true
}

/// Extract the exact verbatim inner SQL inside top-level `FROM (<inner SQL>)` while respecting
/// single/double quotes, SQL line/block comments, and nested parentheses.
fn extract_derived_subquery_sql(sql: &str) -> Option<String> {
    let bytes = sql.as_bytes();
    let n = bytes.len();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut in_line_comment = false;
    let mut in_block_comment = false;

    let is_ident = |b: u8| b.is_ascii_alphanumeric() || b == b'_';

    let mut open_paren_pos: Option<usize> = None;
    while i < n {
        let b = bytes[i];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
            } else {
                i += 1;
            }
            continue;
        }
        if in_single {
            if b == b'\\' && i + 1 < n {
                i += 2;
                continue;
            }
            if b == b'\'' {
                if i + 1 < n && bytes[i + 1] == b'\'' {
                    i += 2;
                    continue;
                }
                in_single = false;
            }
            i += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if i + 1 < n && bytes[i + 1] == b'"' {
                    i += 2;
                    continue;
                }
                in_double = false;
            }
            i += 1;
            continue;
        }
        if b == b'-' && i + 1 < n && bytes[i + 1] == b'-' {
            in_line_comment = true;
            i += 2;
            continue;
        }
        if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => {
                let prev_ok = i == 0 || !is_ident(bytes[i - 1]);
                if prev_ok
                    && i + 4 <= n
                    && sql[i..i + 4].eq_ignore_ascii_case("FROM")
                    && (i + 4 == n || !is_ident(bytes[i + 4]))
                {
                    // Skip whitespace & comments after FROM to locate `(`.
                    let mut j = i + 4;
                    while j < n {
                        if bytes[j].is_ascii_whitespace() {
                            j += 1;
                        } else if bytes[j] == b'-' && j + 1 < n && bytes[j + 1] == b'-' {
                            j += 2;
                            while j < n && bytes[j] != b'\n' {
                                j += 1;
                            }
                        } else if bytes[j] == b'/' && j + 1 < n && bytes[j + 1] == b'*' {
                            j += 2;
                            while j + 1 < n && !(bytes[j] == b'*' && bytes[j + 1] == b'/') {
                                j += 1;
                            }
                            j = (j + 2).min(n);
                        } else {
                            break;
                        }
                    }
                    if j < n && bytes[j] == b'(' {
                        open_paren_pos = Some(j);
                        break;
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    let start_paren = open_paren_pos?;
    let inner_start = start_paren + 1;
    let mut k = inner_start;
    let mut sub_depth = 1usize;
    in_single = false;
    in_double = false;
    in_line_comment = false;
    in_block_comment = false;

    while k < n {
        let b = bytes[k];
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            k += 1;
            continue;
        }
        if in_block_comment {
            if b == b'*' && k + 1 < n && bytes[k + 1] == b'/' {
                in_block_comment = false;
                k += 2;
            } else {
                k += 1;
            }
            continue;
        }
        if in_single {
            if b == b'\\' && k + 1 < n {
                k += 2;
                continue;
            }
            if b == b'\'' {
                if k + 1 < n && bytes[k + 1] == b'\'' {
                    k += 2;
                    continue;
                }
                in_single = false;
            }
            k += 1;
            continue;
        }
        if in_double {
            if b == b'"' {
                if k + 1 < n && bytes[k + 1] == b'"' {
                    k += 2;
                    continue;
                }
                in_double = false;
            }
            k += 1;
            continue;
        }
        if b == b'-' && k + 1 < n && bytes[k + 1] == b'-' {
            in_line_comment = true;
            k += 2;
            continue;
        }
        if b == b'/' && k + 1 < n && bytes[k + 1] == b'*' {
            in_block_comment = true;
            k += 2;
            continue;
        }
        match b {
            b'\'' => in_single = true,
            b'"' => in_double = true,
            b'(' => sub_depth += 1,
            b')' => {
                sub_depth -= 1;
                if sub_depth == 0 {
                    let inner = sql[inner_start..k].trim();
                    return if inner.is_empty() {
                        None
                    } else {
                        Some(inner.to_string())
                    };
                }
            }
            _ => {}
        }
        k += 1;
    }
    None
}

fn sql_like_match(text: &str, pattern: &str, case_insensitive: bool) -> bool {
    let t: Vec<char> = if case_insensitive {
        text.to_lowercase().chars().collect()
    } else {
        text.chars().collect()
    };
    let p: Vec<char> = if case_insensitive {
        pattern.to_lowercase().chars().collect()
    } else {
        pattern.chars().collect()
    };
    let (mut ti, mut pi) = (0usize, 0usize);
    let (mut star_pi, mut star_ti) = (None::<usize>, 0usize);
    while ti < t.len() {
        if pi < p.len() && p[pi] == '\\' && pi + 1 < p.len() {
            if t[ti] == p[pi + 1] {
                ti += 1;
                pi += 2;
                continue;
            }
        } else if pi < p.len() && (p[pi] == '_' || p[pi] == t[ti]) {
            ti += 1;
            pi += 1;
            continue;
        } else if pi < p.len() && p[pi] == '%' {
            star_pi = Some(pi);
            star_ti = ti;
            pi += 1;
            continue;
        }
        if let Some(sp) = star_pi {
            pi = sp + 1;
            star_ti += 1;
            ti = star_ti;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == '%' {
        pi += 1;
    }
    pi == p.len()
}

fn eval_derived_binop(op: crate::query::ast::BinOp, lv: JsonValue, rv: JsonValue) -> JsonValue {
    use crate::query::ast::BinOp;
    match op {
        BinOp::And => {
            if matches!(lv, JsonValue::Bool(false)) || matches!(rv, JsonValue::Bool(false)) {
                JsonValue::Bool(false)
            } else if matches!(lv, JsonValue::Null) || matches!(rv, JsonValue::Null) {
                JsonValue::Null
            } else {
                JsonValue::Bool(json_val_is_truthy(&lv) && json_val_is_truthy(&rv))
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
        BinOp::Like | BinOp::ILike | BinOp::NotLike | BinOp::NotILike => {
            if matches!(lv, JsonValue::Null) || matches!(rv, JsonValue::Null) {
                return JsonValue::Null;
            }
            let s = json_val_to_string(&lv);
            let pat = json_val_to_string(&rv);
            let ci = matches!(op, BinOp::ILike | BinOp::NotILike);
            let matched = sql_like_match(&s, &pat, ci);
            let neg = matches!(op, BinOp::NotLike | BinOp::NotILike);
            JsonValue::Bool(if neg { !matched } else { matched })
        }
        BinOp::Add | BinOp::Sub | BinOp::Mul | BinOp::Div | BinOp::Mod => {
            let (Some(a), Some(b)) = (lv.as_f64(), rv.as_f64()) else {
                return JsonValue::Null;
            };
            match op {
                BinOp::Add => JsonValue::Float(a + b),
                BinOp::Sub => JsonValue::Float(a - b),
                BinOp::Mul => JsonValue::Float(a * b),
                BinOp::Div if b != 0.0 => JsonValue::Float(a / b),
                BinOp::Mod if b != 0.0 => JsonValue::Float(a % b),
                _ => JsonValue::Null,
            }
        }
        BinOp::Concat => {
            if matches!(lv, JsonValue::Null) || matches!(rv, JsonValue::Null) {
                return JsonValue::Null;
            }
            JsonValue::String(format!(
                "{}{}",
                json_val_to_string(&lv),
                json_val_to_string(&rv)
            ))
        }
        _ => JsonValue::Null,
    }
}

fn eval_literal_json(lit: &crate::query::ast::Literal) -> JsonValue {
    use crate::query::ast::Literal;
    match lit {
        Literal::Null => JsonValue::Null,
        Literal::Bool(b) => JsonValue::Bool(*b),
        Literal::Int(i) => JsonValue::Int(*i),
        Literal::Float(f) => JsonValue::Float(*f),
        Literal::Str(s) => JsonValue::String(s.clone()),
    }
}

fn resolve_derived_col_idx(
    col_name: &str,
    from_alias: Option<&str>,
    in_cols: &[String],
) -> Option<usize> {
    if let Some(idx) = in_cols.iter().position(|c| c.eq_ignore_ascii_case(col_name)) {
        return Some(idx);
    }
    if let Some((prefix, field)) = col_name.rsplit_once('.') {
        if from_alias.is_none_or(|al| al.eq_ignore_ascii_case(prefix))
            && let Some(idx) = in_cols.iter().position(|c| c.eq_ignore_ascii_case(field))
        {
            return Some(idx);
        }
        return in_cols.iter().position(|c| c.eq_ignore_ascii_case(field));
    }
    None
}

fn eval_derived_row_expr(
    e: &crate::query::ast::Expr,
    row: &[JsonValue],
    in_cols: &[String],
    from_alias: Option<&str>,
    depth: usize,
) -> JsonValue {
    use crate::query::ast::Expr;
    if depth > 64 {
        return JsonValue::Null;
    }
    match e {
        Expr::Literal(lit) => eval_literal_json(lit),
        Expr::Column(c) => resolve_derived_col_idx(c, from_alias, in_cols)
            .and_then(|idx| row.get(idx).cloned())
            .unwrap_or(JsonValue::Null),
        Expr::JsonExtract { column, path } => resolve_derived_col_idx(column, from_alias, in_cols)
            .and_then(|idx| row.get(idx))
            .and_then(|cell| match cell {
                JsonValue::Object(m) => m.get(path).cloned(),
                JsonValue::String(s) => json::parse(s).ok().and_then(|v| v.get(path).cloned()),
                _ => None,
            })
            .unwrap_or(JsonValue::Null),
        Expr::Function { name, args } => {
            if name.eq_ignore_ascii_case("IF") && args.len() >= 3 {
                let cond = eval_derived_row_expr(&args[0], row, in_cols, from_alias, depth + 1);
                return if json_val_is_truthy(&cond) {
                    eval_derived_row_expr(&args[1], row, in_cols, from_alias, depth + 1)
                } else {
                    eval_derived_row_expr(&args[2], row, in_cols, from_alias, depth + 1)
                };
            }
            let eval_args: Vec<JsonValue> = args
                .iter()
                .map(|a| eval_derived_row_expr(a, row, in_cols, from_alias, depth + 1))
                .collect();
            eval_dremel_scalar_fn(&name.to_ascii_uppercase(), eval_args)
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            for (cond, val) in branches {
                let cv = eval_derived_row_expr(cond, row, in_cols, from_alias, depth + 1);
                if json_val_is_truthy(&cv) {
                    return eval_derived_row_expr(val, row, in_cols, from_alias, depth + 1);
                }
            }
            match else_expr {
                Some(el) => eval_derived_row_expr(el, row, in_cols, from_alias, depth + 1),
                None => JsonValue::Null,
            }
        }
        Expr::Cast { expr, target_type } => {
            let v = eval_derived_row_expr(expr, row, in_cols, from_alias, depth + 1);
            eval_dremel_cast(v, target_type)
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => {
            let v = eval_derived_row_expr(expr, row, in_cols, from_alias, depth + 1);
            let lo = eval_derived_row_expr(low, row, in_cols, from_alias, depth + 1);
            let hi = eval_derived_row_expr(high, row, in_cols, from_alias, depth + 1);
            if matches!(v, JsonValue::Null)
                || matches!(lo, JsonValue::Null)
                || matches!(hi, JsonValue::Null)
            {
                return JsonValue::Null;
            }
            let inside = cell_sort_cmp(&v, &lo) != std::cmp::Ordering::Less
                && cell_sort_cmp(&v, &hi) != std::cmp::Ordering::Greater;
            JsonValue::Bool(if *negated { !inside } else { inside })
        }
        Expr::InList { expr, list } => {
            let v = eval_derived_row_expr(expr, row, in_cols, from_alias, depth + 1);
            if matches!(v, JsonValue::Null) {
                return JsonValue::Null;
            }
            let found = list.iter().any(|lit| {
                let lv = eval_literal_json(lit);
                !matches!(lv, JsonValue::Null)
                    && cell_sort_cmp(&v, &lv) == std::cmp::Ordering::Equal
            });
            JsonValue::Bool(found)
        }
        Expr::NotInList { expr, list } => {
            let v = eval_derived_row_expr(expr, row, in_cols, from_alias, depth + 1);
            if matches!(v, JsonValue::Null) {
                return JsonValue::Null;
            }
            let found = list.iter().any(|lit| {
                let lv = eval_literal_json(lit);
                !matches!(lv, JsonValue::Null)
                    && cell_sort_cmp(&v, &lv) == std::cmp::Ordering::Equal
            });
            JsonValue::Bool(!found)
        }
        Expr::UnaryNeg(x) => match eval_derived_row_expr(x, row, in_cols, from_alias, depth + 1) {
            JsonValue::Int(i) => JsonValue::Int(-i),
            JsonValue::Float(f) => JsonValue::Float(-f),
            _ => JsonValue::Null,
        },
        Expr::Not(x) => match eval_derived_row_expr(x, row, in_cols, from_alias, depth + 1) {
            JsonValue::Bool(b) => JsonValue::Bool(!b),
            _ => JsonValue::Null,
        },
        Expr::IsNull { expr, negated } => {
            let is_n = matches!(
                eval_derived_row_expr(expr, row, in_cols, from_alias, depth + 1),
                JsonValue::Null
            );
            JsonValue::Bool(if *negated { !is_n } else { is_n })
        }
        Expr::Binary { left, op, right } => {
            let lv = eval_derived_row_expr(left, row, in_cols, from_alias, depth + 1);
            let rv = eval_derived_row_expr(right, row, in_cols, from_alias, depth + 1);
            eval_derived_binop(*op, lv, rv)
        }
        _ => JsonValue::Null,
    }
}

fn exact_sorted_quantile(sorted: &[f64], q_frac: f64) -> JsonValue {
    if sorted.is_empty() {
        return JsonValue::Null;
    }
    let p = q_frac.clamp(0.0, 1.0);
    let pos = p * ((sorted.len() - 1) as f64);
    let lo = pos.floor() as usize;
    let hi = pos.ceil() as usize;
    if lo == hi {
        JsonValue::Float(sorted[lo])
    } else {
        let w = pos - (lo as f64);
        JsonValue::Float(sorted[lo] * (1.0 - w) + sorted[hi] * w)
    }
}

fn eval_derived_leaf_agg(
    name: &str,
    args: &[crate::query::ast::Expr],
    group: &[&[JsonValue]],
    in_cols: &[String],
    from_alias: Option<&str>,
) -> JsonValue {
    use crate::query::ast::{Expr, Literal};
    let upper = name.to_ascii_uppercase();
    match upper.as_str() {
        "COUNT" => {
            if args.is_empty() || matches!(args.first(), Some(Expr::Column(c)) if c == "*") {
                JsonValue::Int(group.len() as i64)
            } else {
                let cnt = group
                    .iter()
                    .filter(|r| {
                        !matches!(
                            eval_derived_row_expr(&args[0], r, in_cols, from_alias, 0),
                            JsonValue::Null
                        )
                    })
                    .count();
                JsonValue::Int(cnt as i64)
            }
        }
        "COUNT_IF" | "COUNTIF" => {
            let Some(pred) = args.first() else {
                return JsonValue::Int(0);
            };
            let cnt = group
                .iter()
                .filter(|r| {
                    json_val_is_truthy(&eval_derived_row_expr(pred, r, in_cols, from_alias, 0))
                })
                .count();
            JsonValue::Int(cnt as i64)
        }
        "SUM" => {
            let Some(arg) = args.first() else {
                return JsonValue::Null;
            };
            let mut has_val = false;
            let mut all_int = true;
            let mut int_sum: i64 = 0;
            let mut float_sum: f64 = 0.0;
            for r in group {
                match eval_derived_row_expr(arg, r, in_cols, from_alias, 0) {
                    JsonValue::Null => {}
                    JsonValue::Int(i) => {
                        has_val = true;
                        if all_int {
                            if let Some(ns) = int_sum.checked_add(i) {
                                int_sum = ns;
                            } else {
                                all_int = false;
                            }
                        }
                        float_sum += i as f64;
                    }
                    other => {
                        if let Some(f) = other.as_f64() {
                            has_val = true;
                            all_int = false;
                            float_sum += f;
                        }
                    }
                }
            }
            if !has_val {
                JsonValue::Null
            } else if all_int {
                JsonValue::Int(int_sum)
            } else {
                JsonValue::Float(float_sum)
            }
        }
        "SUM_IF" | "SUMIF" => {
            let (Some(val_e), Some(cond_e)) = (args.first(), args.get(1)) else {
                return JsonValue::Null;
            };
            let mut has_val = false;
            let mut sum = 0.0f64;
            for r in group {
                if json_val_is_truthy(&eval_derived_row_expr(cond_e, r, in_cols, from_alias, 0))
                    && let Some(f) =
                        eval_derived_row_expr(val_e, r, in_cols, from_alias, 0).as_f64()
                {
                    has_val = true;
                    sum += f;
                }
            }
            if has_val {
                JsonValue::Float(sum)
            } else {
                JsonValue::Float(0.0)
            }
        }
        "AVG" => {
            let Some(arg) = args.first() else {
                return JsonValue::Null;
            };
            let mut cnt = 0u64;
            let mut sum = 0.0f64;
            for r in group {
                if let Some(f) = eval_derived_row_expr(arg, r, in_cols, from_alias, 0).as_f64() {
                    cnt += 1;
                    sum += f;
                }
            }
            if cnt == 0 {
                JsonValue::Null
            } else {
                JsonValue::Float(sum / (cnt as f64))
            }
        }
        "AVG_IF" | "AVGIF" => {
            let (Some(val_e), Some(cond_e)) = (args.first(), args.get(1)) else {
                return JsonValue::Null;
            };
            let mut cnt = 0u64;
            let mut sum = 0.0f64;
            for r in group {
                if json_val_is_truthy(&eval_derived_row_expr(cond_e, r, in_cols, from_alias, 0))
                    && let Some(f) =
                        eval_derived_row_expr(val_e, r, in_cols, from_alias, 0).as_f64()
                {
                    cnt += 1;
                    sum += f;
                }
            }
            if cnt == 0 {
                JsonValue::Null
            } else {
                JsonValue::Float(sum / (cnt as f64))
            }
        }
        "MIN" | "MAX" => {
            let Some(arg) = args.first() else {
                return JsonValue::Null;
            };
            let want_ord = if upper == "MIN" {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Greater
            };
            let mut best: Option<JsonValue> = None;
            for r in group {
                let v = eval_derived_row_expr(arg, r, in_cols, from_alias, 0);
                if matches!(v, JsonValue::Null) {
                    continue;
                }
                if best.as_ref().is_none_or(|b| cell_sort_cmp(&v, b) == want_ord) {
                    best = Some(v);
                }
            }
            best.unwrap_or(JsonValue::Null)
        }
        "STDDEV" | "STDDEVPOP" | "STDDEV_POP" | "STDDEVSAMP" | "STDDEV_SAMP" | "VAR" | "VARPOP"
        | "VAR_POP" | "VARSAMP" | "VAR_SAMP" | "VARIANCE" => {
            let Some(arg) = args.first() else {
                return JsonValue::Null;
            };
            let mut cnt = 0u64;
            let mut mean = 0.0f64;
            let mut m2 = 0.0f64;
            for r in group {
                if let Some(x) = eval_derived_row_expr(arg, r, in_cols, from_alias, 0).as_f64() {
                    cnt += 1;
                    let delta = x - mean;
                    mean += delta / (cnt as f64);
                    let delta2 = x - mean;
                    m2 += delta * delta2;
                }
            }
            let is_sample = matches!(
                upper.as_str(),
                "STDDEVSAMP" | "STDDEV_SAMP" | "VARSAMP" | "VAR_SAMP"
            );
            if cnt == 0 || (is_sample && cnt < 2) {
                JsonValue::Null
            } else {
                let denom = if is_sample {
                    (cnt - 1) as f64
                } else {
                    cnt as f64
                };
                let var = (m2 / denom).max(0.0);
                let is_std = matches!(
                    upper.as_str(),
                    "STDDEV" | "STDDEVPOP" | "STDDEV_POP" | "STDDEVSAMP" | "STDDEV_SAMP"
                );
                JsonValue::Float(if is_std { var.sqrt() } else { var })
            }
        }
        "UNIQ" | "UNIQEXACT" | "UNIQCOMBINED" | "UNIQCOMBINED64" | "UNIQHLL12" => {
            let Some(arg) = args.first() else {
                return JsonValue::Int(0);
            };
            let mut uniq: HashSet<String> = HashSet::new();
            for r in group {
                let v = eval_derived_row_expr(arg, r, in_cols, from_alias, 0);
                if !matches!(v, JsonValue::Null) {
                    uniq.insert(v.to_canonical_string());
                }
            }
            JsonValue::Int(uniq.len() as i64)
        }
        "P25" | "P50" | "P75" | "P90" | "P95" | "P99" | "MEDIAN" => {
            let Some(arg) = args.first() else {
                return JsonValue::Null;
            };
            let q_frac = match upper.as_str() {
                "P25" => 0.25,
                "P50" | "MEDIAN" => 0.50,
                "P75" => 0.75,
                "P90" => 0.90,
                "P95" => 0.95,
                _ => 0.99,
            };
            let mut vals: Vec<f64> = group
                .iter()
                .filter_map(|r| eval_derived_row_expr(arg, r, in_cols, from_alias, 0).as_f64())
                .filter(|f| f.is_finite())
                .collect();
            vals.sort_by(|a, b| a.total_cmp(b));
            exact_sorted_quantile(&vals, q_frac)
        }
        "QUANTILE" | "QUANTILEEXACT" | "QUANTILETDIGEST" => {
            let (q_frac, val_arg) = if args.len() >= 2 {
                let q_raw = match &args[0] {
                    Expr::Literal(Literal::Float(f)) => *f,
                    Expr::Literal(Literal::Int(i)) => *i as f64,
                    _ => return JsonValue::Null,
                };
                let qf = if q_raw > 1.0 { q_raw / 100.0 } else { q_raw };
                (qf, &args[1])
            } else if let Some(a) = args.first() {
                (0.5, a)
            } else {
                return JsonValue::Null;
            };
            let mut vals: Vec<f64> = group
                .iter()
                .filter_map(|r| eval_derived_row_expr(val_arg, r, in_cols, from_alias, 0).as_f64())
                .filter(|f| f.is_finite())
                .collect();
            vals.sort_by(|a, b| a.total_cmp(b));
            exact_sorted_quantile(&vals, q_frac)
        }
        "QUANTILES" | "QUANTILESEXACT" | "QUANTILESTDIGEST" if args.len() >= 2 => {
            let Some(val_arg) = args.last() else {
                return JsonValue::Null;
            };
            let mut q_fracs = Vec::with_capacity(args.len() - 1);
            for lvl in &args[..args.len() - 1] {
                let q_raw = match lvl {
                    Expr::Literal(Literal::Float(f)) => *f,
                    Expr::Literal(Literal::Int(i)) => *i as f64,
                    _ => return JsonValue::Null,
                };
                q_fracs.push(if q_raw > 1.0 { q_raw / 100.0 } else { q_raw });
            }
            let mut vals: Vec<f64> = group
                .iter()
                .filter_map(|r| eval_derived_row_expr(val_arg, r, in_cols, from_alias, 0).as_f64())
                .filter(|f| f.is_finite())
                .collect();
            vals.sort_by(|a, b| a.total_cmp(b));
            JsonValue::Array(
                q_fracs
                    .into_iter()
                    .map(|qf| exact_sorted_quantile(&vals, qf))
                    .collect(),
            )
        }
        "PASS_AT_K" | "PASS_POW_K" => {
            let Some(arg) = args.first() else {
                return JsonValue::Float(0.0);
            };
            let k = args
                .get(1)
                .and_then(|a| match a {
                    Expr::Literal(Literal::Int(i)) if *i > 0 => Some((*i).min(1000) as usize),
                    _ => None,
                })
                .unwrap_or(1);
            let mut n = 0usize;
            let mut c = 0usize;
            for r in group {
                let v = eval_derived_row_expr(arg, r, in_cols, from_alias, 0);
                if matches!(v, JsonValue::Null) {
                    continue;
                }
                n += 1;
                if json_val_is_truthy(&v) {
                    c += 1;
                }
            }
            let val = if upper == "PASS_POW_K" {
                if n == 0 {
                    0.0
                } else {
                    (c as f64 / n as f64).powi(k as i32)
                }
            } else if n == 0 || c == 0 {
                0.0
            } else if n.saturating_sub(c) < k {
                1.0
            } else {
                let mut prod = 1.0f64;
                for i in 0..k {
                    prod *= ((n - c - i) as f64) / ((n - i) as f64);
                }
                (1.0 - prod).clamp(0.0, 1.0)
            };
            JsonValue::Float(val)
        }
        "ANY" | "ANYHEAVY" => {
            let Some(arg) = args.first() else {
                return JsonValue::Null;
            };
            for r in group {
                let v = eval_derived_row_expr(arg, r, in_cols, from_alias, 0);
                if !matches!(v, JsonValue::Null) {
                    return v;
                }
            }
            JsonValue::Null
        }
        "ANYLAST" => {
            let Some(arg) = args.first() else {
                return JsonValue::Null;
            };
            for r in group.iter().rev() {
                let v = eval_derived_row_expr(arg, r, in_cols, from_alias, 0);
                if !matches!(v, JsonValue::Null) {
                    return v;
                }
            }
            JsonValue::Null
        }
        _ => JsonValue::Null,
    }
}

struct DerivedEvalCtx<'a> {
    in_cols: &'a [String],
    from_alias: Option<&'a str>,
    outer_projs: &'a [(String, &'a crate::query::ast::Expr)],
}

fn eval_derived_group_expr(
    e: &crate::query::ast::Expr,
    group: &[&[JsonValue]],
    ctx: &DerivedEvalCtx<'_>,
    active_projs: &mut HashSet<usize>,
    depth: usize,
) -> JsonValue {
    use crate::query::ast::Expr;
    if depth > 64 {
        return JsonValue::Null;
    }
    match e {
        Expr::Literal(lit) => eval_literal_json(lit),
        Expr::CountDistinct(inner) => {
            let mut uniq: HashSet<String> = HashSet::new();
            for r in group {
                let v = eval_derived_row_expr(inner, r, ctx.in_cols, ctx.from_alias, 0);
                if !matches!(v, JsonValue::Null) {
                    uniq.insert(v.to_canonical_string());
                }
            }
            JsonValue::Int(uniq.len() as i64)
        }
        Expr::Column(c) => {
            // Prefer aggregate outer projection alias (e.g. `HAVING avg_val > 1.0`),
            // otherwise resolve from the derived table's columns on the group representative row.
            if let Some((idx, (_, pe))) = ctx.outer_projs.iter().enumerate().find(|(idx, (n, pe))| {
                n.eq_ignore_ascii_case(c)
                    && expr_contains_any_agg(pe)
                    && !active_projs.contains(idx)
            }) {
                active_projs.insert(idx);
                let val = eval_derived_group_expr(pe, group, ctx, active_projs, depth + 1);
                active_projs.remove(&idx);
                return val;
            }
            if let Some(col_idx) = resolve_derived_col_idx(c, ctx.from_alias, ctx.in_cols) {
                return group
                    .first()
                    .and_then(|r| r.get(col_idx).cloned())
                    .unwrap_or(JsonValue::Null);
            }
            if let Some((idx, (_, pe))) = ctx
                .outer_projs
                .iter()
                .enumerate()
                .find(|(idx, (n, _))| n.eq_ignore_ascii_case(c) && !active_projs.contains(idx))
            {
                active_projs.insert(idx);
                let val = eval_derived_group_expr(pe, group, ctx, active_projs, depth + 1);
                active_projs.remove(&idx);
                return val;
            }
            JsonValue::Null
        }
        Expr::JsonExtract { .. } => group
            .first()
            .map(|r| eval_derived_row_expr(e, r, ctx.in_cols, ctx.from_alias, depth + 1))
            .unwrap_or(JsonValue::Null),
        Expr::Function { name, args } => {
            if is_dremel_leaf_agg_name(name.as_str()) {
                return eval_derived_leaf_agg(name, args, group, ctx.in_cols, ctx.from_alias);
            }
            if name.eq_ignore_ascii_case("IF") && args.len() >= 3 {
                let cond = eval_derived_group_expr(&args[0], group, ctx, active_projs, depth + 1);
                return if json_val_is_truthy(&cond) {
                    eval_derived_group_expr(&args[1], group, ctx, active_projs, depth + 1)
                } else {
                    eval_derived_group_expr(&args[2], group, ctx, active_projs, depth + 1)
                };
            }
            let eval_args: Vec<JsonValue> = args
                .iter()
                .map(|a| eval_derived_group_expr(a, group, ctx, active_projs, depth + 1))
                .collect();
            eval_dremel_scalar_fn(&name.to_ascii_uppercase(), eval_args)
        }
        Expr::Case {
            branches,
            else_expr,
        } => {
            for (cond, val) in branches {
                let cv = eval_derived_group_expr(cond, group, ctx, active_projs, depth + 1);
                if json_val_is_truthy(&cv) {
                    return eval_derived_group_expr(val, group, ctx, active_projs, depth + 1);
                }
            }
            match else_expr {
                Some(el) => eval_derived_group_expr(el, group, ctx, active_projs, depth + 1),
                None => JsonValue::Null,
            }
        }
        Expr::Cast { expr, target_type } => {
            let v = eval_derived_group_expr(expr, group, ctx, active_projs, depth + 1);
            eval_dremel_cast(v, target_type)
        }
        Expr::Between {
            expr,
            low,
            high,
            negated,
        } => {
            let v = eval_derived_group_expr(expr, group, ctx, active_projs, depth + 1);
            let lo = eval_derived_group_expr(low, group, ctx, active_projs, depth + 1);
            let hi = eval_derived_group_expr(high, group, ctx, active_projs, depth + 1);
            if matches!(v, JsonValue::Null)
                || matches!(lo, JsonValue::Null)
                || matches!(hi, JsonValue::Null)
            {
                return JsonValue::Null;
            }
            let inside = cell_sort_cmp(&v, &lo) != std::cmp::Ordering::Less
                && cell_sort_cmp(&v, &hi) != std::cmp::Ordering::Greater;
            JsonValue::Bool(if *negated { !inside } else { inside })
        }
        Expr::InList { expr, list } => {
            let v = eval_derived_group_expr(expr, group, ctx, active_projs, depth + 1);
            if matches!(v, JsonValue::Null) {
                return JsonValue::Null;
            }
            let found = list.iter().any(|lit| {
                let lv = eval_literal_json(lit);
                !matches!(lv, JsonValue::Null)
                    && cell_sort_cmp(&v, &lv) == std::cmp::Ordering::Equal
            });
            JsonValue::Bool(found)
        }
        Expr::NotInList { expr, list } => {
            let v = eval_derived_group_expr(expr, group, ctx, active_projs, depth + 1);
            if matches!(v, JsonValue::Null) {
                return JsonValue::Null;
            }
            let found = list.iter().any(|lit| {
                let lv = eval_literal_json(lit);
                !matches!(lv, JsonValue::Null)
                    && cell_sort_cmp(&v, &lv) == std::cmp::Ordering::Equal
            });
            JsonValue::Bool(!found)
        }
        Expr::UnaryNeg(x) => match eval_derived_group_expr(x, group, ctx, active_projs, depth + 1) {
            JsonValue::Int(i) => JsonValue::Int(-i),
            JsonValue::Float(f) => JsonValue::Float(-f),
            _ => JsonValue::Null,
        },
        Expr::Not(x) => match eval_derived_group_expr(x, group, ctx, active_projs, depth + 1) {
            JsonValue::Bool(b) => JsonValue::Bool(!b),
            _ => JsonValue::Null,
        },
        Expr::IsNull { expr, negated } => {
            let is_n = matches!(
                eval_derived_group_expr(expr, group, ctx, active_projs, depth + 1),
                JsonValue::Null
            );
            JsonValue::Bool(if *negated { !is_n } else { is_n })
        }
        Expr::Binary { left, op, right } => {
            let lv = eval_derived_group_expr(left, group, ctx, active_projs, depth + 1);
            let rv = eval_derived_group_expr(right, group, ctx, active_projs, depth + 1);
            eval_derived_binop(*op, lv, rv)
        }
        _ => JsonValue::Null,
    }
}

type DerivedTableResult = std::result::Result<(Vec<String>, Vec<Vec<JsonValue>>), (u16, String)>;

fn eval_select_over_derived_table(
    sel: &crate::query::ast::SelectStmt,
    in_cols: &[String],
    in_rows: &[Vec<JsonValue>],
) -> DerivedTableResult {
    use crate::query::ast::{Expr, Literal, SelectItem};
    let from_alias = sel.from_alias.as_deref();

    // 1. Apply outer `WHERE` filter directly in memory.
    let filtered: Vec<&[JsonValue]> = in_rows
        .iter()
        .map(|r| r.as_slice())
        .filter(|r| match sel.where_clause.as_ref() {
            Some(w) => json_val_is_truthy(&eval_derived_row_expr(w, r, in_cols, from_alias, 0)),
            None => true,
        })
        .collect();

    let has_group_by = !sel.group_by.is_empty() || !sel.group_by_exprs.is_empty();
    let has_any_agg = sel.having.is_some()
        || sel.projections.iter().any(|p| match p {
            SelectItem::Expr { expr, .. } => expr_contains_any_agg(expr),
            _ => false,
        })
        || sel
            .order_by
            .iter()
            .any(|ob| ob.expr.as_ref().is_some_and(expr_contains_any_agg));

    // Build output column metadata and expression list.
    let mut out_cols: Vec<String> = Vec::new();
    let mut proj_expr_sqls: Vec<Option<String>> = Vec::new();
    let mut outer_projs: Vec<(String, &Expr)> = Vec::new();
    for p in &sel.projections {
        match p {
            SelectItem::Wildcard => {
                for c in in_cols {
                    out_cols.push(c.clone());
                    proj_expr_sqls.push(Some(c.to_ascii_lowercase()));
                }
            }
            SelectItem::Expr { expr, alias } => {
                let name = alias
                    .clone()
                    .or_else(|| format_expr_sql(expr))
                    .unwrap_or_else(|| "expr".into());
                out_cols.push(name.clone());
                proj_expr_sqls.push(format_expr_sql(expr).map(|s| s.to_ascii_lowercase()));
                outer_projs.push((name, expr));
            }
        }
    }

    // Track (projected_row, order_sort_keys) so unprojected ORDER BY columns/expressions work!
    let mut rows_with_sort: Vec<(Vec<JsonValue>, Vec<JsonValue>)> = Vec::new();

    if !has_group_by && !has_any_agg {
        for r in &filtered {
            let mut vals = Vec::with_capacity(out_cols.len());
            for p in &sel.projections {
                match p {
                    SelectItem::Wildcard => vals.extend(r.iter().cloned()),
                    SelectItem::Expr { expr, .. } => {
                        vals.push(eval_derived_row_expr(expr, r, in_cols, from_alias, 0));
                    }
                }
            }
            let sort_keys: Vec<JsonValue> = sel
                .order_by
                .iter()
                .map(|ob| {
                    if let Some(Expr::Literal(Literal::Int(ord))) = &ob.expr
                        && *ord >= 1
                        && (*ord as usize) <= vals.len()
                    {
                        return vals[(*ord - 1) as usize].clone();
                    }
                    if let Some(idx) = out_cols
                        .iter()
                        .position(|c| c.eq_ignore_ascii_case(&ob.column))
                    {
                        return vals[idx].clone();
                    }
                    if let Some(ob_sql) = ob
                        .expr
                        .as_ref()
                        .and_then(format_expr_sql)
                        .map(|s| s.to_ascii_lowercase())
                        && let Some(idx) = proj_expr_sqls
                            .iter()
                            .position(|pe| pe.as_deref() == Some(ob_sql.as_str()))
                        && idx < vals.len()
                    {
                        return vals[idx].clone();
                    }
                    if let Some(ref e) = ob.expr {
                        return eval_derived_row_expr(e, r, in_cols, from_alias, 0);
                    }
                    resolve_derived_col_idx(&ob.column, from_alias, in_cols)
                        .and_then(|idx| r.get(idx).cloned())
                        .unwrap_or(JsonValue::Null)
                })
                .collect();
            rows_with_sort.push((vals, sort_keys));
        }
    } else {
        // Resolve `GROUP BY` expressions (expanding 1-based ordinals & outer projection aliases).
        let raw_gbs: Vec<Expr> = if !sel.group_by_exprs.is_empty() {
            sel.group_by_exprs.clone()
        } else {
            sel.group_by
                .iter()
                .map(|g| Expr::Column(g.clone()))
                .collect()
        };
        let mut resolved_gbs: Vec<Expr> = Vec::with_capacity(raw_gbs.len());
        for ge in &raw_gbs {
            let resolved = match ge {
                Expr::Literal(Literal::Int(ord)) if *ord >= 1 => {
                    match sel.projections.get((*ord - 1) as usize) {
                        Some(SelectItem::Expr { expr, .. }) => expr.clone(),
                        _ => ge.clone(),
                    }
                }
                Expr::Column(name) => outer_projs
                    .iter()
                    .find(|(n, pe)| n.eq_ignore_ascii_case(name) && !expr_contains_any_agg(pe))
                    .map(|(_, pe)| (*pe).clone())
                    .unwrap_or_else(|| ge.clone()),
                other => other.clone(),
            };
            resolved_gbs.push(resolved);
        }

        let mut groups: BTreeMap<Vec<String>, Vec<&[JsonValue]>> = BTreeMap::new();
        if resolved_gbs.is_empty() {
            // Standard SQL: ungrouped aggregate over 0 derived rows still yields 1 empty group!
            groups.insert(Vec::new(), filtered);
        } else {
            for r in filtered {
                let gkey: Vec<String> = resolved_gbs
                    .iter()
                    .map(|ge| {
                        eval_derived_row_expr(ge, r, in_cols, from_alias, 0).to_canonical_string()
                    })
                    .collect();
                groups.entry(gkey).or_default().push(r);
            }
        }

        let ctx = DerivedEvalCtx {
            in_cols,
            from_alias,
            outer_projs: &outer_projs,
        };
        for grp in groups.into_values() {
            if let Some(ref hav) = sel.having {
                let mut active = HashSet::new();
                if !json_val_is_truthy(&eval_derived_group_expr(hav, &grp, &ctx, &mut active, 0)) {
                    continue;
                }
            }
            let mut vals = Vec::with_capacity(out_cols.len());
            let mut proj_cursor = 0usize;
            for p in &sel.projections {
                match p {
                    SelectItem::Wildcard => {
                        if let Some(first) = grp.first() {
                            vals.extend(first.iter().cloned());
                        } else {
                            vals.extend(std::iter::repeat_n(JsonValue::Null, in_cols.len()));
                        }
                    }
                    SelectItem::Expr { expr, .. } => {
                        let mut active = HashSet::new();
                        active.insert(proj_cursor);
                        vals.push(eval_derived_group_expr(expr, &grp, &ctx, &mut active, 0));
                        proj_cursor += 1;
                    }
                }
            }
            let sort_keys: Vec<JsonValue> = sel
                .order_by
                .iter()
                .map(|ob| {
                    if let Some(Expr::Literal(Literal::Int(ord))) = &ob.expr
                        && *ord >= 1
                        && (*ord as usize) <= vals.len()
                    {
                        return vals[(*ord - 1) as usize].clone();
                    }
                    if let Some(idx) = out_cols
                        .iter()
                        .position(|c| c.eq_ignore_ascii_case(&ob.column))
                    {
                        return vals[idx].clone();
                    }
                    if let Some(ob_sql) = ob
                        .expr
                        .as_ref()
                        .and_then(format_expr_sql)
                        .map(|s| s.to_ascii_lowercase())
                        && let Some(idx) = proj_expr_sqls
                            .iter()
                            .position(|pe| pe.as_deref() == Some(ob_sql.as_str()))
                        && idx < vals.len()
                    {
                        return vals[idx].clone();
                    }
                    let mut active = HashSet::new();
                    if let Some(ref e) = ob.expr {
                        return eval_derived_group_expr(e, &grp, &ctx, &mut active, 0);
                    }
                    eval_derived_group_expr(
                        &Expr::Column(ob.column.clone()),
                        &grp,
                        &ctx,
                        &mut active,
                        0,
                    )
                })
                .collect();
            rows_with_sort.push((vals, sort_keys));
        }
    }

    // Apply outer `DISTINCT`.
    if sel.distinct {
        let mut seen: HashSet<Vec<String>> = HashSet::with_capacity(rows_with_sort.len());
        rows_with_sort.retain(|(vals, _)| {
            let key: Vec<String> = vals.iter().map(|v| v.to_canonical_string()).collect();
            seen.insert(key)
        });
    }

    // Apply outer `ORDER BY`.
    if !sel.order_by.is_empty() {
        let descs: Vec<bool> = sel.order_by.iter().map(|ob| ob.desc).collect();
        rows_with_sort.sort_by(|(_, ka), (_, kb)| {
            for (i, &desc) in descs.iter().enumerate() {
                let va = ka.get(i).unwrap_or(&JsonValue::Null);
                let vb = kb.get(i).unwrap_or(&JsonValue::Null);
                let ord = cell_sort_cmp(va, vb);
                if ord != std::cmp::Ordering::Equal {
                    return if desc { ord.reverse() } else { ord };
                }
            }
            std::cmp::Ordering::Equal
        });
    }

    // Apply outer `OFFSET` and `LIMIT`.
    let mut out_rows: Vec<Vec<JsonValue>> = rows_with_sort.into_iter().map(|(r, _)| r).collect();
    if sel.offset > 0 {
        if sel.offset >= out_rows.len() {
            out_rows.clear();
        } else {
            out_rows.drain(..sel.offset);
        }
    }
    if let Some(lim) = sel.limit {
        out_rows.truncate(lim);
    }

    Ok((out_cols, out_rows))
}

fn execute_derived_subquery_select(
    state: &CoordinatorState,
    sql_text: &str,
    outer_sel: &crate::query::ast::SelectStmt,
    fwd_hdrs: &[(String, String)],
    start: Instant,
    subquery_depth: usize,
) -> std::result::Result<MergedQueryResult, (u16, String)> {
    let Some(inner_sql) = extract_derived_subquery_sql(sql_text) else {
        return Err((
            400,
            "failed to extract derived-table subquery SQL from FROM (...)".into(),
        ));
    };
    let inner_res = execute_scatter_gather_sql_depth(
        state,
        &inner_sql,
        None,
        fwd_hdrs,
        subquery_depth + 1,
    )?;
    let inner_rows_pos =
        MergedQueryResult::take_positional_rows(&inner_res.columns, inner_res.rows);
    let (out_cols, out_rows) =
        eval_select_over_derived_table(outer_sel, &inner_res.columns, &inner_rows_pos)?;
    Ok(MergedQueryResult {
        columns: out_cols,
        rows: out_rows.into_iter().map(JsonValue::Array).collect(),
        rows_as_arrays: true,
        shards_queried: inner_res.shards_queried,
        segments_scanned: inner_res.segments_scanned,
        segments_pruned: inner_res.segments_pruned,
        elapsed_ms: start.elapsed().as_secs_f64() * 1000.0,
    })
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
                            let row_count = m.rows.len() as i64;
                            let obj_rows = MergedQueryResult::take_object_rows(&m.columns, m.rows);
                            let mut out = BTreeMap::new();
                            out.insert(
                                "columns".into(),
                                JsonValue::Array(
                                    m.columns.into_iter().map(JsonValue::String).collect(),
                                ),
                            );
                            out.insert("row_count".into(), JsonValue::Int(row_count));
                            out.insert("rows".into(), JsonValue::Array(obj_rows));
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
                            let obj_rows = MergedQueryResult::take_object_rows(&m.columns, m.rows);
                            let mut out = BTreeMap::new();
                            out.insert(
                                "columns".into(),
                                JsonValue::Array(
                                    m.columns.into_iter().map(JsonValue::String).collect(),
                                ),
                            );
                            out.insert("rows".into(), JsonValue::Array(obj_rows));
                            coord_mcp_tool_text(id, JsonValue::Object(out).to_canonical_string(), false)
                        }
                        Err((_, msg)) => coord_mcp_tool_text(id, msg, true),
                    }
                }
                "trajectdb_store_memory" | "trajectdb_recall_memory" => {
                    let _wg = if tool == "trajectdb_store_memory" {
                        Some(state.enter_write_snapshot())
                    } else {
                        None
                    };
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
            "/api/v1/internal/shard/export?offset=0&limit=1&export_id=rebalance-preflight",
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
        if let Some(ref cp) = state.control_plane {
            let mut m = BTreeMap::new();
            m.insert("active".into(), JsonValue::Bool(false));
            m.insert("shard_id".into(), JsonValue::Int(new_shard_id as i64));
            let _ = cp.propose_and_wait(
                &ClusterCatalogCommand::SetMetadata {
                    key: "rebalance.dual_write".into(),
                    value: JsonValue::Object(m).to_canonical_string(),
                },
                Duration::from_secs(5),
            );
        }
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

    // Broadcast dual-write activation through Raft control-plane metadata BEFORE backfill so
    // sibling coordinators ALSO dual-write migrating traces instead of losing in-flight writes!
    if let Some(ref cp) = state.control_plane {
        let mut dw_meta = BTreeMap::new();
        dw_meta.insert("active".into(), JsonValue::Bool(true));
        dw_meta.insert("shard_id".into(), JsonValue::Int(new_shard_id as i64));
        dw_meta.insert(
            "endpoints".into(),
            JsonValue::Array(norm_eps.iter().cloned().map(JsonValue::String).collect()),
        );
        let cmd = ClusterCatalogCommand::SetMetadata {
            key: "rebalance.dual_write".into(),
            value: JsonValue::Object(dw_meta).to_canonical_string(),
        };
        if let Err(e) = cp.propose_and_wait(&cmd, Duration::from_secs(10)) {
            return abort_migration(
                format!("Raft control-plane rebalance dual-write activation failed: {e}"),
                503,
            );
        }
        if cp.peer_count() > 0 {
            thread::sleep(Duration::from_millis(150));
        }
    }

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
        dual_write_epoch,
        &mut migrated_by_source,
    ) {
        Ok(cnt) => total_spans_migrated += cnt,
        Err((code, msg)) => return abort_migration(msg, code),
    }

    // Phase 3 (VERIFYING): Flush target shard BEFORE publishing RegisterShard cutover in Raft!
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

    // Phase 4 (COMMITTED — ATOMIC CUTOVER):
    // 1. Backfill + target flush succeeded -> commit `RegisterShard` and clear `rebalance.dual_write`
    //    in Raft control plane (if attached), then atomically swap local `ring = target_ring`,
    //    disable `dual_write_active`, and bump `route_epoch` under strict lock order
    //    `route_epoch -> active_migration -> ring`!
    let committed_cat_epoch = if let Some(ref cp) = state.control_plane {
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
        let mut dw_clear = BTreeMap::new();
        dw_clear.insert("active".into(), JsonValue::Bool(false));
        dw_clear.insert("shard_id".into(), JsonValue::Int(new_shard_id as i64));
        let _ = cp.propose_and_wait(
            &ClusterCatalogCommand::SetMetadata {
                key: "rebalance.dual_write".into(),
                value: JsonValue::Object(dw_clear).to_canonical_string(),
            },
            Duration::from_secs(5),
        );
        Some((cp.catalog_epoch(), cp.peer_count()))
    } else {
        None
    };

    let cutover_epoch = {
        let Ok(mut ep_w) = state.route_epoch.write() else {
            return abort_migration("route epoch lock poisoned".into(), 500);
        };
        let Ok(mut mig_w) = state.active_migration.write() else {
            return abort_migration("rebalance lock poisoned".into(), 500);
        };
        let Ok(mut ring_w) = state.ring.write() else {
            return abort_migration("coordinator ring lock poisoned".into(), 500);
        };
        *ring_w = target_ring.clone();
        if let Some(ref mut mig) = *mig_w {
            mig.dual_write_active = false;
            state.persist_migration_snapshot(Some(mig));
        }
        if let Some((cat_ep, _)) = committed_cat_epoch {
            state.synced_catalog_epoch.fetch_max(cat_ep, Ordering::AcqRel);
        }
        state.cache_epoch.fetch_add(1, Ordering::AcqRel);
        *ep_w += 1;
        *ep_w
    };

    // 2. Wait for TRUE quiescence of EVERY in-flight writer that saw any epoch `< cutover_epoch`
    //    (plus sibling coordinator convergence window when running multi-node Raft control plane)!
    if !state.drain_epochs_before(cutover_epoch, Duration::from_secs(15)) {
        return abort_migration(
            "ring cutover succeeded, but post-cutover write quiescence timed out; skipping source prune to preserve 100% durability".into(),
            503,
        );
    }
    if committed_cat_epoch.is_some_and(|(_, peers)| peers > 0) {
        thread::sleep(Duration::from_millis(150));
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
        cutover_epoch,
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
                body_map.insert("prune_scores".into(), JsonValue::Bool(true));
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
    let done_ns = now_unix_nanos();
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
            mig.completed_ns = Some(done_ns);
            state.persist_migration_snapshot(Some(mig));
            mig.to_json()
        } else {
            JsonValue::Object(BTreeMap::new())
        }
    };
    if source_shards.is_empty() {
        state.record_shard_split_completed(0, done_ns);
    } else {
        for (src_sid, _) in &source_shards {
            state.record_shard_split_completed(*src_sid, done_ns);
        }
    }
    HttpResponse::json(200, report_json.to_canonical_string())
}

/// Paginate hydrated spans AND eval scores from every source shard, select records owned by
/// `new_shard_id` in `target_ring`, and push idempotent batches to `/api/v1/internal/shard/import`
/// (spans) and `/api/v1/scores` (scores) so eval scores are NEVER orphaned on shard migration!
#[allow(clippy::too_many_arguments)]
fn backfill_pass_for_migration(
    state: &CoordinatorState,
    source_shards: &[(u32, Vec<String>)],
    new_shard_id: u32,
    new_eps: &[String],
    target_ring: &ConsistentHashRing,
    internal_hdrs: &[(String, String)],
    rebalance_epoch: u64,
    migrated_by_source: &mut HashMap<u32, HashSet<String>>,
) -> std::result::Result<u64, (u16, String)> {
    const PAGE_LIMIT: usize = 2_000;
    let mut imported_count = 0u64;

    for (src_sid, src_eps) in source_shards {
        let export_id = format!("rebalance-{rebalance_epoch}-{src_sid}");
        let mut offset = 0usize;
        loop {
            let path = format!(
                "/api/v1/internal/shard/export?offset={offset}&limit={PAGE_LIMIT}&export_id={export_id}"
            );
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
                        migrated_by_source
                            .entry(*src_sid)
                            .or_default()
                            .insert(tid_raw.to_string());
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_reduce_map_rows_fast_paths_str_int_ungrouped_and_multi() {
        // 1. Single String key (`end_user_id` / `trace_session_id` like C7/C8) across 8 shards!
        let cols = vec![
            "end_user_id".to_string(),
            "cnt".to_string(),
            "sum_cost".to_string(),
            "min_cost".to_string(),
            "max_cost".to_string(),
        ];
        let kinds = vec![
            DremelAggKind::GroupKey,
            DremelAggKind::Count,
            DremelAggKind::Sum,
            DremelAggKind::Min,
            DremelAggKind::Max,
        ];
        let mut rows = Vec::new();
        for shard in 0..8i64 {
            for u in 0..250i64 {
                rows.push(JsonValue::Array(vec![
                    JsonValue::String(format!("user_{u:04}")),
                    JsonValue::Int(10 + shard),
                    JsonValue::Float((u + 1) as f64 * 0.5 + shard as f64),
                    JsonValue::Float((shard + 1) as f64),
                    JsonValue::Float((shard + 10) as f64),
                ]));
            }
        }
        let groups = reduce_map_rows(&cols, rows, &kinds);
        assert_eq!(groups.len(), 250);
        for acc in groups {
            let uid = acc[0].as_cell().as_str().unwrap();
            let u: i64 = uid.strip_prefix("user_").unwrap().parse().unwrap();
            // sum(10..=17) = 108
            assert_eq!(acc[1].as_cell().as_i64(), Some(108));
            let expected_sum = 8.0 * ((u + 1) as f64 * 0.5) + (0..8).sum::<i64>() as f64;
            assert!((acc[2].as_cell().as_f64().unwrap() - expected_sum).abs() < 1e-9);
            assert_eq!(acc[3].as_cell().as_f64(), Some(1.0));
            assert_eq!(acc[4].as_cell().as_f64(), Some(17.0));
        }

        // 2. Single Int key (`toStartOfHour(start_time)` like C4) with HLL++ merge!
        let cols_c4 = vec![
            "hr".to_string(),
            "cnt".to_string(),
            "hll_tids".to_string(),
            "sum_cost".to_string(),
        ];
        let kinds_c4 = vec![
            DremelAggKind::GroupKey,
            DremelAggKind::Count,
            DremelAggKind::Hll,
            DremelAggKind::Sum,
        ];
        let mut rows_c4 = Vec::new();
        let base_hr = 1_762_041_600_000_000_000i64;
        for shard in 0..8i64 {
            for hr in 0..24i64 {
                let mut hll = HllSketch::new();
                for t in 0..10i64 {
                    hll.insert_bytes(format!("tid_{hr}_{shard}_{t}").as_bytes());
                }
                rows_c4.push(JsonValue::Array(vec![
                    JsonValue::Int(base_hr + hr * 3_600_000_000_000),
                    JsonValue::Int(25),
                    JsonValue::String(hll.to_wire_b64()),
                    JsonValue::Float(1.25),
                ]));
            }
        }
        let groups_c4 = reduce_map_rows(&cols_c4, rows_c4, &kinds_c4);
        assert_eq!(groups_c4.len(), 24);
        for acc in groups_c4 {
            assert_eq!(acc[1].as_cell().as_i64(), Some(200));
            match &acc[2] {
                DremelAcc::Hll(h) => {
                    let est = h.estimate();
                    assert!(
                        (70..=90).contains(&est),
                        "expected ~80 unique traces per hour, got {est}"
                    );
                }
                _ => panic!("expected Hll accumulator"),
            }
            assert!((acc[3].as_cell().as_f64().unwrap() - 10.0).abs() < 1e-9);
        }

        // 3. Ungrouped global aggregate (0 group keys)!
        let cols_g = vec!["cnt".to_string(), "sum_v".to_string()];
        let kinds_g = vec![DremelAggKind::Count, DremelAggKind::Sum];
        let rows_g = vec![
            JsonValue::Array(vec![JsonValue::Int(4), JsonValue::Float(2.5)]),
            JsonValue::Array(vec![JsonValue::Int(6), JsonValue::Float(7.5)]),
        ];
        let res_g = reduce_map_rows(&cols_g, rows_g, &kinds_g);
        assert_eq!(res_g.len(), 1);
        assert_eq!(res_g[0][0].as_cell().as_i64(), Some(10));
        assert_eq!(res_g[0][1].as_cell().as_f64(), Some(10.0));

        // 4. Multi-key GROUP BY!
        let cols_m = vec!["k1".to_string(), "k2".to_string(), "cnt".to_string()];
        let kinds_m = vec![
            DremelAggKind::GroupKey,
            DremelAggKind::GroupKey,
            DremelAggKind::Count,
        ];
        let rows_m = vec![
            JsonValue::Array(vec![
                JsonValue::String("a".into()),
                JsonValue::Int(1),
                JsonValue::Int(3),
            ]),
            JsonValue::Array(vec![
                JsonValue::String("a".into()),
                JsonValue::Int(1),
                JsonValue::Int(7),
            ]),
            JsonValue::Array(vec![
                JsonValue::String("a".into()),
                JsonValue::Int(2),
                JsonValue::Int(5),
            ]),
        ];
        let res_m = reduce_map_rows(&cols_m, rows_m, &kinds_m);
        assert_eq!(res_m.len(), 2);
        let mut counts: Vec<i64> = res_m
            .iter()
            .map(|a| a[2].as_cell().as_i64().unwrap())
            .collect();
        counts.sort_unstable();
        assert_eq!(counts, vec![5, 10]);
    }

    #[test]
    fn test_tdbr_roundtrip_all_types_and_edge_cases() {
        // 1. Header negotiation checks
        let mut hdrs = HashMap::new();
        assert!(!accepts_tdbr(&hdrs));
        hdrs.insert("accept".into(), "application/json".into());
        assert!(!accepts_tdbr(&hdrs));
        hdrs.insert(
            "accept".into(),
            "application/x-trajectdb-bin;q=0, application/json".into(),
        );
        assert!(!accepts_tdbr(&hdrs));
        hdrs.insert(
            "accept".into(),
            "application/json, APPLICATION/X-TRAJECTDB-BIN;q=0.9".into(),
        );
        assert!(accepts_tdbr(&hdrs));

        // 2. Build real HLL + DdSketch payloads + all JsonValue variants
        let mut hll = HllSketch::new();
        for i in 0..42 {
            hll.insert_bytes(format!("trace_{i}").as_bytes());
        }
        let hll_b64 = hll.to_wire_b64();
        let mut dd = DdSketch::new(0.01);
        for i in 1..=100 {
            dd.add(i as f64);
        }
        let dd_b64 = dd.to_wire_b64();

        let mut obj = BTreeMap::new();
        obj.insert("k".into(), JsonValue::Int(7));
        obj.insert("nested".into(), JsonValue::Array(vec![JsonValue::Bool(true)]));

        let cols = vec![
            "c_null".into(),
            "c_bool".into(),
            "c_int".into(),
            "c_float".into(),
            "c_str".into(),
            "c_hll".into(),
            "c_dd".into(),
            "c_arr".into(),
            "c_obj".into(),
        ];
        let rows = vec![
            vec![
                JsonValue::Null,
                JsonValue::Bool(false),
                JsonValue::Int(i64::MIN),
                JsonValue::Float(-12.5),
                JsonValue::String("hello \"world\"\n🚀".into()),
                JsonValue::String(hll_b64.clone()),
                JsonValue::String(dd_b64.clone()),
                JsonValue::Array(vec![JsonValue::Int(1), JsonValue::String("x".into())]),
                JsonValue::Object(obj.clone()),
            ],
            vec![
                JsonValue::Null,
                JsonValue::Bool(true),
                JsonValue::Int(i64::MAX),
                JsonValue::Float(std::f64::consts::PI),
                JsonValue::String(String::new()),
                JsonValue::Null,
                JsonValue::Null,
                JsonValue::Array(vec![]),
                JsonValue::Object(BTreeMap::new()),
            ],
        ];

        let frame = encode_tdbr(&cols, &rows, 1.2345, 19, 77).expect("encode_tdbr");
        assert!(frame.starts_with(TDBR_MAGIC));

        // Plain Json decode roundtrip
        let dec = decode_tdbr_with_kinds(&frame, 1024 * 1024, None).expect("decode_tdbr");
        assert_eq!(dec.columns, cols);
        assert!((dec.elapsed_ms - 1.2345).abs() < 1e-12);
        assert_eq!(dec.segments_scanned, 19);
        assert_eq!(dec.segments_pruned, 77);
        assert_eq!(dec.rows.into_json_rows(), rows);

        // Pre-decoded HLL + DdSketch decode straight from borrowed TDBR `&str` slice
        let kinds = vec![
            DremelAggKind::GroupKey,
            DremelAggKind::AnyVal,
            DremelAggKind::Count,
            DremelAggKind::Sum,
            DremelAggKind::AnyLastVal,
            DremelAggKind::Hll,
            DremelAggKind::DdSketch,
            DremelAggKind::ArrayConcat { limit: None },
            DremelAggKind::FreqMap,
        ];
        let dec_pre =
            decode_tdbr_with_kinds(&frame, 1024 * 1024, Some(&kinds)).expect("decode predecode");
        let drows = dec_pre.rows.into_dremel_rows();
        assert_eq!(drows.len(), 2);
        match &drows[0][5] {
            DremelCell::Hll(sk) => assert_eq!(sk.estimate(), hll.estimate()),
            other => panic!("expected pre-decoded Hll, got {other:?}"),
        }
        match &drows[0][6] {
            DremelCell::Dd(sk) => {
                assert!((sk.quantile(0.95) - dd.quantile(0.95)).abs() < 1e-9);
            }
            other => panic!("expected pre-decoded Dd, got {other:?}"),
        }
        assert!(matches!(drows[1][5], DremelCell::Json(JsonValue::Null)));
        assert!(matches!(drows[1][6], DremelCell::Json(JsonValue::Null)));

        // Empty rows & 0-column empty frame
        let empty_frame = encode_tdbr(&cols, &[], 0.1, 0, 5).expect("encode empty rows");
        let empty_dec = decode_tdbr_with_kinds(&empty_frame, 1024, None).expect("decode empty");
        assert_eq!(empty_dec.columns, cols);
        assert!(empty_dec.rows.into_json_rows().is_empty());

        let zero_frame = encode_tdbr(&[], &[], 0.0, 0, 0).expect("encode 0x0");
        let zero_dec = decode_tdbr_with_kinds(&zero_frame, 1024, None).expect("decode 0x0");
        assert!(zero_dec.columns.is_empty());
        assert!(zero_dec.rows.into_json_rows().is_empty());

        // Transparent JSON fallback (legacy/mock shard returning Object rows with duplicate col names)
        let legacy_json = br#"{"columns":["a","a"],"rows":[{"a":10}],"segments_scanned":2,"segments_pruned":3,"elapsed_ms":0.5,"text_output":"ok"}"#;
        let legacy = decode_shard_query_response(legacy_json, 1024 * 1024, None)
            .expect("legacy JSON fallback");
        assert_eq!(legacy.columns, vec!["a", "a"]);
        assert_eq!(legacy.segments_scanned, 2);
        assert_eq!(legacy.segments_pruned, 3);
        assert_eq!(legacy.text_output.as_deref(), Some("ok"));
        assert_eq!(
            legacy.rows.into_json_rows(),
            vec![vec![JsonValue::Int(10), JsonValue::Int(10)]]
        );
    }

    #[test]
    fn test_tdbr_rejects_malformed_truncated_and_oversized() {
        let cols = vec!["k".to_string(), "v".to_string()];
        let rows = vec![vec![JsonValue::String("abc".into()), JsonValue::Int(42)]];
        let valid = encode_tdbr(&cols, &rows, 0.25, 1, 2).expect("valid frame");

        // 1. Oversized frame exceeds max_bytes
        assert!(decode_tdbr_with_kinds(&valid, valid.len() - 1, None).is_err());

        // 2. Truncated at EVERY prefix length!
        for cut in 0..valid.len() {
            assert!(
                decode_tdbr_with_kinds(&valid[..cut], 1024 * 1024, None).is_err(),
                "truncated frame at len {cut} must fail"
            );
        }

        // 3. Trailing garbage byte
        let mut trailing = valid.clone();
        trailing.push(0x00);
        assert!(decode_tdbr_with_kinds(&trailing, 1024 * 1024, None).is_err());

        // 4. Bad magic & bad version
        let mut bad_magic = valid.clone();
        bad_magic[0] = b'X';
        assert!(decode_tdbr_with_kinds(&bad_magic, 1024 * 1024, None).is_err());

        let mut bad_ver = valid.clone();
        bad_ver[4] = 99;
        assert!(decode_tdbr_with_kinds(&bad_ver, 1024 * 1024, None).is_err());

        // 5. Column count > TDBR_MAX_COLS (4096)
        let mut too_many_cols = Vec::new();
        too_many_cols.extend_from_slice(TDBR_MAGIC);
        too_many_cols.push(TDBR_VERSION);
        too_many_cols.extend_from_slice(&0.0f64.to_le_bytes());
        too_many_cols.extend_from_slice(&0u64.to_le_bytes());
        too_many_cols.extend_from_slice(&0u64.to_le_bytes());
        too_many_cols.extend_from_slice(&((TDBR_MAX_COLS as u32) + 1).to_le_bytes());
        assert!(decode_tdbr_with_kinds(&too_many_cols, 1024 * 1024, None).is_err());

        // 6. OOM bomb: num_cols == 0, num_rows == 1_000_000
        let mut zero_col_bomb = Vec::new();
        zero_col_bomb.extend_from_slice(TDBR_MAGIC);
        zero_col_bomb.push(TDBR_VERSION);
        zero_col_bomb.extend_from_slice(&0.0f64.to_le_bytes());
        zero_col_bomb.extend_from_slice(&0u64.to_le_bytes());
        zero_col_bomb.extend_from_slice(&0u64.to_le_bytes());
        zero_col_bomb.extend_from_slice(&0u32.to_le_bytes());
        zero_col_bomb.extend_from_slice(&1_000_000u32.to_le_bytes());
        assert!(decode_tdbr_with_kinds(&zero_col_bomb, 1024 * 1024, None).is_err());

        // 7. OOM bomb: num_cols == 2, num_rows == 1_000_000 with tiny payload
        let mut row_bomb = Vec::new();
        row_bomb.extend_from_slice(TDBR_MAGIC);
        row_bomb.push(TDBR_VERSION);
        row_bomb.extend_from_slice(&0.0f64.to_le_bytes());
        row_bomb.extend_from_slice(&0u64.to_le_bytes());
        row_bomb.extend_from_slice(&0u64.to_le_bytes());
        row_bomb.extend_from_slice(&1u32.to_le_bytes());
        row_bomb.extend_from_slice(&1u32.to_le_bytes());
        row_bomb.push(b'a');
        row_bomb.extend_from_slice(&1_000_000u32.to_le_bytes());
        assert!(decode_tdbr_with_kinds(&row_bomb, 1024 * 1024, None).is_err());

        // 8. Invalid bool byte (2) and unknown cell tag (99)
        let mut bad_bool = Vec::new();
        bad_bool.extend_from_slice(TDBR_MAGIC);
        bad_bool.push(TDBR_VERSION);
        bad_bool.extend_from_slice(&0.0f64.to_le_bytes());
        bad_bool.extend_from_slice(&0u64.to_le_bytes());
        bad_bool.extend_from_slice(&0u64.to_le_bytes());
        bad_bool.extend_from_slice(&1u32.to_le_bytes());
        bad_bool.extend_from_slice(&1u32.to_le_bytes());
        bad_bool.push(b'b');
        bad_bool.extend_from_slice(&1u32.to_le_bytes());
        bad_bool.push(TDBR_TAG_BOOL);
        bad_bool.push(2u8);
        assert!(decode_tdbr_with_kinds(&bad_bool, 1024 * 1024, None).is_err());

        let mut bad_tag = bad_bool.clone();
        let len = bad_tag.len();
        bad_tag[len - 2] = 99;
        assert!(decode_tdbr_with_kinds(&bad_tag, 1024 * 1024, None).is_err());

        // 9. Invalid UTF-8 in string cell & invalid JSON in tag-5 cell
        let mut bad_utf8 = Vec::new();
        bad_utf8.extend_from_slice(TDBR_MAGIC);
        bad_utf8.push(TDBR_VERSION);
        bad_utf8.extend_from_slice(&0.0f64.to_le_bytes());
        bad_utf8.extend_from_slice(&0u64.to_le_bytes());
        bad_utf8.extend_from_slice(&0u64.to_le_bytes());
        bad_utf8.extend_from_slice(&1u32.to_le_bytes());
        bad_utf8.extend_from_slice(&1u32.to_le_bytes());
        bad_utf8.push(b's');
        bad_utf8.extend_from_slice(&1u32.to_le_bytes());
        bad_utf8.push(TDBR_TAG_STR);
        bad_utf8.extend_from_slice(&2u32.to_le_bytes());
        bad_utf8.extend_from_slice(&[0xff, 0xfe]);
        assert!(decode_tdbr_with_kinds(&bad_utf8, 1024 * 1024, None).is_err());

        let mut bad_json = Vec::new();
        bad_json.extend_from_slice(TDBR_MAGIC);
        bad_json.push(TDBR_VERSION);
        bad_json.extend_from_slice(&0.0f64.to_le_bytes());
        bad_json.extend_from_slice(&0u64.to_le_bytes());
        bad_json.extend_from_slice(&0u64.to_le_bytes());
        bad_json.extend_from_slice(&1u32.to_le_bytes());
        bad_json.extend_from_slice(&1u32.to_le_bytes());
        bad_json.push(b'j');
        bad_json.extend_from_slice(&1u32.to_le_bytes());
        bad_json.push(TDBR_TAG_JSON);
        bad_json.extend_from_slice(&3u32.to_le_bytes());
        bad_json.extend_from_slice(b"{!}");
        assert!(decode_tdbr_with_kinds(&bad_json, 1024 * 1024, None).is_err());
    }

    #[test]
    fn test_parallel_partitioned_dremel_merge_parity() {
        // 1. Single-key String (C7/C8 pattern: 4,000 groups x 2 shards = 8,000 rows >= 2,048!)
        //    Tests Count + Sum + Min + Max + Hll + DdSketch parity between 1, 4, 8, and auto partitions!
        let kinds_str = vec![
            DremelAggKind::GroupKey,
            DremelAggKind::Count,
            DremelAggKind::Sum,
            DremelAggKind::Min,
            DremelAggKind::Max,
            DremelAggKind::Hll,
            DremelAggKind::DdSketch,
        ];
        let mut str_rows: Vec<Vec<DremelCell>> = Vec::with_capacity(8_000);
        for shard in 0..2i64 {
            for g in 0..4_000i64 {
                let mut hll = HllSketch::new();
                for t in 0..5i64 {
                    hll.insert_bytes(format!("tr_{g}_{shard}_{t}").as_bytes());
                }
                let mut dd = DdSketch::new(0.01);
                dd.add(((g % 50) + 1 + shard * 10) as f64);
                dd.add(((g % 50) + 25 + shard * 10) as f64);
                str_rows.push(vec![
                    DremelCell::Json(JsonValue::String(format!("sess_{g:05}"))),
                    DremelCell::Json(JsonValue::Int(10 + shard)),
                    DremelCell::Json(JsonValue::Float((g as f64) * 0.25 + shard as f64)),
                    DremelCell::Json(JsonValue::Float((shard + 1) as f64)),
                    DremelCell::Json(JsonValue::Float((shard + 100) as f64)),
                    DremelCell::Hll(Box::new(hll)),
                    DremelCell::Dd(Box::new(dd)),
                ]);
            }
        }
        let norm_str = |accs: Vec<Vec<DremelAcc>>| -> BTreeMap<String, (i64, i64, i64, i64, u64, i64)> {
            accs.into_iter()
                .map(|a| {
                    let k = a[0].as_cell().as_str().unwrap().to_string();
                    let cnt = a[1].as_cell().as_i64().unwrap();
                    let sum_e6 = (a[2].as_cell().as_f64().unwrap() * 1e6).round() as i64;
                    let mn = a[3].as_cell().as_f64().unwrap().round() as i64;
                    let mx = a[4].as_cell().as_f64().unwrap().round() as i64;
                    let hll_est = match &a[5] {
                        DremelAcc::Hll(h) => h.estimate(),
                        _ => panic!("expected Hll"),
                    };
                    let dd_p95 = match &a[6] {
                        DremelAcc::Dd(d) => (d.quantile(0.95) * 1e6).round() as i64,
                        _ => panic!("expected Dd"),
                    };
                    (k, (cnt, sum_e6, mn, mx, hll_est, dd_p95))
                })
                .collect()
        };
        let ref_str = norm_str(reduce_dremel_rows_with_parts(
            str_rows.clone(),
            &kinds_str,
            Some(1),
        ));
        assert_eq!(ref_str.len(), 4_000);
        for parts in [Some(4), Some(8), None] {
            let got = norm_str(reduce_dremel_rows_with_parts(
                str_rows.clone(),
                &kinds_str,
                parts,
            ));
            assert_eq!(got, ref_str, "String parallel Dremel mismatch for parts={parts:?}");
        }

        // 2. Single-key i64 (C4 `toStartOfHour(start_time)` pattern: timestamps divisible by 2^13!
        //    48 hours x 8 shards = 384 rows >= 256 with Hll + DdSketch, roundtripped through TDBR!)
        let cols_c4 = vec![
            "hr".to_string(),
            "cnt".to_string(),
            "hll_t".to_string(),
            "dd_dur".to_string(),
            "sum_c".to_string(),
        ];
        let kinds_c4 = vec![
            DremelAggKind::GroupKey,
            DremelAggKind::Count,
            DremelAggKind::Hll,
            DremelAggKind::DdSketch,
            DremelAggKind::Sum,
        ];
        let base_hr = 1_762_041_600_000_000_000i64;
        let mut c4_dremel_rows: Vec<Vec<DremelCell>> = Vec::new();
        for shard in 0..8i64 {
            let mut shard_json_rows = Vec::with_capacity(48);
            for hr in 0..48i64 {
                let mut hll = HllSketch::new();
                for t in 0..12i64 {
                    hll.insert_bytes(format!("c4_{hr}_{shard}_{t}").as_bytes());
                }
                let mut dd = DdSketch::new(0.01);
                dd.add((10 + shard * 5 + (hr % 7)) as f64);
                dd.add((100 + shard * 10 + (hr % 13)) as f64);
                shard_json_rows.push(vec![
                    JsonValue::Int(base_hr + hr * 3_600_000_000_000),
                    JsonValue::Int(50 + shard),
                    JsonValue::String(hll.to_wire_b64()),
                    JsonValue::String(dd.to_wire_b64()),
                    JsonValue::Float(1.5 + shard as f64),
                ]);
            }
            let frame = encode_tdbr(&cols_c4, &shard_json_rows, 0.5, 4, 10).expect("encode C4");
            let dec =
                decode_tdbr_with_kinds(&frame, 16 * 1024 * 1024, Some(&kinds_c4)).expect("dec C4");
            c4_dremel_rows.extend(dec.rows.into_dremel_rows());
        }
        // Verify SplitMix64 spreads `toStartOfHour` timestamps across partitions (NOT all bucket 0!)
        let buckets = partition_dremel_rows(c4_dremel_rows.clone(), &[0], 8);
        let non_empty_buckets = buckets.iter().filter(|b| !b.is_empty()).count();
        assert!(
            non_empty_buckets >= 6,
            "toStartOfHour timestamps must spread across partitions, got only {non_empty_buckets}/8"
        );
        let norm_c4 = |accs: Vec<Vec<DremelAcc>>| -> BTreeMap<i64, (i64, u64, i64, i64)> {
            accs.into_iter()
                .map(|a| {
                    let hr = a[0].as_cell().as_i64().unwrap();
                    let cnt = a[1].as_cell().as_i64().unwrap();
                    let hll_est = match &a[2] {
                        DremelAcc::Hll(h) => h.estimate(),
                        _ => panic!("expected Hll"),
                    };
                    let dd_p95 = match &a[3] {
                        DremelAcc::Dd(d) => (d.quantile(0.95) * 1e6).round() as i64,
                        _ => panic!("expected Dd"),
                    };
                    let sum_e6 = (a[4].as_cell().as_f64().unwrap() * 1e6).round() as i64;
                    (hr, (cnt, hll_est, dd_p95, sum_e6))
                })
                .collect()
        };
        let ref_c4 = norm_c4(reduce_dremel_rows_with_parts(
            c4_dremel_rows.clone(),
            &kinds_c4,
            Some(1),
        ));
        assert_eq!(ref_c4.len(), 48);
        for parts in [Some(4), Some(8), None] {
            let got = norm_c4(reduce_dremel_rows_with_parts(
                c4_dremel_rows.clone(),
                &kinds_c4,
                parts,
            ));
            assert_eq!(got, ref_c4, "C4 Int parallel Dremel mismatch for parts={parts:?}");
        }

        // 3. Multi-key GROUP BY (3,000 rows >= 2,048 with escaped strings + NULLs!)
        let kinds_multi = vec![
            DremelAggKind::GroupKey,
            DremelAggKind::GroupKey,
            DremelAggKind::Count,
            DremelAggKind::Max,
        ];
        let mut multi_rows: Vec<Vec<DremelCell>> = Vec::with_capacity(3_000);
        for shard in 0..3i64 {
            for i in 0..1_000i64 {
                let k1 = if i % 25 == 0 {
                    JsonValue::Null
                } else if i % 10 == 0 {
                    JsonValue::String(format!("quoted \"k_{i}\""))
                } else {
                    JsonValue::String(format!("k_{i}"))
                };
                multi_rows.push(vec![
                    DremelCell::Json(k1),
                    DremelCell::Json(JsonValue::Int(i % 7)),
                    DremelCell::Json(JsonValue::Int(1 + shard)),
                    DremelCell::Json(JsonValue::Int(i + shard * 10)),
                ]);
            }
        }
        let norm_multi = |accs: Vec<Vec<DremelAcc>>| -> BTreeMap<(String, i64), (i64, i64)> {
            accs.into_iter()
                .map(|a| {
                    let k1 = a[0].as_cell().to_canonical_string();
                    let k2 = a[1].as_cell().as_i64().unwrap();
                    let cnt = a[2].as_cell().as_i64().unwrap();
                    let mx = a[3].as_cell().as_i64().unwrap();
                    ((k1, k2), (cnt, mx))
                })
                .collect()
        };
        let ref_multi = norm_multi(reduce_dremel_rows_with_parts(
            multi_rows.clone(),
            &kinds_multi,
            Some(1),
        ));
        for parts in [Some(4), Some(8), None] {
            let got = norm_multi(reduce_dremel_rows_with_parts(
                multi_rows.clone(),
                &kinds_multi,
                parts,
            ));
            assert_eq!(got, ref_multi, "Multi-key parallel Dremel mismatch for parts={parts:?}");
        }
    }

    #[test]
    fn test_strip_trailing_order_limit_offset_preserves_group_by_having_and_quotes() {
        // C7-style grouped query: strips ORDER BY + LIMIT cleanly while preserving GROUP BY
        let c7 = "SELECT end_user_id, count(), sum(cost_usd) FROM spans WHERE project_id = 'order by limit 10' GROUP BY end_user_id ORDER BY sum(cost_usd) DESC LIMIT 50 OFFSET 5;";
        assert_eq!(
            strip_trailing_order_limit_offset(c7),
            "SELECT end_user_id, count(), sum(cost_usd) FROM spans WHERE project_id = 'order by limit 10' GROUP BY end_user_id"
        );

        // Preserves HAVING and nested parenthesized ORDER BY inside expressions/subqueries!
        let with_having = "SELECT model, count() FROM spans WHERE name != 'ORDER BY x' GROUP BY model HAVING count() > 5 ORDER\n  BY 2 DESC LIMIT 10";
        assert_eq!(
            strip_trailing_order_limit_offset(with_having),
            "SELECT model, count() FROM spans WHERE name != 'ORDER BY x' GROUP BY model HAVING count() > 5"
        );

        // Preserves comments containing ORDER BY and cuts only top-level trailing ORDER BY
        let with_comment = "SELECT model, count() /* ORDER BY fake */ FROM spans GROUP BY model -- LIMIT 99\nORDER BY count() DESC";
        assert_eq!(
            strip_trailing_order_limit_offset(with_comment),
            "SELECT model, count() /* ORDER BY fake */ FROM spans GROUP BY model -- LIMIT 99"
        );
    }

    #[test]
    fn test_shard_thread_prepartitioned_dremel_and_simple_agg_parity() {
        // 1. C7 simple-agg (`GROUP BY end_user_id`, COUNT/SUM/MAX) across 8 shards x 500 groups = 4,000 rows!
        let cols_c7 = vec![
            "end_user_id".to_string(),
            "cnt".to_string(),
            "sum_cost".to_string(),
            "max_ts".to_string(),
        ];
        let kinds_c7 = vec![
            DremelAggKind::GroupKey,
            DremelAggKind::Count,
            DremelAggKind::Sum,
            DremelAggKind::Max,
        ];
        let pp_c7 = ShardPrePartitionCfg {
            gci: 0,
            num_parts: 8,
            part_bh: crate::query::executor::FastBuildHasher::new(),
            expected_cols: cols_c7.len(),
        };
        let mut flat_rows_c7: Vec<Vec<DremelCell>> = Vec::with_capacity(4_000);
        let mut payloads_c7: Vec<ShardQueryPayload> = Vec::with_capacity(8);
        for shard in 0..8i64 {
            let mut shard_rows = Vec::with_capacity(500);
            for u in 0..500i64 {
                let row = vec![
                    JsonValue::String(format!("user_{u:04}")),
                    JsonValue::Int(10 + shard),
                    JsonValue::Float((u + 1) as f64 * 0.5 + shard as f64),
                    JsonValue::Int(1_000_000 + u * 10 + shard),
                ];
                flat_rows_c7.push(row.iter().cloned().map(DremelCell::Json).collect());
                shard_rows.push(row);
            }
            let frame = encode_tdbr(&cols_c7, &shard_rows, 0.3, 1, 0).expect("encode C7");
            let dec = decode_tdbr_with_opts(&frame, 16 * 1024 * 1024, None, Some(pp_c7))
                .expect("decode C7 prepart");
            assert!(matches!(dec.rows, ShardRows::PartitionedDremel(_)));
            payloads_c7.push(dec);
        }
        let part_chunks = transpose_shard_prepartitioned_chunks(payloads_c7, pp_c7);
        let got_c7 = reduce_prepartitioned_simple_agg(part_chunks, 4_000, 0, &kinds_c7);
        let ref_c7: Vec<Vec<JsonValue>> =
            reduce_dremel_rows_with_parts(flat_rows_c7, &kinds_c7, Some(1))
                .into_iter()
                .map(|accs| accs.into_iter().map(|a| a.into_json()).collect())
                .collect();
        let norm_c7 = |rows: Vec<Vec<JsonValue>>| -> BTreeMap<String, (i64, i64, i64)> {
            rows.into_iter()
                .map(|r| {
                    (
                        r[0].as_str().unwrap().to_string(),
                        (
                            r[1].as_i64().unwrap(),
                            (r[2].as_f64().unwrap() * 1e6).round() as i64,
                            r[3].as_i64().unwrap(),
                        ),
                    )
                })
                .collect()
        };
        assert_eq!(norm_c7(got_c7), norm_c7(ref_c7));

        // 2. C8/C4 Dremel plan with HllSketch + DdSketch pre-decoded AND pre-partitioned directly from TDBR!
        let sql = "SELECT trace_session_id, COUNT(*) AS cnt, COUNT(DISTINCT trace_id) AS uniq_t, P95(duration_ms) AS p95 FROM spans GROUP BY trace_session_id";
        let stmt = crate::query::parser::parse_query(sql).expect("parse C8 SQL");
        let crate::query::ast::Statement::Select(sel) = stmt else {
            panic!("expected Select");
        };
        let plan = build_dremel_plan(sql, &sel).expect("build C8 dremel plan");
        let pp_c8 = ShardPrePartitionCfg {
            gci: 0,
            num_parts: 8,
            part_bh: crate::query::executor::FastBuildHasher::new(),
            expected_cols: plan.map_kinds.len(),
        };
        let map_cols: Vec<String> = (0..plan.map_kinds.len()).map(|i| format!("c{i}")).collect();
        let mut flat_rows_c8: Vec<Vec<DremelCell>> = Vec::new();
        let mut payloads_c8: Vec<ShardQueryPayload> = Vec::new();
        for shard in 0..8i64 {
            let mut shard_rows = Vec::with_capacity(64);
            for s in 0..64i64 {
                let mut hll = HllSketch::new();
                for t in 0..8i64 {
                    hll.insert_bytes(format!("tid_{s}_{shard}_{t}").as_bytes());
                }
                let mut dd = DdSketch::new(0.01);
                dd.add((10 + s + shard * 3) as f64);
                dd.add((100 + s + shard * 7) as f64);
                let row = vec![
                    JsonValue::String(format!("sess_{s:03}")),
                    JsonValue::Int(20 + shard),
                    JsonValue::String(hll.to_wire_b64()),
                    JsonValue::String(dd.to_wire_b64()),
                ];
                flat_rows_c8.push(row.iter().cloned().map(DremelCell::Json).collect());
                shard_rows.push(row);
            }
            let frame = encode_tdbr(&map_cols, &shard_rows, 0.2, 2, 1).expect("encode C8");
            let dec = decode_tdbr_with_opts(
                &frame,
                16 * 1024 * 1024,
                Some(&plan.map_kinds),
                Some(pp_c8),
            )
            .expect("decode C8 prepart");
            assert!(matches!(dec.rows, ShardRows::PartitionedDremel(_)));
            payloads_c8.push(dec);
        }
        let chunks_c8 = transpose_shard_prepartitioned_chunks(payloads_c8, pp_c8);
        let got_c8 = reduce_and_finalize_prepartitioned_dremel_plan(chunks_c8, 512, 0, &plan);
        let ref_c8 = reduce_and_finalize_dremel_plan(flat_rows_c8, &plan);
        let norm_c8 = |rows: Vec<Vec<JsonValue>>| -> BTreeMap<String, (i64, i64, i64)> {
            rows.into_iter()
                .map(|r| {
                    (
                        r[0].as_str().unwrap().to_string(),
                        (
                            r[1].as_i64().unwrap(),
                            r[2].as_i64().unwrap(),
                            (r[3].as_f64().unwrap() * 1e6).round() as i64,
                        ),
                    )
                })
                .collect()
        };
        assert_eq!(norm_c8(got_c8), norm_c8(ref_c8));
    }

    #[test]
    fn test_blocking_accept_instant_shutdown_and_drop_wakeup() {
        // 1. Verify ServerHandle with wildcard `0.0.0.0:0` + health listener stops cleanly via `.stop()` and `Drop`
        let tmp_dir = std::env::temp_dir().join(format!(
            "tdb_r4_wake_{}_{}",
            std::process::id(),
            now_unix_nanos()
        ));
        let db = crate::engine::TrajectDb::open(crate::engine::DbConfig::new(&tmp_dir))
            .expect("open temp db");
        let mut hcfg = crate::server::http::HttpServerConfig::new("0.0.0.0:0");
        hcfg.health_bind_addr = Some("127.0.0.1:0".into());
        hcfg.workers = 2;
        let srv = crate::server::http::spawn_server_with_config(db.clone(), hcfg)
            .expect("spawn server on 0.0.0.0:0");
        let t0 = Instant::now();
        srv.stop();
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "ServerHandle::stop must wake blocking accept instantaneously"
        );

        // Also verify implicit Drop wakes blocking accept cleanly without hanging!
        {
            let _srv_drop =
                crate::server::http::spawn_server(db, "127.0.0.1:0", 2).expect("spawn server drop");
        }

        // 2. Verify CoordinatorHandle with wildcard `0.0.0.0:0` + health listener stops cleanly via `.stop()` and `Drop`
        let mut ring = ConsistentHashRing::new(16);
        ring.add_shard(0, vec!["http://127.0.0.1:1".into()]);
        let mut ccfg = CoordinatorConfig::new("0.0.0.0:0");
        ccfg.health_bind_addr = Some("127.0.0.1:0".into());
        ccfg.workers = 4;
        ccfg.health_probe_interval_ms = 60_000;
        let coord = spawn_coordinator_with_config(ring.clone(), ccfg)
            .expect("spawn coordinator on 0.0.0.0:0");
        let t1 = Instant::now();
        coord.stop();
        assert!(
            t1.elapsed() < Duration::from_secs(2),
            "CoordinatorHandle::stop must wake blocking accept instantaneously"
        );
        {
            let mut ccfg2 = CoordinatorConfig::new("127.0.0.1:0");
            ccfg2.workers = 4;
            ccfg2.health_probe_interval_ms = 60_000;
            let _coord_drop =
                spawn_coordinator_with_config(ring, ccfg2).expect("spawn coordinator drop");
        }
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn test_zero_copy_raw_tdbr_streaming_reducer_c7_c8_and_c4_parity() {
        let make_raw_frame = |cols: &[String], rows: &[Vec<JsonValue>]| -> RawTdbrFrame {
            let bytes = encode_tdbr(cols, rows, 0.25, 1, 0).expect("encode_tdbr");
            let (_, _, _, _, rows_offset, _num_cols, num_rows) =
                validate_tdbr_header_only(&bytes, 64 * 1024 * 1024).expect("validate header");
            RawTdbrFrame {
                bytes,
                rows_offset,
                num_rows,
            }
        };

        // 1. Case A (C7 pattern): 4,000 String groups x 4 shards = 16,000 rows (`Count`, `Sum`, `Min`, `Max` incl. NULLs & String Max!)
        //    Verifies BOTH full output AND per-partition Top-50 (`ORDER BY sum_cost DESC, end_user_id ASC LIMIT 50`)!
        let cols_c7 = vec![
            "end_user_id".to_string(),
            "cnt".to_string(),
            "sum_cost".to_string(),
            "min_ts".to_string(),
            "max_model".to_string(),
        ];
        let kinds_c7 = vec![
            DremelAggKind::GroupKey,
            DremelAggKind::Count,
            DremelAggKind::Sum,
            DremelAggKind::Min,
            DremelAggKind::Max,
        ];
        let mut raw_frames_c7 = Vec::new();
        let mut ref_cells_c7 = Vec::new();
        for shard in 0..4i64 {
            let mut srows = Vec::with_capacity(4_000);
            for u in 0..4_000i64 {
                let sum_cell = if u % 37 == 0 && shard == 0 {
                    JsonValue::Null
                } else {
                    JsonValue::Float(((u * 13) % 997) as f64 * 0.1 + shard as f64)
                };
                let row = vec![
                    JsonValue::String(format!("user_{u:04}")),
                    JsonValue::Int(5 + shard),
                    sum_cell,
                    JsonValue::Int(10_000 + u - shard * 5),
                    JsonValue::String(format!("model_{}", (u + shard) % 9)),
                ];
                ref_cells_c7.push(row.iter().cloned().map(DremelCell::Json).collect());
                srows.push(row);
            }
            raw_frames_c7.push(make_raw_frame(&cols_c7, &srows));
        }
        let frame_refs_c7: Vec<&RawTdbrFrame> = raw_frames_c7.iter().collect();
        let got_full_c7 = reduce_raw_tdbr_single_key(
            &frame_refs_c7,
            16_000,
            0,
            &kinds_c7,
            InlineFinalMode::SimpleAgg,
            None,
        )
        .expect("raw TDBR C7 full");
        let ref_full_c7: Vec<Vec<JsonValue>> =
            reduce_dremel_rows_with_parts(ref_cells_c7, &kinds_c7, Some(1))
                .into_iter()
                .map(|accs| accs.into_iter().map(|a| a.into_json()).collect())
                .collect();
        let norm_c7 = |rows: Vec<Vec<JsonValue>>| -> BTreeMap<String, (i64, Option<i64>, i64, String)> {
            rows.into_iter()
                .map(|r| {
                    (
                        r[0].as_str().unwrap().to_string(),
                        (
                            r[1].as_i64().unwrap(),
                            r[2].as_f64().map(|f| (f * 1e6).round() as i64),
                            r[3].as_i64().unwrap(),
                            r[4].as_str().unwrap().to_string(),
                        ),
                    )
                })
                .collect()
        };
        assert_eq!(norm_c7(got_full_c7), norm_c7(ref_full_c7.clone()));

        // Verify per-partition Top-50 (allocating <= 200 Strings instead of 4,000!) matches global Top-50 bit-for-bit!
        let order_c7 = [(2usize, true), (0usize, false)];
        let mut got_topk_c7 = reduce_raw_tdbr_single_key(
            &frame_refs_c7,
            16_000,
            0,
            &kinds_c7,
            InlineFinalMode::SimpleAgg,
            Some((50, &order_c7)),
        )
        .expect("raw TDBR C7 top-k");
        assert!(
            got_topk_c7.len() <= 200,
            "per-partition top-k must prune to <= 4*50 rows, got {}",
            got_topk_c7.len()
        );
        let cmp_c7 = |a: &Vec<JsonValue>, b: &Vec<JsonValue>| {
            let o1 = cell_sort_cmp(&a[2], &b[2]).reverse();
            if o1 != std::cmp::Ordering::Equal {
                return o1;
            }
            cell_sort_cmp(&a[0], &b[0])
        };
        got_topk_c7.sort_by(cmp_c7);
        got_topk_c7.truncate(50);
        let mut ref_topk_c7 = ref_full_c7;
        ref_topk_c7.sort_by(cmp_c7);
        ref_topk_c7.truncate(50);
        assert_eq!(got_topk_c7, ref_topk_c7);

        // 2. Case B (C8 pattern): String key + Count + HLL + Avg + Sum + Top-50 (`ORDER BY uniq_t DESC, sess ASC LIMIT 50`)!
        let sql_c8 = "SELECT trace_session_id, COUNT(*) AS cnt, COUNT(DISTINCT trace_id) AS uniq_t, AVG(duration_ms) AS avg_d, SUM(cost_usd) AS sum_c FROM spans GROUP BY trace_session_id ORDER BY uniq_t DESC, trace_session_id ASC LIMIT 50";
        let crate::query::ast::Statement::Select(sel_c8) =
            crate::query::parser::parse_query(sql_c8).unwrap()
        else {
            panic!("expected Select");
        };
        let plan_c8 = build_dremel_plan(sql_c8, &sel_c8).expect("C8 plan");
        let map_cols_c8: Vec<String> = (0..plan_c8.map_kinds.len()).map(|i| format!("c{i}")).collect();
        let mut raw_frames_c8 = Vec::new();
        let mut ref_cells_c8 = Vec::new();
        for shard in 0..4i64 {
            let mut srows = Vec::with_capacity(600);
            for s in 0..600i64 {
                let mut hll = HllSketch::new();
                for t in 0..((s % 7) + 1) {
                    hll.insert_bytes(format!("t_{s}_{shard}_{t}").as_bytes());
                }
                let row = vec![
                    JsonValue::String(format!("sess_{s:04}")),
                    JsonValue::Int(4 + shard),
                    JsonValue::String(hll.to_wire_b64()),
                    JsonValue::Float((s + 1) as f64 * 10.0),
                    JsonValue::Int(4 + shard),
                    JsonValue::Float(0.25 * (shard + 1) as f64),
                ];
                ref_cells_c8.push(row.iter().cloned().map(DremelCell::Json).collect());
                srows.push(row);
            }
            raw_frames_c8.push(make_raw_frame(&map_cols_c8, &srows));
        }
        let frame_refs_c8: Vec<&RawTdbrFrame> = raw_frames_c8.iter().collect();
        let order_c8 = [(2usize, true), (0usize, false)];
        let mut got_c8 = reduce_raw_tdbr_single_key(
            &frame_refs_c8,
            2_400,
            0,
            &plan_c8.map_kinds,
            InlineFinalMode::DremelPlan(&plan_c8),
            Some((50, &order_c8)),
        )
        .expect("raw TDBR C8");
        let mut ref_c8 = reduce_and_finalize_dremel_plan(ref_cells_c8, &plan_c8);
        let cmp_c8 = |a: &Vec<JsonValue>, b: &Vec<JsonValue>| {
            let o1 = cell_sort_cmp(&a[2], &b[2]).reverse();
            if o1 != std::cmp::Ordering::Equal {
                return o1;
            }
            cell_sort_cmp(&a[0], &b[0])
        };
        got_c8.sort_by(cmp_c8);
        got_c8.truncate(50);
        ref_c8.sort_by(cmp_c8);
        ref_c8.truncate(50);
        assert_eq!(got_c8, ref_c8);

        // 3. Case B (C4 pattern): `i64` `toStartOfHour` key + Dense 16 KiB HLL + `PostExpr` + `HAVING`!
        let sql_c4 = "SELECT toStartOfHour(start_time) AS hr, COUNT(*) AS cnt, COUNT_IF(status = 'ERROR') AS errs, COUNT(DISTINCT trace_id) AS uniq_t, CASE WHEN COUNT(*) = 0 THEN 0.0 ELSE COUNT_IF(status = 'ERROR') / COUNT(*) END AS err_rate FROM spans GROUP BY hr HAVING COUNT(*) >= 10";
        let crate::query::ast::Statement::Select(sel_c4) =
            crate::query::parser::parse_query(sql_c4).unwrap()
        else {
            panic!("expected Select");
        };
        let plan_c4 = build_dremel_plan(sql_c4, &sel_c4).expect("C4 plan");
        let map_cols_c4: Vec<String> = (0..plan_c4.map_kinds.len()).map(|i| format!("c{i}")).collect();
        let base_hr = 1_762_041_600_000_000_000i64;
        let mut raw_frames_c4 = Vec::new();
        let mut ref_cells_c4 = Vec::new();
        for shard in 0..4i64 {
            let mut srows = Vec::with_capacity(24);
            for hr in 0..24i64 {
                let mut hll = HllSketch::new();
                // Promote to Dense (> 512 unique hashes) on even hours, Sparse on odd hours!
                let n_tids = if hr % 2 == 0 { 650 } else { 15 };
                for t in 0..n_tids {
                    hll.insert_bytes(format!("c4_hr{hr}_s{shard}_t{t}").as_bytes());
                }
                let cnt = if hr == 0 { 1 } else { 20 + shard };
                let errs = if hr == 0 { 0 } else { 2 + shard };
                let row = vec![
                    JsonValue::Int(base_hr + hr * 3_600_000_000_000),
                    JsonValue::Int(cnt),
                    JsonValue::Int(errs),
                    JsonValue::String(hll.to_wire_b64()),
                ];
                ref_cells_c4.push(row.iter().cloned().map(DremelCell::Json).collect());
                srows.push(row);
            }
            raw_frames_c4.push(make_raw_frame(&map_cols_c4, &srows));
        }
        let frame_refs_c4: Vec<&RawTdbrFrame> = raw_frames_c4.iter().collect();
        let mut got_c4 = reduce_raw_tdbr_single_key(
            &frame_refs_c4,
            96,
            0,
            &plan_c4.map_kinds,
            InlineFinalMode::DremelPlan(&plan_c4),
            None,
        )
        .expect("raw TDBR C4");
        let mut ref_c4 = reduce_and_finalize_dremel_plan(ref_cells_c4, &plan_c4);
        got_c4.sort_by(|a, b| cell_sort_cmp(&a[0], &b[0]));
        ref_c4.sort_by(|a, b| cell_sort_cmp(&a[0], &b[0]));
        assert_eq!(got_c4.len(), 23, "HAVING COUNT(*) >= 10 must filter hr=0");
        assert_eq!(got_c4, ref_c4);

        // 4. Non-zero group key column (`gci = 1`), Unsupported fallback on NULL/mixed key, and Malformed rejection!
        let cols_g1 = vec!["cnt".to_string(), "k".to_string()];
        let kinds_g1 = vec![DremelAggKind::Count, DremelAggKind::GroupKey];
        let f_g1 = make_raw_frame(
            &cols_g1,
            &[
                vec![JsonValue::Int(3), JsonValue::String("x".into())],
                vec![JsonValue::Int(7), JsonValue::String("x".into())],
            ],
        );
        let got_g1 = reduce_raw_tdbr_single_key(
            &[&f_g1],
            2,
            1,
            &kinds_g1,
            InlineFinalMode::SimpleAgg,
            None,
        )
        .expect("gci=1 raw TDBR");
        assert_eq!(got_g1, vec![vec![JsonValue::Int(10), JsonValue::String("x".into())]]);

        let f_null_key = make_raw_frame(
            &cols_g1,
            &[vec![JsonValue::Int(1), JsonValue::Null]],
        );
        assert!(matches!(
            reduce_raw_tdbr_single_key(&[&f_null_key], 1, 1, &kinds_g1, InlineFinalMode::SimpleAgg, None),
            Err(RawTdbrErr::Unsupported)
        ));

        let f_mixed_key = make_raw_frame(
            &cols_g1,
            &[
                vec![JsonValue::Int(1), JsonValue::String("a".into())],
                vec![JsonValue::Int(2), JsonValue::Int(5)],
            ],
        );
        assert!(matches!(
            reduce_raw_tdbr_single_key(&[&f_mixed_key], 2, 1, &kinds_g1, InlineFinalMode::SimpleAgg, None),
            Err(RawTdbrErr::Unsupported)
        ));

        let mut f_trailing = make_raw_frame(
            &cols_g1,
            &[vec![JsonValue::Int(1), JsonValue::String("a".into())]],
        );
        f_trailing.bytes.push(0x99);
        assert!(matches!(
            reduce_raw_tdbr_single_key(&[&f_trailing], 1, 1, &kinds_g1, InlineFinalMode::SimpleAgg, None),
            Err(RawTdbrErr::Malformed(_))
        ));
    }

    #[test]
    fn test_coordinator_routes_arbitrary_key_and_multiway_joins_to_shuffle_join() {
        let arbitrary_join_sqls = [
            "SELECT s.user_id AS uid, sc.value_num AS score FROM spans s INNER JOIN scores sc ON s.user_id = sc.value_cat ORDER BY uid LIMIT 10",
            "SELECT s.user_id, sc.name FROM spans s LEFT JOIN scores sc ON s.user_id = sc.value_cat WHERE s.status = 'OK'",
            "SELECT s.user_id, sc.name FROM spans s RIGHT JOIN scores sc ON s.user_id = sc.value_cat",
            "SELECT s.user_id, sc.name FROM spans s FULL OUTER JOIN scores sc ON s.user_id = sc.value_cat",
            "SELECT s.user_id AS uid, m.kind AS tier, COUNT(*) AS cnt, SUM(s.cost_usd) AS total_cost \
             FROM spans s LEFT JOIN scores sc ON s.user_id = sc.value_cat \
             INNER JOIN memories m ON s.user_id = m.user_id \
             GROUP BY s.user_id, m.kind HAVING COUNT(*) >= 2 ORDER BY total_cost DESC LIMIT 20",
        ];
        for sql in arbitrary_join_sqls {
            let plan = validate_coordinator_multi_shard_sql(sql)
                .unwrap_or_else(|e| panic!("expected valid plan for '{sql}', got: {e}"));
            assert!(
                matches!(plan, CoordinatorQueryPlanKind::ShuffleJoin),
                "expected ShuffleJoin for '{sql}', got {plan:?}"
            );
        }

        // Trace-colocated spans self-join remains on fast shard-local path (NOT ShuffleJoin).
        let colocated_self = "SELECT c.trace_id, c.span_id FROM spans c INNER JOIN spans p ON c.trace_id = p.trace_id";
        let plan_self = validate_coordinator_multi_shard_sql(colocated_self).unwrap();
        assert!(
            !matches!(plan_self, CoordinatorQueryPlanKind::ShuffleJoin),
            "trace-colocated spans self-join should stay shard-local"
        );
    }
}
