//! Live Networked Multi-Node mTLS Raft Consensus Control Plane.
//!
//! Runs a production Raft cluster over real TCP / TLS 1.3 / mTLS (`rustls`) sockets with:
//! - CRC32C-verified binary framed RPCs (`RequestVote`, `AppendEntries`, `InstallSnapshot`, `ClientPropose`, `Status`)
//! - Independent per-peer async replication threads (a slow/partitioned peer NEVER delays healthy heartbeats!)
//! - Leader §5.4.2 no-op on election + Leader Check-Quorum lease step-down (no stale split-brain leader!)
//! - Strict term-verified `propose_and_wait` (NEVER falsely acknowledges an entry overwritten by a higher term!)
//! - Replicated `ClusterCatalogStateMachine` + snapshot validation BEFORE `handle_install_snapshot`
//! - Automatic leader forwarding on follower `propose_and_wait(...)` calls

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use crate::cluster::raft::{
    encode_lossless_u64_json, AppendEntriesReq, AppendEntriesResp, InstallSnapshotReq,
    InstallSnapshotResp, RaftLogEntry, RaftNode, RaftRole, RaftStateSnapshot, RequestVoteReq,
    RequestVoteResp,
};
use crate::cluster::sharding::ConsistentHashRing;
use crate::codec::json::{self, JsonValue};
use crate::crypto::crc32c::crc32c;
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig, TlsServerConfig};
use crate::error::{DbError, Result};
use crate::server::http::upload_time;

pub(super) mod admission;

pub use admission::{
    admission_prometheus_metrics, AdmissionCounts, DEFAULT_MAX_CONNECTIONS_PER_ADDRESS,
};

const FRAME_MAGIC: &[u8; 4] = b"TRFT";
const MAX_FRAME_BYTES: usize = 96 * 1024 * 1024;
/// A frame whose sender was checked is dropped when nothing more arrives for this long.
const FRAME_STALL: Duration = Duration::from_millis(1500);
/// Readers of the control-plane listener. As many consensus frames may wait for a worker.
const READERS: usize = 16;
/// Forwarded proposals that may wait for a worker. Two workers wait for their quorum, so a short
/// burst needs more room than the consensus frames.
const MAX_QUEUED_PROPOSALS: usize = 64;
/// Memory that the frames in one of the two queues may hold. One frame can have 96 MiB, so their
/// number does not limit it.
const MAX_QUEUED_BYTES: usize = 128 * 1024 * 1024;
/// A forwarded proposal that waited longer is not started. Its sender stops waiting after 4 s
/// and tries again, so the commit could come too late and the command would be proposed twice.
const MAX_PROPOSAL_WAIT: Duration = Duration::from_secs(1);
const LEADER_NOOP_CMD: &[u8] = br#"{"op":"noop"}"#;

const MSG_REQUEST_VOTE_REQ: u8 = 1;
const MSG_REQUEST_VOTE_RESP: u8 = 2;
const MSG_APPEND_ENTRIES_REQ: u8 = 3;
const MSG_APPEND_ENTRIES_RESP: u8 = 4;
const MSG_INSTALL_SNAPSHOT_REQ: u8 = 5;
const MSG_INSTALL_SNAPSHOT_RESP: u8 = 6;
const MSG_CLIENT_PROPOSE_REQ: u8 = 7;
const MSG_CLIENT_PROPOSE_RESP: u8 = 8;
const MSG_STATUS_REQ: u8 = 9;
const MSG_STATUS_RESP: u8 = 10;

/// Authoritative cluster metadata command replicated through Raft consensus.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClusterCatalogCommand {
    RegisterShard {
        shard_id: u32,
        endpoints: Vec<String>,
    },
    PromoteReplica {
        shard_id: u32,
        new_primary: String,
    },
    RemoveShard {
        shard_id: u32,
    },
    UpdateEpochFence {
        resource: String,
        epoch: u64,
        owner: String,
    },
    SetMetadata {
        key: String,
        value: String,
    },
    Noop,
}

impl ClusterCatalogCommand {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        match self {
            Self::RegisterShard {
                shard_id,
                endpoints,
            } => {
                m.insert("op".into(), JsonValue::String("register_shard".into()));
                m.insert("shard_id".into(), JsonValue::Int(*shard_id as i64));
                m.insert(
                    "endpoints".into(),
                    JsonValue::Array(endpoints.iter().cloned().map(JsonValue::String).collect()),
                );
            }
            Self::PromoteReplica {
                shard_id,
                new_primary,
            } => {
                m.insert("op".into(), JsonValue::String("promote_replica".into()));
                m.insert("shard_id".into(), JsonValue::Int(*shard_id as i64));
                m.insert("new_primary".into(), JsonValue::String(new_primary.clone()));
            }
            Self::RemoveShard { shard_id } => {
                m.insert("op".into(), JsonValue::String("remove_shard".into()));
                m.insert("shard_id".into(), JsonValue::Int(*shard_id as i64));
            }
            Self::UpdateEpochFence {
                resource,
                epoch,
                owner,
            } => {
                m.insert("op".into(), JsonValue::String("update_fence".into()));
                m.insert("resource".into(), JsonValue::String(resource.clone()));
                m.insert("epoch".into(), JsonValue::Int(*epoch as i64));
                m.insert("owner".into(), JsonValue::String(owner.clone()));
            }
            Self::SetMetadata { key, value } => {
                m.insert("op".into(), JsonValue::String("set_meta".into()));
                m.insert("key".into(), JsonValue::String(key.clone()));
                m.insert("value".into(), JsonValue::String(value.clone()));
            }
            Self::Noop => {
                m.insert("op".into(), JsonValue::String("noop".into()));
            }
        }
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(bytes)
            .map_err(|_| DbError::InvalidArgument("non-utf8 catalog command".into()))?;
        let v = json::parse(s)?;
        let op = v
            .get("op")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("missing catalog op".into()))?;
        match op {
            "noop" => Ok(Self::Noop),
            "register_shard" => {
                let shard_id = v
                    .get("shard_id")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| DbError::InvalidArgument("missing shard_id".into()))?
                    as u32;
                let endpoints = v
                    .get("endpoints")
                    .and_then(|x| x.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|e| e.as_str().map(|s| s.to_string()))
                            .collect::<Vec<_>>()
                    })
                    .unwrap_or_default();
                Ok(Self::RegisterShard {
                    shard_id,
                    endpoints,
                })
            }
            "promote_replica" => {
                let shard_id = v
                    .get("shard_id")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| DbError::InvalidArgument("missing shard_id".into()))?
                    as u32;
                let new_primary = v
                    .get("new_primary")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("missing new_primary".into()))?
                    .to_string();
                Ok(Self::PromoteReplica {
                    shard_id,
                    new_primary,
                })
            }
            "remove_shard" => {
                let shard_id = v
                    .get("shard_id")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| DbError::InvalidArgument("missing shard_id".into()))?
                    as u32;
                Ok(Self::RemoveShard { shard_id })
            }
            "update_fence" => {
                let resource = v
                    .get("resource")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("missing resource".into()))?
                    .to_string();
                let epoch = v
                    .get("epoch")
                    .and_then(|x| x.as_u64())
                    .ok_or_else(|| DbError::InvalidArgument("missing epoch".into()))?;
                let owner = v
                    .get("owner")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                Ok(Self::UpdateEpochFence {
                    resource,
                    epoch,
                    owner,
                })
            }
            "set_meta" => {
                let key = v
                    .get("key")
                    .and_then(|x| x.as_str())
                    .ok_or_else(|| DbError::InvalidArgument("missing key".into()))?
                    .to_string();
                let value = v
                    .get("value")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                Ok(Self::SetMetadata { key, value })
            }
            other => Err(DbError::InvalidArgument(format!(
                "unknown catalog command op '{other}'"
            ))),
        }
    }
}

/// Deterministic Raft-replicated cluster topology & fencing state machine.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ClusterCatalogStateMachine {
    pub epoch: u64,
    pub shards: BTreeMap<u32, Vec<String>>,
    pub fences: BTreeMap<String, (u64, String)>,
    pub metadata: BTreeMap<String, String>,
}

impl ClusterCatalogStateMachine {
    pub fn apply_bytes(&mut self, bytes: &[u8]) {
        if let Ok(cmd) = ClusterCatalogCommand::from_bytes(bytes) {
            self.apply(&cmd);
        }
    }

    pub fn apply(&mut self, cmd: &ClusterCatalogCommand) {
        if matches!(cmd, ClusterCatalogCommand::Noop) {
            return;
        }
        self.epoch = self.epoch.saturating_add(1);
        match cmd {
            ClusterCatalogCommand::RegisterShard {
                shard_id,
                endpoints,
            } => {
                if !endpoints.is_empty() {
                    self.shards.insert(*shard_id, endpoints.clone());
                }
            }
            ClusterCatalogCommand::PromoteReplica {
                shard_id,
                new_primary,
            } => {
                let entry = self.shards.entry(*shard_id).or_default();
                entry.retain(|e| e != new_primary);
                entry.insert(0, new_primary.clone());
            }
            ClusterCatalogCommand::RemoveShard { shard_id } => {
                self.shards.remove(shard_id);
            }
            ClusterCatalogCommand::UpdateEpochFence {
                resource,
                epoch,
                owner,
            } => {
                // Strictly monotonic fencing token check!
                let cur = self.fences.get(resource).map(|(e, _)| *e).unwrap_or(0);
                if *epoch > cur {
                    self.fences
                        .insert(resource.clone(), (*epoch, owner.clone()));
                }
            }
            ClusterCatalogCommand::SetMetadata { key, value } => {
                self.metadata.insert(key.clone(), value.clone());
            }
            ClusterCatalogCommand::Noop => {}
        }
    }

    /// Build a live `ConsistentHashRing` directly from Raft-committed shard topology.
    pub fn to_hash_ring(&self) -> ConsistentHashRing {
        let mut ring = ConsistentHashRing::new(128);
        for (&sid, eps) in &self.shards {
            if !eps.is_empty() {
                ring.add_shard(sid, eps.clone());
            }
        }
        ring
    }

    /// The control-plane `/propose` reply: `ok` and the committed catalog `epoch`, written as a
    /// JSON integer through `i64::MAX` and as a decimal string above it, so it never turns
    /// negative.
    pub fn proposal_json(epoch: u64) -> JsonValue {
        JsonValue::Object(BTreeMap::from([
            ("ok".to_string(), JsonValue::Bool(true)),
            ("epoch".to_string(), encode_lossless_u64_json(epoch)),
        ]))
    }

    pub fn to_snapshot_bytes(&self) -> Vec<u8> {
        let mut m = BTreeMap::new();
        m.insert("epoch".into(), JsonValue::Int(self.epoch as i64));
        let mut sh = BTreeMap::new();
        for (sid, eps) in &self.shards {
            sh.insert(
                sid.to_string(),
                JsonValue::Array(eps.iter().cloned().map(JsonValue::String).collect()),
            );
        }
        m.insert("shards".into(), JsonValue::Object(sh));
        let mut fn_map = BTreeMap::new();
        for (res, (ep, owner)) in &self.fences {
            let mut fm = BTreeMap::new();
            fm.insert("epoch".into(), JsonValue::Int(*ep as i64));
            fm.insert("owner".into(), JsonValue::String(owner.clone()));
            fn_map.insert(res.clone(), JsonValue::Object(fm));
        }
        m.insert("fences".into(), JsonValue::Object(fn_map));
        let mut md = BTreeMap::new();
        for (k, v) in &self.metadata {
            md.insert(k.clone(), JsonValue::String(v.clone()));
        }
        m.insert("metadata".into(), JsonValue::Object(md));
        JsonValue::Object(m).to_canonical_string().into_bytes()
    }

    pub fn from_snapshot_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.is_empty() {
            return Ok(Self::default());
        }
        let s = std::str::from_utf8(bytes)
            .map_err(|_| DbError::Corruption("non-utf8 catalog snapshot".into()))?;
        let v = json::parse(s)?;
        let epoch = v
            .get("epoch")
            .and_then(|x| x.as_u64())
            .ok_or_else(|| DbError::Corruption("catalog snapshot missing epoch".into()))?;
        let mut sm = Self {
            epoch,
            shards: BTreeMap::new(),
            fences: BTreeMap::new(),
            metadata: BTreeMap::new(),
        };
        if let Some(JsonValue::Object(sh)) = v.get("shards") {
            for (k, val) in sh {
                if let Ok(sid) = k.parse::<u32>()
                    && let Some(arr) = val.as_array()
                {
                    let eps: Vec<String> = arr
                        .iter()
                        .filter_map(|e| e.as_str().map(|s| s.to_string()))
                        .collect();
                    sm.shards.insert(sid, eps);
                }
            }
        }
        if let Some(JsonValue::Object(fm)) = v.get("fences") {
            for (k, val) in fm {
                let ep = val.get("epoch").and_then(|x| x.as_u64()).unwrap_or(0);
                let owner = val
                    .get("owner")
                    .and_then(|x| x.as_str())
                    .unwrap_or("")
                    .to_string();
                sm.fences.insert(k.clone(), (ep, owner));
            }
        }
        if let Some(JsonValue::Object(md)) = v.get("metadata") {
            for (k, val) in md {
                if let Some(st) = val.as_str() {
                    sm.metadata.insert(k.clone(), st.to_string());
                }
            }
        }
        Ok(sm)
    }
}

/// Configuration for a live networked Raft control-plane node.
#[derive(Clone)]
pub struct RaftNetConfig {
    pub node_id: u64,
    pub bind_addr: String,
    /// Map of `peer_node_id -> "host:port"` for all OTHER nodes in the cluster.
    pub peers: HashMap<u64, String>,
    pub persist_dir: Option<PathBuf>,
    /// Optional server TLS 1.3 / mTLS config for accepting authenticated peer & client RPCs.
    pub tls_server: Option<TlsServerConfig>,
    /// Optional client TLS 1.3 / mTLS config for dialing peers.
    pub tls_client: Option<TlsClientConfig>,
    /// SNI / certificate DNS or IP server name verified when dialing peers over TLS (default `"localhost"`).
    pub tls_server_name: String,
    /// When true (recommended in production mTLS), incoming Raft peer RPCs (`RequestVote`,
    /// `AppendEntries`, `InstallSnapshot`) must present a client certificate whose exact
    /// non-wildcard SAN matches the claimed peer node ID's expected identity.
    pub verify_peer_identity: bool,
    /// Explicit mapping of `peer_node_id -> expected exact X.509 SAN` (e.g. `1 -> "trajectdb-raft-0..."`).
    /// When `verify_peer_identity` is true and an ID is absent from this map, the peer's hostname
    /// from `peers[&id]` is used automatically.
    pub peer_cert_identities: HashMap<u64, String>,
    /// Heartbeat interval (default 40ms).
    pub heartbeat_ms: u64,
    /// Base election timeout (default 180ms + per-node jitter).
    pub election_timeout_ms: u64,
    /// Auto-compact Raft log into a snapshot once uncompacted log reaches this entry count.
    pub snapshot_threshold: usize,
    /// Most connections one address may hold on this listener, waiting and being read. IPv6
    /// addresses count per /64 network.
    pub max_connections_per_address: usize,
    /// Time an inbound connection has from accept until its sender is checked.
    admission_budget: Duration,
    /// Memory that the frames in one work queue may hold.
    max_queued_bytes: usize,
}

impl RaftNetConfig {
    pub fn new(node_id: u64, bind_addr: impl Into<String>, peers: HashMap<u64, String>) -> Self {
        Self {
            node_id,
            bind_addr: bind_addr.into(),
            peers,
            persist_dir: None,
            tls_server: None,
            tls_client: None,
            tls_server_name: "localhost".into(),
            verify_peer_identity: false,
            peer_cert_identities: HashMap::new(),
            heartbeat_ms: 40,
            election_timeout_ms: 180,
            snapshot_threshold: 128,
            max_connections_per_address: DEFAULT_MAX_CONNECTIONS_PER_ADDRESS,
            admission_budget: Duration::from_millis(1500),
            max_queued_bytes: MAX_QUEUED_BYTES,
        }
    }
}

struct RaftRuntime {
    node: RaftNode,
    catalog: ClusterCatalogStateMachine,
    /// Exact `(index -> term)` history of applied entries so `propose_and_wait` NEVER falsely
    /// acknowledges an entry that was overwritten by a higher term after a partition!
    applied_terms: BTreeMap<u64, u64>,
    /// Most recent successful same-term peer RPC timestamp (for Leader Check-Quorum & lease!).
    peer_last_ack: HashMap<u64, Instant>,
    /// Most recent term for which a `RequestVote` was dispatched to each peer.
    vote_sent_term: HashMap<u64, u64>,
    /// Index of the current-term §5.4.2 no-op appended on `on_became_leader` (must apply before serving quorum reads!).
    leader_noop_index: u64,
    has_received_leader_rpc: bool,
    became_leader_at: Instant,
    last_leader_contact: Instant,
    election_deadline: Instant,
    jitter_nonce: u64,
}

impl RaftRuntime {
    fn reset_election_deadline(&mut self, base_ms: u64) {
        self.jitter_nonce = self
            .jitter_nonce
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407 ^ self.node.node_id);
        let spread = base_ms.max(80);
        let jitter = (self.jitter_nonce >> 33) % spread;
        let now = Instant::now();
        self.election_deadline = now + Duration::from_millis(base_ms + jitter);
    }

    fn record_leader_rpc(&mut self, base_ms: u64) {
        self.has_received_leader_rpc = true;
        self.last_leader_contact = Instant::now();
        self.reset_election_deadline(base_ms);
    }

    fn on_became_leader(&mut self) {
        self.became_leader_at = Instant::now();
        self.peer_last_ack.clear();
        // Raft §5.4.2: immediately append a current-term no-op entry so any uncommitted entries
        // from prior terms are committed before serving quorum-checked reads!
        if let Ok(noop_idx) = self.node.propose(LEADER_NOOP_CMD.to_vec()) {
            self.leader_noop_index = noop_idx;
        } else {
            // Fail closed on disk error during no-op append so leader never serves stale quorum reads!
            self.leader_noop_index = u64::MAX;
            // With other voters, give up leadership at once so one that can write its log leads.
            // A node without peers keeps its role: stepping down would only raise its term on
            // every timeout.
            if !self.node.peers.is_empty() {
                self.node.step_down_quorum_lost();
            }
        }
    }

    /// Step down after the local Raft log refused an append with an I/O error, when a quorum of
    /// *other* voters acknowledged recently and one of them holds every committed entry. This
    /// node cannot store a vote on the failed disk, so it does not count itself.
    fn retire_after_append_failure(&mut self, err: &DbError, election_timeout_ms: u64) -> bool {
        if !matches!(err, DbError::Io(_)) || self.node.role != RaftRole::Leader {
            return false;
        }
        let now = Instant::now();
        let window = Duration::from_millis(election_timeout_ms.saturating_mul(2).max(400));
        let mut healthy = 0usize;
        let mut caught_up = false;
        for (peer_id, acked_at) in &self.peer_last_ack {
            if now.saturating_duration_since(*acked_at) > window {
                continue;
            }
            healthy += 1;
            caught_up |= self.node.match_index.get(peer_id).copied().unwrap_or(0)
                >= self.node.commit_index;
        }
        if healthy < self.node.quorum() || !caught_up {
            return false;
        }
        self.node.step_down_quorum_lost();
        self.election_deadline =
            now + Duration::from_millis(election_timeout_ms.saturating_mul(3).max(900));
        true
    }

    /// Strict Raft §6.4 lease window: ALWAYS strictly shorter than minimum follower election timeout
    /// (`0.8 * election_timeout_ms`, leaving 20% clock-drift margin) so a partitioned old leader
    /// can NEVER overlap a newly elected leader!
    fn lease_window(election_timeout_ms: u64) -> Duration {
        let ms = ((election_timeout_ms.saturating_mul(8)) / 10).max(20);
        Duration::from_millis(ms)
    }

    /// Strict quorum-verified lease check for linearizable catalog reads:
    /// - Leader MUST have applied its current-term §5.4.2 no-op AND received majority peer acks
    ///   within `lease_window` (< min follower election timeout) — NO post-election grace bypass!
    /// - Follower MUST have heard from its leader within `lease_window`.
    fn has_fresh_quorum(&self, election_timeout_ms: u64) -> bool {
        if self.node.peers.is_empty() {
            return self.node.role == RaftRole::Leader
                && self.node.last_applied >= self.leader_noop_index;
        }
        let now = Instant::now();
        let window = Self::lease_window(election_timeout_ms);
        match self.node.role {
            RaftRole::Leader => {
                if self.node.last_applied < self.leader_noop_index {
                    return false;
                }
                let recent_peers = self
                    .peer_last_ack
                    .values()
                    .filter(|&&t| now.duration_since(t) <= window)
                    .count();
                recent_peers + 1 >= self.node.quorum()
            }
            RaftRole::Follower => {
                self.has_received_leader_rpc
                    && self.node.leader_id.is_some()
                    && now.duration_since(self.last_leader_contact) <= window
            }
            RaftRole::Candidate => false,
        }
    }

    /// Leader check-quorum step-down predicate: allows one `election_timeout_ms` after election
    /// to complete the initial heartbeat round, then requires majority acks within `lease_window`.
    fn leader_quorum_expired(&self, election_timeout_ms: u64) -> bool {
        if self.node.role != RaftRole::Leader || self.node.peers.is_empty() {
            return false;
        }
        let now = Instant::now();
        let init_grace = Duration::from_millis(election_timeout_ms.max(40));
        if now.duration_since(self.became_leader_at) <= init_grace {
            return false;
        }
        let window = Self::lease_window(election_timeout_ms);
        let recent_peers = self
            .peer_last_ack
            .values()
            .filter(|&&t| now.duration_since(t) <= window)
            .count();
        recent_peers + 1 < self.node.quorum()
    }

    fn apply_committed_and_maybe_compact(&mut self, snapshot_threshold: usize) {
        let entries = self.node.drain_committed();
        for e in entries {
            self.applied_terms.insert(e.index, e.term);
            self.catalog.apply_bytes(&e.command);
        }
        // Keep applied_terms bounded to recent 8192 indices while always preserving snapshot_index
        while self.applied_terms.len() > 8192 {
            let Some(&oldest) = self.applied_terms.keys().next() else {
                break;
            };
            if oldest == self.node.snapshot_index {
                break;
            }
            self.applied_terms.remove(&oldest);
        }
        if snapshot_threshold > 0
            && self.node.log.len() >= snapshot_threshold
            && self.node.last_applied > self.node.snapshot_index
        {
            let snap_bytes = self.catalog.to_snapshot_bytes();
            let _ = self.node.compact_log(self.node.last_applied, snap_bytes);
        }
    }
}

enum PeerRpc {
    Vote(RequestVoteReq),
    Append(AppendEntriesReq),
    Snapshot(InstallSnapshotReq),
}

enum Inbound {
    Vote(RequestVoteReq),
    Append(AppendEntriesReq),
    Snapshot(InstallSnapshotReq),
    Propose(Vec<u8>),
    Status,
}

impl Inbound {
    /// Memory for the part of the frame that has no fixed length.
    fn size(&self) -> usize {
        match self {
            Self::Append(req) => req.entries.iter().map(|e| size_of_val(e) + e.command.len()).sum(),
            Self::Snapshot(req) => req.data.len(),
            Self::Propose(command) => command.len(),
            Self::Vote(_) | Self::Status => 0,
        }
    }
}

/// A complete frame, when it was queued, and its share of the memory its queue may hold.
type QueuedFrame = (MaybeTlsStream, Inbound, Instant, QueuedBytes);

/// Given back when a worker takes the frame.
struct QueuedBytes {
    queue: Arc<AtomicUsize>,
    bytes: usize,
}

impl Drop for QueuedBytes {
    fn drop(&mut self) {
        self.queue.fetch_sub(self.bytes, Ordering::Relaxed);
    }
}

/// Complete frames that wait for one pool of workers, limited by number and by size.
struct FrameQueue {
    frames: SyncSender<QueuedFrame>,
    bytes: Arc<AtomicUsize>,
    max_bytes: usize,
}

impl FrameQueue {
    fn new(max_frames: usize, max_bytes: usize) -> (Self, Receiver<QueuedFrame>) {
        let (frames, receiver) = std::sync::mpsc::sync_channel(max_frames);
        (Self { frames, bytes: Arc::default(), max_bytes }, receiver)
    }

    /// Returns the connection when there is no room. An empty queue takes a frame of any size.
    fn push(
        &self,
        stream: MaybeTlsStream,
        request: Inbound,
    ) -> std::result::Result<(), MaybeTlsStream> {
        let bytes = request.size();
        let mut held = self.bytes.load(Ordering::Relaxed);
        loop {
            let total = held.saturating_add(bytes);
            if held != 0 && total > self.max_bytes {
                return Err(stream);
            }
            match self.bytes.compare_exchange_weak(held, total, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => break,
                Err(now) => held = now,
            }
        }
        let bytes = QueuedBytes { queue: self.bytes.clone(), bytes };
        self.frames.try_send((stream, request, Instant::now(), bytes)).map_err(|e| match e {
            TrySendError::Full((stream, ..)) | TrySendError::Disconnected((stream, ..)) => stream,
        })
    }
}

/// Live multi-threaded networked Raft node communicating over TCP or native TLS 1.3 / mTLS.
pub struct NetworkedRaftNode {
    pub node_id: u64,
    pub addr: String,
    peers: HashMap<u64, String>,
    tls_client: Option<TlsClientConfig>,
    tls_server_name: String,
    verify_peer_identity: bool,
    peer_cert_identities: HashMap<u64, String>,
    runtime: Arc<Mutex<RaftRuntime>>,
    commit_cv: Arc<Condvar>,
    peer_wake_cv: Arc<Condvar>,
    peer_wake_lock: Arc<Mutex<u64>>,
    shutdown: Arc<AtomicBool>,
    admission: Arc<admission::Admission>,
    #[cfg(test)]
    test_inject_accept_errors: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    test_accept_errors_seen: Arc<std::sync::atomic::AtomicUsize>,
    election_timeout_ms: u64,
    snapshot_threshold: usize,
    joins: Mutex<Vec<thread::JoinHandle<()>>>,
}

impl NetworkedRaftNode {
    /// Start listening on `cfg.bind_addr` (upgrading connections with `cfg.tls_server` if set)
    /// and spawn independent per-peer replication threads + non-blocking election/check-quorum timer.
    pub fn spawn(cfg: RaftNetConfig) -> Result<Arc<Self>> {
        let listener = TcpListener::bind(&cfg.bind_addr).map_err(|e| {
            std::io::Error::new(
                e.kind(),
                format!("cannot bind --raft-bind {}: {e}", cfg.bind_addr),
            )
        })?;
        let local_addr = listener.local_addr()?.to_string();
        listener.set_nonblocking(true)?;

        let peer_ids: Vec<u64> = cfg.peers.keys().copied().collect();
        let raft_node = RaftNode::new(cfg.node_id, peer_ids, cfg.persist_dir.clone())?;
        let mut applied_terms = BTreeMap::new();
        let catalog = if raft_node.snapshot_index > 0 && !raft_node.snapshot_data.is_empty() {
            applied_terms.insert(raft_node.snapshot_index, raft_node.snapshot_term);
            ClusterCatalogStateMachine::from_snapshot_bytes(&raft_node.snapshot_data)?
        } else {
            ClusterCatalogStateMachine::default()
        };
        let now = Instant::now();
        let mut rt = RaftRuntime {
            node: raft_node,
            catalog,
            applied_terms,
            peer_last_ack: HashMap::new(),
            vote_sent_term: HashMap::new(),
            leader_noop_index: 0,
            has_received_leader_rpc: false,
            became_leader_at: now,
            last_leader_contact: now,
            election_deadline: now,
            jitter_nonce: cfg.node_id.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1),
        };
        rt.reset_election_deadline(cfg.election_timeout_ms);

        let shared = Arc::new(Self {
            node_id: cfg.node_id,
            addr: local_addr,
            peers: cfg.peers.clone(),
            tls_client: cfg.tls_client.clone(),
            tls_server_name: cfg.tls_server_name.clone(),
            verify_peer_identity: cfg.verify_peer_identity,
            peer_cert_identities: cfg.peer_cert_identities.clone(),
            runtime: Arc::new(Mutex::new(rt)),
            commit_cv: Arc::new(Condvar::new()),
            peer_wake_cv: Arc::new(Condvar::new()),
            peer_wake_lock: Arc::new(Mutex::new(0)),
            shutdown: Arc::new(AtomicBool::new(false)),
            admission: Arc::default(),
            #[cfg(test)]
            test_inject_accept_errors: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            test_accept_errors_seen: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            election_timeout_ms: cfg.election_timeout_ms,
            snapshot_threshold: cfg.snapshot_threshold,
            joins: Mutex::new(Vec::new()),
        });

        // Only verified, fully decoded frames enter the dispatch queues. Keep
        // blocking client proposals separate from votes and replication.
        let mut joins = Vec::new();
        let (consensus, rpc_rx) = FrameQueue::new(READERS, cfg.max_queued_bytes);
        let (proposals, proposal_rx) = FrameQueue::new(MAX_QUEUED_PROPOSALS, cfg.max_queued_bytes);
        for (workers, receiver) in [(8, rpc_rx), (2, proposal_rx)] {
            let rx = Arc::new(Mutex::new(receiver));
            for _ in 0..workers {
                let rx = rx.clone();
                let me = shared.clone();
                joins.push(thread::spawn(move || loop {
                    let item = {
                        let Ok(queue) = rx.lock() else { break };
                        queue.recv()
                    };
                    let Ok((stream, request, queued, bytes)) = item else { break };
                    drop(bytes);
                    let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                        me.handle_incoming_rpc(stream, request, queued);
                    }));
                }));
            }
        }
        let me = shared.clone();
        let limits = admission::Limits {
            listener: admission::Listener::Catalog,
            node_id: shared.node_id,
            readers: READERS,
            waiting: admission::MAX_WAITING,
            per_address: cfg.max_connections_per_address,
            budget: cfg.admission_budget,
            // Every sender repeats a control-plane request that got no reply.
            min_left: Duration::ZERO,
            // A control-plane peer gives up after 500 ms without a reply.
            min_age: Duration::from_millis(500),
            ready: if cfg.tls_server.is_some() {
                admission::tls_hello_complete
            } else {
                frame_sender_arrived
            },
            refusal: Vec::new(),
        };
        let readers = shared.admission.readers(
            limits,
            &mut joins,
            move |socket, mut permit| {
                let _ = socket.set_write_timeout(Some(Duration::from_millis(1500)));
                let mut stream = match &cfg.tls_server {
                    Some(tls) => match tls.accept_with_deadline(socket, permit.deadline) {
                        Ok(stream) => stream,
                        Err(_) => return permit.reject(),
                    },
                    None => MaybeTlsStream::Plain(socket),
                };
                let Ok(request) = me.read_permitted_frame(&mut stream, &mut permit) else {
                    return permit.reject();
                };
                if !permit.complete() {
                    return;
                }
                let is_proposal = matches!(request, Inbound::Propose(_));
                let target = if is_proposal { &proposals } else { &consensus };
                let _ = stream.set_write_timeout(Some(Duration::from_millis(1500)));
                if let Err(mut stream) = target.push(stream, request) {
                    permit.refuse();
                    // The other frames have no reply for this. Their sender repeats them.
                    if is_proposal {
                        refuse_proposal(&mut stream, "Raft proposal queue is full");
                    }
                }
            },
        );

        let sd_accept = shared.shutdown.clone();
        let node_id_accept = shared.node_id;
        #[cfg(test)]
        let inject_accept_errors = shared.test_inject_accept_errors.clone();
        #[cfg(test)]
        let accept_errors_seen = shared.test_accept_errors_seen.clone();
        joins.push(thread::spawn(move || {
            const ACCEPT_ERR_LOG_INTERVAL: Duration = Duration::from_secs(5);
            const ACCEPT_ERR_BACKOFF: Duration = Duration::from_millis(20);
            let mut last_err_log: Option<Instant> = None;
            let mut suppressed_err_logs: u64 = 0;
            while !sd_accept.load(Ordering::SeqCst) {
                readers.tick();
                #[cfg(test)]
                let inject_err = {
                    let mut injected = false;
                    loop {
                        let cur = inject_accept_errors.load(Ordering::SeqCst);
                        if cur == 0 {
                            break;
                        }
                        if inject_accept_errors
                            .compare_exchange(cur, cur - 1, Ordering::SeqCst, Ordering::SeqCst)
                            .is_ok()
                        {
                            injected = true;
                            break;
                        }
                    }
                    injected
                };
                #[cfg(test)]
                let accept_res = if inject_err {
                    Err(std::io::Error::other("injected transient accept error"))
                } else {
                    listener.accept()
                };
                #[cfg(not(test))]
                let accept_res = listener.accept();
                match accept_res {
                    Ok((stream, remote)) => {
                        if sd_accept.load(Ordering::SeqCst) {
                            drop(stream);
                            break;
                        }
                        let _ = stream.set_nonblocking(false);
                        readers.submit(stream, remote.ip());
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(e) => {
                        if sd_accept.load(Ordering::SeqCst) {
                            break;
                        }
                        #[cfg(test)]
                        accept_errors_seen.fetch_add(1, Ordering::SeqCst);
                        let now = Instant::now();
                        if last_err_log
                            .is_none_or(|prev| now.duration_since(prev) >= ACCEPT_ERR_LOG_INTERVAL)
                        {
                            if suppressed_err_logs > 0 {
                                eprintln!(
                                    "[trajectdb-raft-net] node {node_id_accept} listener accept error (backing off 20ms; {suppressed_err_logs} suppressed): {e}"
                                );
                                suppressed_err_logs = 0;
                            } else {
                                eprintln!(
                                    "[trajectdb-raft-net] node {node_id_accept} listener accept error (backing off 20ms): {e}"
                                );
                            }
                            last_err_log = Some(now);
                        } else {
                            suppressed_err_logs = suppressed_err_logs.saturating_add(1);
                        }
                        thread::sleep(ACCEPT_ERR_BACKOFF);
                    }
                }
            }
            drop(readers);
        }));

        // 2. Independent per-peer replication & vote worker threads (ZERO head-of-line blocking!)
        let hb_dur = Duration::from_millis(cfg.heartbeat_ms.max(15));
        for (&pid, paddr) in &cfg.peers {
            let me_p = shared.clone();
            let peer_addr = paddr.clone();
            let snap_thresh = cfg.snapshot_threshold;
            joins.push(thread::spawn(move || {
                let mut last_wake_seq = 0u64;
                while !me_p.shutdown.load(Ordering::SeqCst) {
                    let maybe_rpc: Option<PeerRpc> = {
                        let Ok(mut rt) = me_p.runtime.lock() else {
                            break;
                        };
                        match rt.node.role {
                            RaftRole::Leader => {
                                if let Some(snap) = rt.node.build_install_snapshot(pid) {
                                    Some(PeerRpc::Snapshot(snap))
                                } else {
                                    rt.node.build_append_entries(pid).map(PeerRpc::Append)
                                }
                            }
                            RaftRole::Candidate => {
                                let cur_term = rt.node.current_term;
                                let already_sent =
                                    rt.vote_sent_term.get(&pid).copied().unwrap_or(0) == cur_term;
                                if !already_sent && cur_term > 0 {
                                    rt.vote_sent_term.insert(pid, cur_term);
                                    Some(PeerRpc::Vote(RequestVoteReq {
                                        term: cur_term,
                                        candidate_id: rt.node.node_id,
                                        last_log_index: rt.node.last_log_index(),
                                        last_log_term: rt.node.last_log_term(),
                                    }))
                                } else {
                                    None
                                }
                            }
                            RaftRole::Follower => None,
                        }
                    };

                    if let Some(rpc) = maybe_rpc {
                        match rpc {
                            PeerRpc::Vote(req) => {
                                if let Ok(resp) = me_p.send_request_vote(&peer_addr, &req)
                                    && let Ok(mut rt) = me_p.runtime.lock()
                                {
                                    let prev_role = rt.node.role;
                                    if let Ok(won) = rt.node.handle_vote_response(pid, &resp)
                                        && won
                                        && prev_role != RaftRole::Leader
                                    {
                                        rt.on_became_leader();
                                        if rt.node.role != RaftRole::Leader {
                                            rt.reset_election_deadline(me_p.election_timeout_ms);
                                        }
                                        drop(rt);
                                        me_p.wake_peers();
                                        me_p.commit_cv.notify_all();
                                    }
                                }
                            }
                            PeerRpc::Append(req) => {
                                let req_term = req.term;
                                let sent_at = Instant::now();
                                if let Ok(resp) = me_p.send_append_entries(&peer_addr, &req)
                                    && let Ok(mut rt) = me_p.runtime.lock()
                                {
                                    let prev_applied = rt.node.last_applied;
                                    let prev_role = rt.node.role;
                                    if rt.node.role == RaftRole::Leader
                                        && rt.node.current_term == req_term
                                        && resp.term == req_term
                                    {
                                        rt.peer_last_ack
                                            .entry(pid)
                                            .and_modify(|prev| *prev = (*prev).max(sent_at))
                                            .or_insert(sent_at);
                                    }
                                    let _ = rt.node.handle_append_response(pid, &resp);
                                    rt.apply_committed_and_maybe_compact(snap_thresh);
                                    if rt.node.last_applied > prev_applied
                                        || rt.node.role != prev_role
                                    {
                                        me_p.commit_cv.notify_all();
                                    }
                                }
                            }
                            PeerRpc::Snapshot(req) => {
                                let req_term = req.term;
                                let last_inc = req.last_included_index;
                                let sent_at = Instant::now();
                                if let Ok(resp) = me_p.send_install_snapshot(&peer_addr, &req)
                                    && let Ok(mut rt) = me_p.runtime.lock()
                                {
                                    let prev_applied = rt.node.last_applied;
                                    let prev_role = rt.node.role;
                                    if rt.node.role == RaftRole::Leader
                                        && rt.node.current_term == req_term
                                        && resp.term == req_term
                                    {
                                        rt.peer_last_ack
                                            .entry(pid)
                                            .and_modify(|prev| *prev = (*prev).max(sent_at))
                                            .or_insert(sent_at);
                                    }
                                    let _ = rt.node.handle_install_snapshot_response(
                                        pid, &resp, last_inc,
                                    );
                                    rt.apply_committed_and_maybe_compact(snap_thresh);
                                    if rt.node.last_applied > prev_applied
                                        || rt.node.role != prev_role
                                    {
                                        me_p.commit_cv.notify_all();
                                    }
                                }
                            }
                        }
                    }

                    // Sleep until next heartbeat interval OR explicit proposal/election wake!
                    if let Ok(g) = me_p.peer_wake_lock.lock() {
                        if *g != last_wake_seq {
                            last_wake_seq = *g;
                        } else if let Ok((g2, _)) = me_p.peer_wake_cv.wait_timeout(g, hb_dur) {
                            last_wake_seq = *g2;
                        }
                    }
                }
            }));
        }

        // 3. Pure non-blocking election timeout & Leader Check-Quorum timer thread (ZERO network I/O!)
        let me_timer = shared.clone();
        joins.push(thread::spawn(move || {
            while !me_timer.shutdown.load(Ordering::SeqCst) {
                let mut should_wake_peers = false;
                let mut should_notify_commit = false;
                {
                    let Ok(mut rt) = me_timer.runtime.lock() else {
                        break;
                    };
                    let now = Instant::now();
                    match rt.node.role {
                        RaftRole::Leader => {
                            // Leader Check-Quorum: step down cleanly if majority quorum lost!
                            if rt.leader_quorum_expired(me_timer.election_timeout_ms) {
                                rt.node.step_down_quorum_lost();
                                rt.has_received_leader_rpc = false;
                                rt.reset_election_deadline(me_timer.election_timeout_ms);
                                should_notify_commit = true;
                            }
                        }
                        RaftRole::Follower | RaftRole::Candidate => {
                            if now >= rt.election_deadline {
                                rt.reset_election_deadline(me_timer.election_timeout_ms);
                                if rt.node.start_election().is_ok() {
                                    if rt.node.role == RaftRole::Leader {
                                        rt.on_became_leader();
                                        rt.apply_committed_and_maybe_compact(
                                            me_timer.snapshot_threshold,
                                        );
                                        should_notify_commit = true;
                                    } else {
                                        should_wake_peers = true;
                                    }
                                }
                            }
                        }
                    }
                }
                if should_wake_peers {
                    me_timer.wake_peers();
                }
                if should_notify_commit {
                    me_timer.commit_cv.notify_all();
                }
                thread::sleep(Duration::from_millis(15));
            }
        }));

        if let Ok(mut g) = shared.joins.lock() {
            *g = joins;
        }
        Ok(shared)
    }

    fn wake_peers(&self) {
        if let Ok(mut g) = self.peer_wake_lock.lock() {
            *g = g.wrapping_add(1);
            self.peer_wake_cv.notify_all();
        }
    }

    /// Gracefully shut down listener, RPC workers, per-peer threads, and timer thread.
    pub fn stop(&self) {
        if !self.shutdown.swap(true, Ordering::SeqCst) {
            let _ = TcpStream::connect(&self.addr);
            self.wake_peers();
            self.commit_cv.notify_all();
            if let Ok(mut g) = self.joins.lock() {
                for j in g.drain(..) {
                    let _ = j.join();
                }
            }
        }
    }

    /// Inbound connections held now and closed early since start.
    pub fn admission_counts(&self) -> AdmissionCounts {
        self.admission.counts()
    }

    pub fn peer_count(&self) -> usize {
        self.peers.len()
    }

    #[cfg(test)]
    pub(crate) fn inject_accept_errors(&self, count: usize) {
        self.test_inject_accept_errors.store(count, Ordering::SeqCst);
    }

    #[cfg(test)]
    pub(crate) fn accept_errors_seen(&self) -> usize {
        self.test_accept_errors_seen.load(Ordering::SeqCst)
    }

    pub fn status(&self) -> Result<RaftStateSnapshot> {
        let rt = self
            .runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(rt.node.snapshot())
    }

    /// Returns `true` iff this node currently holds a fresh Raft quorum lease (leader hearing from
    /// a majority OR follower hearing from the leader within the check-quorum lease window).
    pub fn has_fresh_quorum(&self) -> bool {
        self.runtime
            .lock()
            .map(|rt| rt.has_fresh_quorum(self.election_timeout_ms))
            .unwrap_or(false)
    }

    pub fn catalog(&self) -> Result<ClusterCatalogStateMachine> {
        let rt = self
            .runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(rt.catalog.clone())
    }

    /// Quorum-guarded catalog read: fails closed if this control-plane node lost quorum contact!
    pub fn catalog_quorum_checked(&self) -> Result<ClusterCatalogStateMachine> {
        let rt = self
            .runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !rt.has_fresh_quorum(self.election_timeout_ms) {
            return Err(DbError::Storage(
                "Raft control-plane node lost quorum lease; refusing stale topology read".into(),
            ));
        }
        Ok(rt.catalog.clone())
    }

    pub fn catalog_epoch(&self) -> u64 {
        self.runtime.lock().map(|rt| rt.catalog.epoch).unwrap_or(0)
    }

    /// Force an immediate local snapshot compaction at `last_applied` (useful for tests & ops).
    pub fn force_compact_snapshot(&self) -> Result<u64> {
        let mut rt = self
            .runtime
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        rt.apply_committed_and_maybe_compact(0);
        if rt.node.last_applied > rt.node.snapshot_index {
            let snap_bytes = rt.catalog.to_snapshot_bytes();
            let target = rt.node.last_applied;
            rt.node.compact_log(target, snap_bytes)?;
            return Ok(target);
        }
        Ok(rt.node.snapshot_index)
    }

    /// Propose a `ClusterCatalogCommand` into Raft consensus and wait until committed & applied
    /// with STRICT term verification (NEVER falsely acknowledges an overwritten entry!).
    pub fn propose_and_wait(
        &self,
        cmd: &ClusterCatalogCommand,
        timeout: Duration,
    ) -> Result<u64> {
        self.propose_raw_and_wait(cmd.to_bytes(), timeout)
    }

    pub fn propose_raw_and_wait(&self, command: Vec<u8>, timeout: Duration) -> Result<u64> {
        let deadline = Instant::now() + timeout;
        let mut last_forward_err: Option<String> = None;
        loop {
            if Instant::now() >= deadline {
                let extra = last_forward_err
                    .map(|e| format!(" (last error: {e})"))
                    .unwrap_or_default();
                return Err(DbError::Storage(format!(
                    "Raft propose timed out waiting for leader/quorum{extra}"
                )));
            }
            let (proposed_idx, proposed_term, leader_addr_opt) = {
                let mut rt = self
                    .runtime
                    .lock()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                if rt.node.role == RaftRole::Leader {
                    let idx = rt.node.propose(command.clone()).inspect_err(|err| {
                        if rt.retire_after_append_failure(err, self.election_timeout_ms) {
                            self.commit_cv.notify_all();
                        }
                    })?;
                    let term = rt.node.current_term;
                    if rt.node.quorum() == 1 {
                        rt.apply_committed_and_maybe_compact(self.snapshot_threshold);
                        self.commit_cv.notify_all();
                        return Ok(idx);
                    }
                    (Some(idx), term, None)
                } else {
                    let laddr = rt
                        .node
                        .leader_id
                        .and_then(|lid| self.peers.get(&lid).cloned());
                    (None, 0, laddr)
                }
            };

            if let Some(target_idx) = proposed_idx {
                self.wake_peers();
                let mut rt = self
                    .runtime
                    .lock()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                loop {
                    // P0-1 safety: ALWAYS verify the applied term at `target_idx` equals `proposed_term`!
                    if rt.node.last_applied >= target_idx {
                        let applied_term_matches =
                            rt.applied_terms.get(&target_idx).copied() == Some(proposed_term)
                                || rt.node.term_at(target_idx) == proposed_term;
                        if applied_term_matches {
                            return Ok(target_idx);
                        }
                        return Err(DbError::Storage(format!(
                            "Raft proposal at index {target_idx} (term {proposed_term}) was overwritten by a higher term"
                        )));
                    }
                    if rt.node.role != RaftRole::Leader || rt.node.current_term != proposed_term {
                        return Err(DbError::Storage(
                            "Raft leader stepped down before proposal committed".into(),
                        ));
                    }
                    let now = Instant::now();
                    if now >= deadline {
                        return Err(DbError::Storage(
                            "Raft proposal timed out waiting for quorum commit".into(),
                        ));
                    }
                    let wait = (deadline - now).min(Duration::from_millis(25));
                    let (guard, _) = self
                        .commit_cv
                        .wait_timeout(rt, wait)
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    rt = guard;
                }
            }

            if let Some(leader_addr) = leader_addr_opt {
                match self.send_client_propose(&leader_addr, &command) {
                    Ok(resp) if resp.committed => return Ok(resp.index),
                    Ok(resp) => {
                        if resp.error.is_some() {
                            last_forward_err = resp.error;
                        }
                    }
                    Err(e) => {
                        last_forward_err = Some(e.to_string());
                    }
                }
            }
            thread::sleep(Duration::from_millis(25));
        }
    }

    /// Cryptographically bind a claimed Raft peer `sender_id` to the peer roster AND (when mTLS
    /// peer identity verification or explicit `peer_cert_identities` is enabled) to an exact
    /// non-wildcard X.509 SubjectAltName on the authenticated client certificate.
    fn verify_peer_rpc_sender(&self, stream: &MaybeTlsStream, sender_id: u64) -> bool {
        let Some(peer_addr) = self.peers.get(&sender_id) else {
            return false;
        };
        let explicit_san = self.peer_cert_identities.get(&sender_id);
        if !self.verify_peer_identity && explicit_san.is_none() {
            return true;
        }
        if !stream.is_tls() {
            return false;
        }
        let expected_san = explicit_san.map(|s| s.as_str()).unwrap_or_else(|| {
            peer_addr
                .rsplit_once(':')
                .map(|(h, _)| h.trim_matches(['[', ']']))
                .unwrap_or(peer_addr.as_str())
        });
        stream.peer_has_exact_identity(expected_san)
    }

    /// Verify that an incoming `MSG_CLIENT_PROPOSE_REQ` or `MSG_STATUS_REQ` caller holds a leaf
    /// certificate matching one of the configured Raft voting peers (rejecting coordinator-only or
    /// wildcard certs even when signed by the Raft CA!).
    fn verify_any_known_raft_peer(&self, stream: &MaybeTlsStream) -> bool {
        if !self.verify_peer_identity && self.peer_cert_identities.is_empty() {
            return true;
        }
        if !stream.is_tls() {
            return false;
        }
        self.peers
            .keys()
            .any(|&pid| self.verify_peer_rpc_sender(stream, pid))
    }

    fn read_permitted_frame(
        &self,
        stream: &mut MaybeTlsStream,
        permit: &mut admission::Permit,
    ) -> Result<Inbound> {
        let deadline = permit.deadline;
        let mut header = [0u8; 9];
        stream.read_exact_with_deadline_cancel(&mut header, Some(deadline), Some(&self.shutdown))?;
        let kind = header[4];
        let len = u32::from_le_bytes(header[5..9].try_into().unwrap()) as usize;
        if &header[..4] != FRAME_MAGIC || len > MAX_FRAME_BYTES {
            return Err(DbError::Corruption("invalid Raft frame header".into()));
        }
        let mut frame = Vec::from(&header[4..]);
        match kind {
            MSG_REQUEST_VOTE_REQ if len == 32 => {}
            MSG_APPEND_ENTRIES_REQ if len >= 44 => {}
            MSG_INSTALL_SNAPSHOT_REQ if len >= 36 => {}
            MSG_CLIENT_PROPOSE_REQ | MSG_STATUS_REQ if self.verify_any_known_raft_peer(stream) => {}
            _ => return Err(DbError::Corruption("unexpected Raft request".into())),
        }
        if !matches!(kind, MSG_CLIENT_PROPOSE_REQ | MSG_STATUS_REQ) {
            // Every consensus message starts with term:u64, sender:u64.
            // Check the binding before accepting the variable-length payload.
            let mut prefix = [0u8; 16];
            stream.read_exact_with_deadline_cancel(&mut prefix, Some(deadline), Some(&self.shutdown))?;
            let sender = u64::from_le_bytes(prefix[8..].try_into().unwrap());
            if !self.verify_peer_rpc_sender(stream, sender) {
                return Err(DbError::PermissionDenied("unrecognized Raft sender".into()));
            }
            frame.extend_from_slice(&prefix);
        }
        // A large frame, such as a snapshot, may need more time on a slow link. A small one keeps
        // the short deadline.
        if !permit.verified() || !permit.extend(upload_time(len)) {
            return Err(DbError::Timeout("Raft frame was not read in time".into()));
        }
        let step = || Some(permit.deadline.min(Instant::now() + FRAME_STALL));
        // Grow with bytes received, never with an unconfirmed frame length.
        let mut scratch = [0u8; 16 * 1024];
        while frame.len() < 5 + len {
            let n = (5 + len - frame.len()).min(scratch.len());
            stream.read_exact_with_deadline_cancel(
                &mut scratch[..n], step(), Some(&self.shutdown),
            )?;
            frame.extend_from_slice(&scratch[..n]);
        }
        let mut checksum = [0u8; 4];
        stream.read_exact_with_deadline_cancel(&mut checksum, step(), Some(&self.shutdown))?;
        if crc32c(&frame) != u32::from_le_bytes(checksum) {
            return Err(DbError::Corruption("Raft RPC CRC32C mismatch".into()));
        }
        let body = &frame[5..];
        match kind {
            MSG_REQUEST_VOTE_REQ => decode_request_vote_req(body).map(Inbound::Vote),
            MSG_APPEND_ENTRIES_REQ => decode_append_entries_req(body).map(Inbound::Append),
            MSG_INSTALL_SNAPSHOT_REQ => decode_install_snapshot_req(body).map(Inbound::Snapshot),
            MSG_CLIENT_PROPOSE_REQ => {
                frame.drain(..5);
                Ok(Inbound::Propose(frame))
            }
            MSG_STATUS_REQ => Ok(Inbound::Status),
            _ => unreachable!(),
        }
    }

    fn handle_incoming_rpc(&self, mut stream: MaybeTlsStream, request: Inbound, queued: Instant) {
        match request {
            Inbound::Propose(_) if queued.elapsed() > MAX_PROPOSAL_WAIT => {
                refuse_proposal(&mut stream, "Raft proposal waited too long for a worker");
            }
            Inbound::Vote(req) => {
                let resp = {
                    let Ok(mut rt) = self.runtime.lock() else {
                        return;
                    };
                    let res = rt.node.handle_request_vote(&req);
                    if let Ok(ref r) = res
                        && r.vote_granted
                    {
                        rt.reset_election_deadline(self.election_timeout_ms);
                    }
                    res
                };
                if let Ok(r) = resp {
                    let _ = write_frame(
                        &mut stream,
                        MSG_REQUEST_VOTE_RESP,
                        &encode_request_vote_resp(&r),
                    );
                }
            }
            Inbound::Append(req) => {
                let resp = {
                    let Ok(mut rt) = self.runtime.lock() else {
                        return;
                    };
                    let res = rt.node.handle_append_entries(&req);
                    if let Ok(ref _r) = res
                        && req.term >= rt.node.current_term
                    {
                        rt.record_leader_rpc(self.election_timeout_ms);
                        let prev_applied = rt.node.last_applied;
                        rt.apply_committed_and_maybe_compact(self.snapshot_threshold);
                        if rt.node.last_applied > prev_applied {
                            self.commit_cv.notify_all();
                        }
                    }
                    res
                };
                if let Ok(r) = resp {
                    let _ = write_frame(
                        &mut stream,
                        MSG_APPEND_ENTRIES_RESP,
                        &encode_append_entries_resp(&r),
                    );
                }
            }
            Inbound::Snapshot(req) => {
                // Validate snapshot state-machine bytes BEFORE mutating Raft snapshot_index / last_applied!
                let parsed_catalog = match ClusterCatalogStateMachine::from_snapshot_bytes(&req.data) {
                    Ok(c) => c,
                    Err(_) => {
                        let cur_term = self
                            .runtime
                            .lock()
                            .map(|rt| rt.node.current_term)
                            .unwrap_or(0);
                        let _ = write_frame(
                            &mut stream,
                            MSG_INSTALL_SNAPSHOT_RESP,
                            &encode_install_snapshot_resp(&InstallSnapshotResp {
                                term: cur_term,
                                success: false,
                            }),
                        );
                        return;
                    }
                };
                let resp = {
                    let Ok(mut rt) = self.runtime.lock() else {
                        return;
                    };
                    let prev_snap = rt.node.snapshot_index;
                    let res = rt.node.handle_install_snapshot(&req);
                    if let Ok(ref r) = res
                        && req.term >= rt.node.current_term
                    {
                        rt.record_leader_rpc(self.election_timeout_ms);
                        if r.success && rt.node.snapshot_index > prev_snap {
                            let (si, st) = (rt.node.snapshot_index, rt.node.snapshot_term);
                            rt.catalog = parsed_catalog;
                            rt.applied_terms.insert(si, st);
                            rt.apply_committed_and_maybe_compact(self.snapshot_threshold);
                            self.commit_cv.notify_all();
                        }
                    }
                    res
                };
                if let Ok(r) = resp {
                    let _ = write_frame(
                        &mut stream,
                        MSG_INSTALL_SNAPSHOT_RESP,
                        &encode_install_snapshot_resp(&r),
                    );
                }
            }
            Inbound::Propose(payload) => {
                let is_leader = self
                    .runtime
                    .lock()
                    .map(|rt| rt.node.role == RaftRole::Leader)
                    .unwrap_or(false);
                let wire = if !is_leader {
                    ClientProposeResp {
                        committed: false,
                        index: 0,
                        error: Some("node is not current Raft leader".into()),
                    }
                } else {
                    match self.propose_raw_and_wait(payload, Duration::from_secs(3)) {
                        Ok(idx) => ClientProposeResp {
                            committed: true,
                            index: idx,
                            error: None,
                        },
                        Err(e) => ClientProposeResp {
                            committed: false,
                            index: 0,
                            error: Some(e.to_string()),
                        },
                    }
                };
                let _ = write_frame(
                    &mut stream,
                    MSG_CLIENT_PROPOSE_RESP,
                    &encode_client_propose_resp(&wire),
                );
            }
            Inbound::Status => {
                if let Ok(rt) = self.runtime.lock() {
                    let mut obj = rt.node.snapshot().to_json();
                    if let JsonValue::Object(ref mut m) = obj {
                        m.insert(
                            "catalog_epoch".into(),
                            JsonValue::Int(rt.catalog.epoch as i64),
                        );
                    }
                    let _ = write_frame(
                        &mut stream,
                        MSG_STATUS_RESP,
                        obj.to_canonical_string().as_bytes(),
                    );
                }
            }
        }
    }

    fn dial_peer(&self, peer_addr: &str) -> Result<MaybeTlsStream> {
        let addrs: Vec<SocketAddr> = peer_addr
            .to_socket_addrs()
            .map_err(|e| {
                DbError::InvalidArgument(format!("failed to resolve peer addr '{peer_addr}': {e}"))
            })?
            .collect();
        if addrs.is_empty() {
            return Err(DbError::InvalidArgument(format!(
                "DNS resolution returned no addresses for peer '{peer_addr}'"
            )));
        }
        let mut tcp_opt = None;
        let mut last_err = None;
        for sa in addrs {
            match TcpStream::connect_timeout(&sa, Duration::from_millis(350)) {
                Ok(s) => {
                    tcp_opt = Some(s);
                    break;
                }
                Err(e) => last_err = Some(e),
            }
        }
        let tcp = tcp_opt.ok_or_else(|| {
            DbError::Io(last_err.unwrap_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::TimedOut, "peer connect timed out")
            }))
        })?;
        let deadline = Instant::now() + Duration::from_millis(700);
        tcp.set_read_timeout(Some(Duration::from_millis(500)))?;
        tcp.set_write_timeout(Some(Duration::from_millis(500)))?;
        if let Some(ref cfg) = self.tls_client {
            // Use the peer's exact DNS hostname as TLS SNI when dialing DNS names (e.g. Kubernetes
            // headless StatefulSet pods), falling back to `self.tls_server_name` for literal IPs.
            let peer_host = peer_addr
                .rsplit_once(':')
                .map(|(h, _)| h.trim_matches(['[', ']']))
                .unwrap_or(peer_addr);
            let sni = if peer_host.parse::<std::net::IpAddr>().is_ok() || peer_host.is_empty() {
                self.tls_server_name.as_str()
            } else {
                peer_host
            };
            cfg.connect_with_deadline(sni, tcp, deadline)
        } else {
            Ok(MaybeTlsStream::Plain(tcp))
        }
    }

    fn send_request_vote(&self, peer_addr: &str, req: &RequestVoteReq) -> Result<RequestVoteResp> {
        let mut s = self.dial_peer(peer_addr)?;
        write_frame(&mut s, MSG_REQUEST_VOTE_REQ, &encode_request_vote_req(req))?;
        let (mt, body) = read_frame(&mut s)?;
        if mt != MSG_REQUEST_VOTE_RESP {
            return Err(DbError::Http("unexpected RequestVote response type".into()));
        }
        decode_request_vote_resp(&body)
    }

    fn send_append_entries(
        &self,
        peer_addr: &str,
        req: &AppendEntriesReq,
    ) -> Result<AppendEntriesResp> {
        let mut s = self.dial_peer(peer_addr)?;
        write_frame(&mut s, MSG_APPEND_ENTRIES_REQ, &encode_append_entries_req(req))?;
        let (mt, body) = read_frame(&mut s)?;
        if mt != MSG_APPEND_ENTRIES_RESP {
            return Err(DbError::Http("unexpected AppendEntries response type".into()));
        }
        decode_append_entries_resp(&body)
    }

    fn send_install_snapshot(
        &self,
        peer_addr: &str,
        req: &InstallSnapshotReq,
    ) -> Result<InstallSnapshotResp> {
        let mut s = self.dial_peer(peer_addr)?;
        write_frame(
            &mut s,
            MSG_INSTALL_SNAPSHOT_REQ,
            &encode_install_snapshot_req(req),
        )?;
        let (mt, body) = read_frame(&mut s)?;
        if mt != MSG_INSTALL_SNAPSHOT_RESP {
            return Err(DbError::Http(
                "unexpected InstallSnapshot response type".into(),
            ));
        }
        decode_install_snapshot_resp(&body)
    }

    fn send_client_propose(&self, peer_addr: &str, cmd: &[u8]) -> Result<ClientProposeResp> {
        let mut s = self.dial_peer(peer_addr)?;
        s.set_read_timeout(Some(Duration::from_secs(4)))?;
        write_frame(&mut s, MSG_CLIENT_PROPOSE_REQ, cmd)?;
        let (mt, body) = read_frame(&mut s)?;
        if mt != MSG_CLIENT_PROPOSE_RESP {
            return Err(DbError::Http(
                "unexpected ClientPropose response type".into(),
            ));
        }
        decode_client_propose_resp(&body)
    }
}

impl Drop for NetworkedRaftNode {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Helper counter for deterministic test metrics.
pub static RAFT_RPC_COUNTER: AtomicU64 = AtomicU64::new(0);

// ── Binary CRC32C-verified Wire Framing ────────────────────────────────────────────────────────────

/// Whether `bytes` hold everything `read_permitted_frame` needs to check the sender.
fn frame_sender_arrived(bytes: &[u8]) -> bool {
    let needed = match bytes.get(4) {
        Some(&(MSG_CLIENT_PROPOSE_REQ | MSG_STATUS_REQ)) => 9,
        _ => 9 + 16,
    };
    bytes.len() >= needed
}

fn write_frame(stream: &mut MaybeTlsStream, msg_type: u8, payload: &[u8]) -> Result<()> {
    if payload.len() > MAX_FRAME_BYTES {
        return Err(DbError::InvalidArgument("Raft RPC frame exceeds 16 MiB".into()));
    }
    let mut header_and_body = Vec::with_capacity(5 + payload.len());
    header_and_body.push(msg_type);
    header_and_body.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    header_and_body.extend_from_slice(payload);
    let checksum = crc32c(&header_and_body);

    let mut frame = Vec::with_capacity(4 + header_and_body.len() + 4);
    frame.extend_from_slice(FRAME_MAGIC);
    frame.extend_from_slice(&header_and_body);
    frame.extend_from_slice(&checksum.to_le_bytes());
    stream.write_all(&frame)?;
    stream.flush()?;
    RAFT_RPC_COUNTER.fetch_add(1, Ordering::Relaxed);
    Ok(())
}

fn read_frame(stream: &mut MaybeTlsStream) -> Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 9];
    stream.read_exact(&mut hdr)?;
    if &hdr[0..4] != FRAME_MAGIC {
        return Err(DbError::Corruption("bad Raft RPC magic".into()));
    }
    let msg_type = hdr[4];
    let len = u32::from_le_bytes(hdr[5..9].try_into().unwrap()) as usize;
    if len > MAX_FRAME_BYTES {
        return Err(DbError::Corruption("Raft RPC frame exceeds 16 MiB".into()));
    }
    let mut body = vec![0u8; len];
    if len > 0 {
        stream.read_exact(&mut body)?;
    }
    let mut crc_buf = [0u8; 4];
    stream.read_exact(&mut crc_buf)?;
    let expected_crc = u32::from_le_bytes(crc_buf);

    let mut verify_buf = Vec::with_capacity(5 + len);
    verify_buf.extend_from_slice(&hdr[4..9]);
    verify_buf.extend_from_slice(&body);
    if crc32c(&verify_buf) != expected_crc {
        return Err(DbError::Corruption("Raft RPC CRC32C mismatch".into()));
    }
    Ok((msg_type, body))
}

struct ClientProposeResp {
    committed: bool,
    index: u64,
    error: Option<String>,
}

/// Tell the sender of a forwarded proposal that it was not started. The sender tries again.
fn refuse_proposal(stream: &mut MaybeTlsStream, reason: &str) {
    let resp = ClientProposeResp { committed: false, index: 0, error: Some(reason.into()) };
    let _ = write_frame(stream, MSG_CLIENT_PROPOSE_RESP, &encode_client_propose_resp(&resp));
}

fn encode_request_vote_req(r: &RequestVoteReq) -> Vec<u8> {
    let mut b = Vec::with_capacity(32);
    b.extend_from_slice(&r.term.to_le_bytes());
    b.extend_from_slice(&r.candidate_id.to_le_bytes());
    b.extend_from_slice(&r.last_log_index.to_le_bytes());
    b.extend_from_slice(&r.last_log_term.to_le_bytes());
    b
}

fn decode_request_vote_req(b: &[u8]) -> Result<RequestVoteReq> {
    if b.len() != 32 {
        return Err(DbError::Corruption("bad RequestVoteReq length".into()));
    }
    Ok(RequestVoteReq {
        term: u64::from_le_bytes(b[0..8].try_into().unwrap()),
        candidate_id: u64::from_le_bytes(b[8..16].try_into().unwrap()),
        last_log_index: u64::from_le_bytes(b[16..24].try_into().unwrap()),
        last_log_term: u64::from_le_bytes(b[24..32].try_into().unwrap()),
    })
}

fn encode_request_vote_resp(r: &RequestVoteResp) -> Vec<u8> {
    let mut b = Vec::with_capacity(9);
    b.extend_from_slice(&r.term.to_le_bytes());
    b.push(u8::from(r.vote_granted));
    b
}

fn decode_request_vote_resp(b: &[u8]) -> Result<RequestVoteResp> {
    if b.len() != 9 {
        return Err(DbError::Corruption("bad RequestVoteResp length".into()));
    }
    Ok(RequestVoteResp {
        term: u64::from_le_bytes(b[0..8].try_into().unwrap()),
        vote_granted: b[8] != 0,
    })
}

fn encode_append_entries_req(r: &AppendEntriesReq) -> Vec<u8> {
    let mut b = Vec::with_capacity(44);
    b.extend_from_slice(&r.term.to_le_bytes());
    b.extend_from_slice(&r.leader_id.to_le_bytes());
    b.extend_from_slice(&r.prev_log_index.to_le_bytes());
    b.extend_from_slice(&r.prev_log_term.to_le_bytes());
    b.extend_from_slice(&r.leader_commit.to_le_bytes());
    b.extend_from_slice(&(r.entries.len() as u32).to_le_bytes());
    for e in &r.entries {
        b.extend_from_slice(&e.index.to_le_bytes());
        b.extend_from_slice(&e.term.to_le_bytes());
        b.extend_from_slice(&(e.command.len() as u32).to_le_bytes());
        b.extend_from_slice(&e.command);
    }
    b
}

fn decode_append_entries_req(b: &[u8]) -> Result<AppendEntriesReq> {
    if b.len() < 44 {
        return Err(DbError::Corruption("short AppendEntriesReq".into()));
    }
    let term = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let leader_id = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let prev_log_index = u64::from_le_bytes(b[16..24].try_into().unwrap());
    let prev_log_term = u64::from_le_bytes(b[24..32].try_into().unwrap());
    let leader_commit = u64::from_le_bytes(b[32..40].try_into().unwrap());
    let count = u32::from_le_bytes(b[40..44].try_into().unwrap()) as usize;
    let mut pos = 44usize;
    let mut entries = Vec::with_capacity(count.min(4096));
    for _ in 0..count {
        if pos + 20 > b.len() {
            return Err(DbError::Corruption(
                "truncated AppendEntries entry header".into(),
            ));
        }
        let index = u64::from_le_bytes(b[pos..pos + 8].try_into().unwrap());
        let eterm = u64::from_le_bytes(b[pos + 8..pos + 16].try_into().unwrap());
        let clen = u32::from_le_bytes(b[pos + 16..pos + 20].try_into().unwrap()) as usize;
        pos += 20;
        if pos + clen > b.len() {
            return Err(DbError::Corruption("truncated AppendEntries command".into()));
        }
        entries.push(RaftLogEntry {
            index,
            term: eterm,
            command: b[pos..pos + clen].to_vec(),
        });
        pos += clen;
    }
    if pos != b.len() {
        return Err(DbError::Corruption("trailing AppendEntries data".into()));
    }
    Ok(AppendEntriesReq {
        term,
        leader_id,
        prev_log_index,
        prev_log_term,
        entries,
        leader_commit,
    })
}

fn encode_append_entries_resp(r: &AppendEntriesResp) -> Vec<u8> {
    let mut b = Vec::with_capacity(17);
    b.extend_from_slice(&r.term.to_le_bytes());
    b.push(u8::from(r.success));
    b.extend_from_slice(&r.match_index.to_le_bytes());
    b
}

fn decode_append_entries_resp(b: &[u8]) -> Result<AppendEntriesResp> {
    if b.len() != 17 {
        return Err(DbError::Corruption("bad AppendEntriesResp length".into()));
    }
    Ok(AppendEntriesResp {
        term: u64::from_le_bytes(b[0..8].try_into().unwrap()),
        success: b[8] != 0,
        match_index: u64::from_le_bytes(b[9..17].try_into().unwrap()),
    })
}

fn encode_install_snapshot_req(r: &InstallSnapshotReq) -> Vec<u8> {
    let mut b = Vec::with_capacity(36 + r.data.len());
    b.extend_from_slice(&r.term.to_le_bytes());
    b.extend_from_slice(&r.leader_id.to_le_bytes());
    b.extend_from_slice(&r.last_included_index.to_le_bytes());
    b.extend_from_slice(&r.last_included_term.to_le_bytes());
    b.extend_from_slice(&(r.data.len() as u32).to_le_bytes());
    b.extend_from_slice(&r.data);
    b
}

fn decode_install_snapshot_req(b: &[u8]) -> Result<InstallSnapshotReq> {
    if b.len() < 36 {
        return Err(DbError::Corruption("short InstallSnapshotReq".into()));
    }
    let term = u64::from_le_bytes(b[0..8].try_into().unwrap());
    let leader_id = u64::from_le_bytes(b[8..16].try_into().unwrap());
    let last_included_index = u64::from_le_bytes(b[16..24].try_into().unwrap());
    let last_included_term = u64::from_le_bytes(b[24..32].try_into().unwrap());
    let dlen = u32::from_le_bytes(b[32..36].try_into().unwrap()) as usize;
    if 36 + dlen != b.len() {
        return Err(DbError::Corruption(
            "InstallSnapshotReq data length mismatch".into(),
        ));
    }
    Ok(InstallSnapshotReq {
        term,
        leader_id,
        last_included_index,
        last_included_term,
        data: b[36..36 + dlen].to_vec(),
    })
}

fn encode_install_snapshot_resp(r: &InstallSnapshotResp) -> Vec<u8> {
    let mut b = Vec::with_capacity(9);
    b.extend_from_slice(&r.term.to_le_bytes());
    b.push(u8::from(r.success));
    b
}

fn decode_install_snapshot_resp(b: &[u8]) -> Result<InstallSnapshotResp> {
    if b.len() != 9 {
        return Err(DbError::Corruption("bad InstallSnapshotResp length".into()));
    }
    Ok(InstallSnapshotResp {
        term: u64::from_le_bytes(b[0..8].try_into().unwrap()),
        success: b[8] != 0,
    })
}

fn encode_client_propose_resp(r: &ClientProposeResp) -> Vec<u8> {
    let err_bytes = r.error.as_deref().unwrap_or("").as_bytes();
    let mut b = Vec::with_capacity(13 + err_bytes.len());
    b.push(u8::from(r.committed));
    b.extend_from_slice(&r.index.to_le_bytes());
    b.extend_from_slice(&(err_bytes.len() as u32).to_le_bytes());
    b.extend_from_slice(err_bytes);
    b
}

fn decode_client_propose_resp(b: &[u8]) -> Result<ClientProposeResp> {
    if b.len() < 13 {
        return Err(DbError::Corruption("short ClientProposeResp".into()));
    }
    let committed = b[0] != 0;
    let index = u64::from_le_bytes(b[1..9].try_into().unwrap());
    let elen = u32::from_le_bytes(b[9..13].try_into().unwrap()) as usize;
    if 13 + elen != b.len() {
        return Err(DbError::Corruption(
            "ClientProposeResp error length mismatch".into(),
        ));
    }
    let error = if elen == 0 {
        None
    } else {
        Some(String::from_utf8_lossy(&b[13..13 + elen]).to_string())
    };
    Ok(ClientProposeResp {
        committed,
        index,
        error,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cluster::raft::{MAX_RAFT_TERM, MAX_RAFT_TERM_JUMP, TERM_ADVANCE_RATE_PER_SEC};

    #[test]
    fn catalog_admission_keeps_a_peer_slot_for_complete_frames() {
        let mut cfg = RaftNetConfig::new(
            1, "127.0.0.1:0", HashMap::from([(2, "127.0.0.1:1".to_string())]),
        );
        cfg.election_timeout_ms = 60_000;
        let node = NetworkedRaftNode::spawn(cfg).unwrap();
        let mut pending = Vec::new();
        for _ in 0..12 {
            let mut socket = TcpStream::connect(&node.addr).unwrap();
            socket.write_all(b"TR").unwrap();
            pending.push(socket);
        }
        let send = |sender, term| {
            let socket = TcpStream::connect(&node.addr).unwrap();
            socket.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            let mut stream = MaybeTlsStream::Plain(socket);
            let vote = RequestVoteReq {
                term, candidate_id: sender, last_log_index: 0, last_log_term: 0,
            };
            write_frame(&mut stream, MSG_REQUEST_VOTE_REQ, &encode_request_vote_req(&vote)).unwrap();
            read_frame(&mut stream).ok()
        };
        let term = node.status().unwrap().current_term;
        assert!(send(3, term + 2).is_none());
        assert_eq!(node.status().unwrap().current_term, term);
        let (kind, body) = send(2, term + 1).expect("roster vote");
        assert_eq!(kind, MSG_REQUEST_VOTE_RESP);
        assert!(decode_request_vote_resp(&body).unwrap().vote_granted);
        let counts = node.admission_counts();
        assert!(counts.reading <= 16, "{counts:?}");
        assert_eq!(counts.refused, 0, "waiting connections are not turned away: {counts:?}");
        assert!(counts.reclaimed > 0 && counts.denied > 0, "{counts:?}");
        node.stop();
        assert_eq!(node.admission_counts().reading, 0);
    }

    #[test]
    fn a_slow_large_frame_is_read_to_its_end_after_the_sender_check() {
        let mut cfg = RaftNetConfig::new(
            1, "127.0.0.1:0", HashMap::from([(2, "127.0.0.1:1".to_string())]),
        );
        cfg.election_timeout_ms = 60_000;
        cfg.admission_budget = Duration::from_millis(300);
        let node = NetworkedRaftNode::spawn(cfg).unwrap();
        let body = encode_install_snapshot_req(&InstallSnapshotReq {
            term: 1,
            leader_id: 2,
            last_included_index: 1,
            last_included_term: 1,
            data: vec![b'x'; 1024 * 1024],
        });
        let mut checked = vec![MSG_INSTALL_SNAPSHOT_REQ];
        checked.extend_from_slice(&(body.len() as u32).to_le_bytes());
        checked.extend_from_slice(&body);
        let mut frame = FRAME_MAGIC.to_vec();
        frame.extend_from_slice(&checked);
        frame.extend_from_slice(&crc32c(&checked).to_le_bytes());

        let mut peer = TcpStream::connect(&node.addr).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        for piece in frame.chunks(frame.len() / 8) {
            peer.write_all(piece).unwrap();
            thread::sleep(Duration::from_millis(100));
        }
        // The data is not a catalog, so the reply refuses the snapshot.
        let (kind, reply) = read_frame(&mut MaybeTlsStream::Plain(peer)).expect("a reply");
        assert_eq!(kind, MSG_INSTALL_SNAPSHOT_RESP);
        assert!(!decode_install_snapshot_resp(&reply).unwrap().success);
        assert_eq!(node.admission_counts().timed_out, 0);

        // The same frame does not get that time while its sender is unknown.
        let mut stranger = TcpStream::connect(&node.addr).unwrap();
        stranger.write_all(&frame[..9 + 8]).unwrap();
        let start = Instant::now();
        while node.admission_counts().timed_out == 0 {
            assert!(start.elapsed() < Duration::from_secs(5), "{:?}", node.admission_counts());
            thread::sleep(Duration::from_millis(5));
        }
        node.stop();
    }

    fn read_propose_reply(stream: &mut MaybeTlsStream) -> ClientProposeResp {
        let (kind, reply) = read_frame(stream).expect("every sender gets a reply");
        assert_eq!(kind, MSG_CLIENT_PROPOSE_RESP);
        decode_client_propose_resp(&reply).unwrap()
    }

    #[test]
    fn forwarded_proposals_beyond_the_queue_get_a_reply() {
        let mut cfg = RaftNetConfig::new(
            1, "127.0.0.1:0", HashMap::from([(2, "127.0.0.1:1".to_string())]),
        );
        cfg.election_timeout_ms = 60_000;
        let node = NetworkedRaftNode::spawn(cfg).unwrap();
        // The two proposal workers stop at this lock.
        let held = node.runtime.lock().unwrap();
        let senders: Vec<_> = (0..MAX_QUEUED_PROPOSALS + 16)
            .map(|_| send_frame(&node, MSG_CLIENT_PROPOSE_REQ, LEADER_NOOP_CMD))
            .collect();
        wait_for_refused(&node, 14);
        drop(held);
        let mut full = 0;
        for mut sender in senders {
            let reply = read_propose_reply(&mut sender);
            assert!(!reply.committed);
            full += usize::from(reply.error.is_some_and(|e| e.contains("queue is full")));
        }
        // The workers may have taken their two proposals only after the queue was full.
        assert!((14..=16).contains(&full), "{full}");
        node.stop();
    }

    fn send_frame(node: &NetworkedRaftNode, kind: u8, body: &[u8]) -> MaybeTlsStream {
        let socket = TcpStream::connect(&node.addr).unwrap();
        socket.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut stream = MaybeTlsStream::Plain(socket);
        write_frame(&mut stream, kind, body).unwrap();
        stream
    }

    fn wait_for_refused(node: &NetworkedRaftNode, least: u64) {
        let start = Instant::now();
        while node.admission_counts().refused < least {
            assert!(start.elapsed() < Duration::from_secs(10), "{:?}", node.admission_counts());
            thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn queued_frames_are_limited_by_their_size() {
        let mut cfg = RaftNetConfig::new(
            1, "127.0.0.1:0", HashMap::from([(2, "127.0.0.1:1".to_string())]),
        );
        cfg.election_timeout_ms = 60_000;
        cfg.max_queued_bytes = 1024 * 1024;
        let node = NetworkedRaftNode::spawn(cfg).unwrap();
        let send = |bytes| send_frame(&node, MSG_CLIENT_PROPOSE_REQ, &vec![b' '; bytes]);
        let is_full = |stream: &mut MaybeTlsStream| {
            read_propose_reply(stream).error.is_some_and(|e| e.contains("queue is full"))
        };
        let held = node.runtime.lock().unwrap();
        // Two are taken by the workers and two fit into the queue.
        let mut senders: Vec<_> = (0..12).map(|_| send(400 * 1024)).collect();
        wait_for_refused(&node, 8);
        drop(held);
        let full = senders.iter_mut().map(is_full).filter(|full| *full).count();
        assert!((8..=10).contains(&full), "{full}");
        // The room is given back, and an empty queue takes a frame above the limit.
        assert!(!is_full(&mut send(400 * 1024)));
        assert!(!is_full(&mut send(2 * 1024 * 1024)));
        node.stop();
    }

    #[test]
    fn the_consensus_queue_holds_one_frame_for_each_reader() {
        let mut cfg = RaftNetConfig::new(
            1, "127.0.0.1:0", HashMap::from([(2, "127.0.0.1:1".to_string())]),
        );
        cfg.election_timeout_ms = 60_000;
        let node = NetworkedRaftNode::spawn(cfg).unwrap();
        let vote = encode_request_vote_req(&RequestVoteReq {
            term: 1, candidate_id: 2, last_log_index: 0, last_log_term: 0,
        });
        // The eight consensus workers stop at this lock.
        let held = node.runtime.lock().unwrap();
        let mut senders: Vec<_> =
            (0..8 + READERS + 6).map(|_| send_frame(&node, MSG_REQUEST_VOTE_REQ, &vote)).collect();
        wait_for_refused(&node, 6);
        drop(held);
        let answered = senders.iter_mut().filter_map(|s| read_frame(s).ok()).count();
        assert_eq!(answered + node.admission_counts().refused as usize, senders.len());
        assert!((READERS..=8 + READERS).contains(&answered), "{answered}");
        node.stop();
    }

    #[test]
    fn a_forwarded_proposal_that_waited_too_long_is_not_started() {
        let node =
            NetworkedRaftNode::spawn(RaftNetConfig::new(1, "127.0.0.1:0", HashMap::new())).unwrap();
        let start = Instant::now();
        while !node.has_fresh_quorum() {
            assert!(start.elapsed() < Duration::from_secs(10), "no leader");
            thread::sleep(Duration::from_millis(5));
        }
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let propose = |queued: Instant| {
            let peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (socket, _) = listener.accept().unwrap();
            let request = Inbound::Propose(LEADER_NOOP_CMD.to_vec());
            node.handle_incoming_rpc(MaybeTlsStream::Plain(socket), request, queued);
            read_propose_reply(&mut MaybeTlsStream::Plain(peer))
        };
        let before = node.status().unwrap().commit_index;
        let late = Instant::now().checked_sub(MAX_PROPOSAL_WAIT * 2).unwrap();
        let reply = propose(late);
        assert!(!reply.committed && reply.error.is_some());
        assert_eq!(node.status().unwrap().commit_index, before);
        assert!(propose(Instant::now()).committed);
        assert_eq!(node.status().unwrap().commit_index, before + 1);
        node.stop();
    }

    /// The control-plane Raft runs the same `RaftNode` handlers as Multi-Raft, so its listener
    /// applies the peer-term admission ceiling: an `AppendEntries` from a roster peer at
    /// `MAX_RAFT_TERM`, or far above the ceiling, gets no reply and leaves the term unchanged,
    /// and a small honest term step is admitted.
    #[test]
    fn control_plane_listener_applies_the_peer_term_ceiling() {
        let mut peers = HashMap::new();
        peers.insert(2u64, "127.0.0.1:1".to_string());
        let mut cfg = RaftNetConfig::new(1, "127.0.0.1:0", peers);
        // Long enough that the node does not campaign during the test.
        cfg.election_timeout_ms = 60_000;
        let node = NetworkedRaftNode::spawn(cfg).unwrap();
        let send_append = |term: u64| -> Option<AppendEntriesResp> {
            let tcp = TcpStream::connect(&node.addr).unwrap();
            tcp.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let mut stream = MaybeTlsStream::Plain(tcp);
            let req = AppendEntriesReq {
                term,
                leader_id: 2,
                prev_log_index: 0,
                prev_log_term: 0,
                entries: vec![],
                leader_commit: 0,
            };
            write_frame(&mut stream, MSG_APPEND_ENTRIES_REQ, &encode_append_entries_req(&req))
                .unwrap();
            let (msg_type, payload) = read_frame(&mut stream).ok()?;
            assert_eq!(msg_type, MSG_APPEND_ENTRIES_RESP);
            Some(decode_append_entries_resp(&payload).unwrap())
        };

        let term0 = node.status().unwrap().current_term;
        // The ceiling is at most 1e9 + 1e6 per second of uptime above the starting term, so
        // 1e12 above it stays refused for the first 999 seconds.
        for refused in [MAX_RAFT_TERM, term0 + 1_000_000_000_000] {
            assert!(send_append(refused).is_none(), "term {refused} must get no reply");
            assert_eq!(node.status().unwrap().current_term, term0);
        }

        // On a clock frozen 10 s after the anchor the ceiling is exactly
        // anchor + MAX_RAFT_TERM_JUMP + 10 * TERM_ADVANCE_RATE_PER_SEC. That is above the earlier
        // per-message window (current_term + MAX_RAFT_TERM_JUMP), so this checks the time-based
        // rule itself on the control-plane path.
        let anchor = {
            let mut rt = node.runtime.lock().unwrap();
            rt.node.set_term_admission_elapsed(Some(Duration::from_secs(10)));
            rt.node.admission_anchor_term()
        };
        let edge = anchor + MAX_RAFT_TERM_JUMP + 10 * TERM_ADVANCE_RATE_PER_SEC;
        assert!(edge > term0 + MAX_RAFT_TERM_JUMP);
        assert!(send_append(edge + 1).is_none(), "one above the ceiling gets no reply");
        assert_eq!(node.status().unwrap().current_term, term0);
        let resp = send_append(edge).expect("a term at the ceiling is admitted");
        assert!(resp.success);
        assert_eq!(resp.term, edge);
        assert_eq!(node.status().unwrap().current_term, edge);

        let honest = edge + 2;
        let resp = send_append(honest).expect("an honest term step is admitted");
        assert!(resp.success);
        assert_eq!(resp.term, honest);
        assert_eq!(node.status().unwrap().current_term, honest);
        node.stop();
    }

    #[test]
    fn raft_net_listener_recovers_from_accept_error_on_leader_and_follower_and_stops_cleanly() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_raft_net_accept_recovery_{}_{}",
            std::process::id(),
            crate::model::ids::now_unix_nanos()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let free_addr = || {
            let l = TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };
        let addrs = [free_addr(), free_addr(), free_addr()];
        let mut nodes = Vec::new();
        for i in 0..3usize {
            let nid = (i + 1) as u64;
            let mut peers = HashMap::new();
            for (j, a) in addrs.iter().enumerate() {
                if j != i {
                    peers.insert((j + 1) as u64, a.clone());
                }
            }
            let mut cfg = RaftNetConfig::new(nid, &addrs[i], peers);
            cfg.heartbeat_ms = 25;
            cfg.election_timeout_ms = 1000;
            cfg.persist_dir = Some(dir.join(format!("cp_{nid}")));
            nodes.push(NetworkedRaftNode::spawn(cfg).expect("spawn raft_net node"));
        }

        // Wait for leader election and fresh quorum across all 3 nodes.
        let elect_deadline = Instant::now() + Duration::from_secs(10);
        let leader_idx = loop {
            if let Some(idx) = nodes
                .iter()
                .position(|n| n.status().is_ok_and(|st| st.role == RaftRole::Leader))
                && nodes.iter().all(|n| n.has_fresh_quorum())
            {
                break idx;
            }
            assert!(
                Instant::now() < elect_deadline,
                "control-plane raft cluster did not reach quorum"
            );
            thread::sleep(Duration::from_millis(20));
        };
        let leader_id = nodes[leader_idx].node_id;
        let follower_idx = (leader_idx + 1) % nodes.len();

        // 1. Inject a transient accept() error on the leader and verify a forwarded TCP write
        //    from a follower commits without restarting the leader.
        nodes[leader_idx].inject_accept_errors(1);
        let err_deadline = Instant::now() + Duration::from_secs(3);
        while nodes[leader_idx].accept_errors_seen() < 1 {
            assert!(
                Instant::now() < err_deadline,
                "raft_net leader accept loop did not observe injected error"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let cmd1 = ClusterCatalogCommand::RegisterShard {
            shard_id: 7,
            endpoints: vec!["http://127.0.0.1:9007".into()],
        };
        let idx1 = nodes[follower_idx]
            .propose_and_wait(&cmd1, Duration::from_secs(5))
            .expect("forwarded write over TCP after leader accept() error must commit");
        assert!(idx1 > 0);
        assert_eq!(nodes[leader_idx].node_id, leader_id);

        let apply1_deadline = Instant::now() + Duration::from_secs(5);
        while nodes
            .iter()
            .any(|n| !n.catalog().unwrap().shards.contains_key(&7))
        {
            assert!(
                Instant::now() < apply1_deadline,
                "shard 7 did not replicate to all raft_net nodes"
            );
            thread::sleep(Duration::from_millis(20));
        }

        // 2. Inject a transient accept() error on a follower and verify it keeps receiving
        //    subsequent replicated writes.
        nodes[follower_idx].inject_accept_errors(1);
        let ferr_deadline = Instant::now() + Duration::from_secs(3);
        while nodes[follower_idx].accept_errors_seen() < 1 {
            assert!(
                Instant::now() < ferr_deadline,
                "raft_net follower accept loop did not observe injected error"
            );
            thread::sleep(Duration::from_millis(10));
        }

        let cmd2 = ClusterCatalogCommand::RegisterShard {
            shard_id: 8,
            endpoints: vec!["http://127.0.0.1:9008".into()],
        };
        nodes[leader_idx]
            .propose_and_wait(&cmd2, Duration::from_secs(5))
            .expect("write after follower accept() error must commit");

        let apply2_deadline = Instant::now() + Duration::from_secs(5);
        while !nodes[follower_idx]
            .catalog()
            .unwrap()
            .shards
            .contains_key(&8)
        {
            assert!(
                Instant::now() < apply2_deadline,
                "raft_net follower did not apply shard 8 after its transient accept() error"
            );
            thread::sleep(Duration::from_millis(20));
        }

        // 3. Graceful shutdown exits promptly without spinning through queued accept errors.
        for n in &nodes {
            n.inject_accept_errors(100);
        }
        let stop_start = Instant::now();
        for n in &nodes {
            n.stop();
        }
        assert!(
            stop_start.elapsed() < Duration::from_secs(3),
            "NetworkedRaftNode::stop() took too long under accept errors: {:?}",
            stop_start.elapsed()
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A control-plane leader whose log cannot be written steps down only when the other voters
    /// are a quorum without it, and a new leader with peers does so at once when its first append
    /// fails. A node without peers keeps its role.
    #[test]
    fn control_plane_leader_steps_down_when_its_log_cannot_be_written() {
        let dir = std::env::temp_dir().join(format!(
            "tdb_raft_net_write_failure_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let io = || DbError::Io(std::io::Error::other("no space left on device"));
        for (case, peers, acked, steps_down) in [
            ("both", vec![2u64, 3], vec![2u64, 3], true),
            ("one_down", vec![2, 3], vec![2], false),
            ("two_voters", vec![2], vec![2], false),
        ] {
            let peers = peers.into_iter().map(|p| (p, "127.0.0.1:1".to_string())).collect();
            let mut cfg = RaftNetConfig::new(1, "127.0.0.1:0", peers);
            cfg.election_timeout_ms = 60_000;
            cfg.persist_dir = Some(dir.join(case));
            let node = NetworkedRaftNode::spawn(cfg).unwrap();
            let log = dir.join(case).join("raft_log.bin");
            {
                let mut rt = node.runtime.lock().unwrap();
                rt.node.start_election().unwrap();
                rt.node.role = RaftRole::Leader;
                rt.on_became_leader();
                assert_eq!(rt.node.role, RaftRole::Leader, "{case}");
                rt.node.commit_index = rt.node.last_log_index();
                let last = rt.node.last_log_index();
                for &peer in &acked {
                    rt.peer_last_ack.insert(peer, Instant::now());
                    rt.node.match_index.insert(peer, last);
                }
                assert!(!rt.retire_after_append_failure(
                    &DbError::PayloadTooLarge("too large".into()),
                    60_000
                ));
            }
            std::fs::remove_file(&log).unwrap();
            std::fs::create_dir(&log).unwrap();
            let err = node
                .propose_raw_and_wait(b"cmd".to_vec(), Duration::from_secs(2))
                .unwrap_err();
            assert!(matches!(err, DbError::Io(_)), "{case}: {err:?}");
            {
                let mut rt = node.runtime.lock().unwrap();
                let role = if steps_down { RaftRole::Follower } else { RaftRole::Leader };
                assert_eq!(rt.node.role, role, "{case}");
                // A leader that cannot even append its first entry never keeps leading.
                rt.node.role = RaftRole::Leader;
                rt.on_became_leader();
                assert_eq!(rt.node.role, RaftRole::Follower, "{case}");
                assert!(!rt.retire_after_append_failure(&io(), 60_000));
            }
            node.stop();
        }

        let mut cfg = RaftNetConfig::new(1, "127.0.0.1:0", HashMap::new());
        cfg.election_timeout_ms = 60_000;
        cfg.persist_dir = Some(dir.join("alone"));
        let node = NetworkedRaftNode::spawn(cfg).unwrap();
        {
            let mut rt = node.runtime.lock().unwrap();
            let log = dir.join("alone").join("raft_log.bin");
            let _ = std::fs::remove_file(&log);
            std::fs::create_dir_all(&log).unwrap();
            rt.node.role = RaftRole::Leader;
            rt.on_became_leader();
            assert_eq!(rt.node.role, RaftRole::Leader);
            assert_eq!(rt.leader_noop_index, u64::MAX);
        }
        node.stop();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
