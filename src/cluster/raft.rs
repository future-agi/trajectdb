//! Pure-Rust Raft Consensus Engine for High-Availability Shard Replication & Metadata Quorum.
//!
//! Implements the full Raft protocol (Ongaro & Ousterhout):
//! - Persistent `current_term`, `voted_for`, and CRC32C-verified replicated log on disk
//! - Leader Election (`RequestVote` RPC, split-vote prevention, term step-down)
//! - Log Replication (`AppendEntries` RPC, `prev_log_index`/`prev_log_term` consistency check,
//!   conflicting entry truncation, quorum `commit_index` advancement)
//! - Deterministic in-process cluster harness AND live HTTP/JSON RPC transport for multi-node failover!

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::codec::json::JsonValue;
use crate::crypto::aead::{is_aead_envelope, KeyRing};
use crate::crypto::crc32c::crc32c;
use crate::error::{DbError, Result};

const RAFT_SNAP_MAGIC_PLAIN: &[u8; 4] = b"TSNP";
const RAFT_SNAP_MAGIC_ENC: &[u8; 4] = b"TSNE";
pub(crate) const RAFT_SNAP_MANIFEST_CHUNK_IDX: u32 = u32::MAX;

/// Maximum valid Raft term (`i64::MAX - 1`), ensuring `term` fits losslessly in signed 64-bit
/// JSON integers and never exhausts the term space or overflows to `2^63` on `current_term + 1`.
pub const MAX_RAFT_TERM: u64 = (i64::MAX as u64) - 1;

/// Maximum single-RPC term jump accepted from a remote peer (`1_000_000_000`).
/// Prevents a single buggy or compromised peer RPC from jumping straight to `MAX_RAFT_TERM`,
/// exhausting the term space and permanently blocking future elections across restarts.
pub const MAX_RAFT_TERM_JUMP: u64 = 1_000_000_000;

#[inline]
fn validate_raft_term(term: u64, field: &str) -> Result<()> {
    if term > MAX_RAFT_TERM {
        return Err(DbError::InvalidArgument(format!(
            "Raft {field}={term} exceeds MAX_RAFT_TERM ({MAX_RAFT_TERM})"
        )));
    }
    Ok(())
}

#[inline]
fn validate_raft_term_jump(current_term: u64, incoming_term: u64, field: &str) -> Result<()> {
    validate_raft_term(incoming_term, field)?;
    let max_allowed = current_term
        .saturating_add(MAX_RAFT_TERM_JUMP)
        .min(MAX_RAFT_TERM);
    if incoming_term > max_allowed {
        return Err(DbError::InvalidArgument(format!(
            "Raft {field}={incoming_term} exceeds maximum single-RPC jump from current_term={current_term} (max_allowed={max_allowed})"
        )));
    }
    Ok(())
}

/// Check a term that reaches a node outside the `RaftNode::handle_*` RPC handlers (Multi-Raft
/// chunked and streamed `InstallSnapshot`, pre-vote / vote / append / snapshot responses, and a
/// leader-side `EpochFence` proposal) against the same bounds those handlers apply: at most
/// `MAX_RAFT_TERM`, and at most `MAX_RAFT_TERM_JUMP` above `current_term` (`TRA-65`).
/// Returns `InvalidArgument` (HTTP 400 on the Raft routes) and never mutates state.
pub fn validate_peer_raft_term_jump(current_term: u64, incoming_term: u64, field: &str) -> Result<()> {
    validate_raft_term_jump(current_term, incoming_term, field)
}

/// Highest Raft log index a node allocates (`i64::MAX`), so every index stays a nonnegative JSON
/// integer on the wire. At this index there is no room for another write or for a new leader's
/// current-term barrier (`TRA-65`).
const MAX_RAFT_LOG_INDEX: u64 = i64::MAX as u64;

/// Encode unsigned metadata (status fields, control-plane and cutover epochs) without sign wrap:
/// a JSON integer through `i64::MAX` and a decimal string above it (`TRA-65`).
pub(crate) fn encode_lossless_u64_json(v: u64) -> JsonValue {
    if v <= i64::MAX as u64 {
        JsonValue::Int(v as i64)
    } else {
        JsonValue::String(v.to_string())
    }
}

/// Read unsigned metadata `field` written by [`encode_lossless_u64_json`] or, by an older build,
/// as a plain JSON integer. A missing or null field is `None`. A negative, fractional or malformed
/// value is an error instead of a silent zero (`TRA-65`).
pub(crate) fn optional_lossless_u64(obj: &JsonValue, field: &str) -> Result<Option<u64>> {
    let invalid = || {
        DbError::InvalidArgument(format!(
            "invalid {field}: expected a non-negative integer or a decimal u64 string"
        ))
    };
    match obj.get(field) {
        None | Some(JsonValue::Null) => Ok(None),
        Some(JsonValue::Int(i)) => u64::try_from(*i).map(Some).map_err(|_| invalid()),
        Some(JsonValue::String(s)) => s.parse::<u64>().map(Some).map_err(|_| invalid()),
        Some(_) => Err(invalid()),
    }
}

/// [`optional_lossless_u64`] for a field that must be present.
pub(crate) fn required_lossless_u64(obj: &JsonValue, field: &str) -> Result<u64> {
    optional_lossless_u64(obj, field)?
        .ok_or_else(|| DbError::InvalidArgument(format!("missing {field}")))
}

#[inline]
fn raft_log_aad(node_id: u64, shard_id: u32, term: u64, index: u64) -> [u8; 37] {
    let mut aad = [0u8; 37];
    aad[0..9].copy_from_slice(b"raft:log:");
    aad[9..17].copy_from_slice(&node_id.to_le_bytes());
    aad[17..21].copy_from_slice(&shard_id.to_le_bytes());
    aad[21..29].copy_from_slice(&term.to_le_bytes());
    aad[29..37].copy_from_slice(&index.to_le_bytes());
    aad
}

#[inline]
pub(crate) fn raft_snapshot_aad(shard_id: u32, snapshot_index: u64, chunk_idx: u32) -> [u8; 26] {
    let mut aad = [0u8; 26];
    aad[0..10].copy_from_slice(b"raft:snap:");
    aad[10..14].copy_from_slice(&shard_id.to_le_bytes());
    aad[14..22].copy_from_slice(&snapshot_index.to_le_bytes());
    aad[22..26].copy_from_slice(&chunk_idx.to_le_bytes());
    aad
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RaftRole {
    Follower,
    Candidate,
    Leader,
}

impl RaftRole {
    pub fn as_str(&self) -> &'static str {
        match self {
            RaftRole::Follower => "FOLLOWER",
            RaftRole::Candidate => "CANDIDATE",
            RaftRole::Leader => "LEADER",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RaftLogEntry {
    pub index: u64,
    pub term: u64,
    pub command: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct RequestVoteReq {
    pub term: u64,
    pub candidate_id: u64,
    pub last_log_index: u64,
    pub last_log_term: u64,
}

#[derive(Debug, Clone)]
pub struct RequestVoteResp {
    pub term: u64,
    pub vote_granted: bool,
}

#[derive(Debug, Clone)]
pub struct AppendEntriesReq {
    pub term: u64,
    pub leader_id: u64,
    pub prev_log_index: u64,
    pub prev_log_term: u64,
    pub entries: Vec<RaftLogEntry>,
    pub leader_commit: u64,
}

#[derive(Debug, Clone)]
pub struct AppendEntriesResp {
    pub term: u64,
    pub success: bool,
    pub match_index: u64,
}

#[derive(Debug, Clone)]
pub struct InstallSnapshotReq {
    pub term: u64,
    pub leader_id: u64,
    pub last_included_index: u64,
    pub last_included_term: u64,
    pub data: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct InstallSnapshotResp {
    pub term: u64,
    pub success: bool,
}

#[derive(Debug, Clone)]
pub struct RaftStateSnapshot {
    pub node_id: u64,
    pub role: RaftRole,
    pub current_term: u64,
    pub leader_id: Option<u64>,
    pub commit_index: u64,
    pub last_applied: u64,
    pub snapshot_index: u64,
    pub log_len: usize,
}

impl RaftStateSnapshot {
    /// The control-plane health reply (`node_id`, `term`, `commit_index`). Each value is a JSON
    /// integer through `i64::MAX` and a decimal string above it, so none turns negative (`TRA-65`).
    pub fn health_json(&self) -> JsonValue {
        JsonValue::Object(BTreeMap::from([
            ("node_id".to_string(), encode_lossless_u64_json(self.node_id)),
            ("term".to_string(), encode_lossless_u64_json(self.current_term)),
            (
                "commit_index".to_string(),
                encode_lossless_u64_json(self.commit_index),
            ),
        ]))
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("node_id".into(), JsonValue::Int(self.node_id as i64));
        m.insert("role".into(), JsonValue::String(self.role.as_str().into()));
        m.insert("current_term".into(), JsonValue::Int(self.current_term as i64));
        if let Some(l) = self.leader_id {
            m.insert("leader_id".into(), JsonValue::Int(l as i64));
        }
        m.insert("commit_index".into(), JsonValue::Int(self.commit_index as i64));
        m.insert("last_applied".into(), JsonValue::Int(self.last_applied as i64));
        m.insert("snapshot_index".into(), JsonValue::Int(self.snapshot_index as i64));
        m.insert("log_len".into(), JsonValue::Int(self.log_len as i64));
        JsonValue::Object(m)
    }
}

/// Persistent, crash-safe Raft node state machine with log compaction & `InstallSnapshot`.
pub struct RaftNode {
    pub node_id: u64,
    pub peers: Vec<u64>,
    persist_dir: Option<PathBuf>,
    shard_id: u32,
    key_ring: Option<KeyRing>,
    // Persistent Raft state
    pub current_term: u64,
    pub voted_for: Option<u64>,
    pub snapshot_index: u64,
    pub snapshot_term: u64,
    pub snapshot_data: Vec<u8>,
    pub log: Vec<RaftLogEntry>, // log[i].index == snapshot_index + i + 1
    // Volatile Raft state
    pub role: RaftRole,
    pub leader_id: Option<u64>,
    pub commit_index: u64,
    pub last_applied: u64,
    // Volatile Leader state
    pub next_index: HashMap<u64, u64>,
    pub match_index: HashMap<u64, u64>,
    /// Deduplicated set of voter IDs that granted a vote in `current_term` (prevents duplicate-vote inflation!).
    voters_granted: HashSet<u64>,
}

/// Upper bound on encoded JSON wire size for a single `AppendEntries` HTTP RPC body (`8 MiB`,
/// well below `MAX_BODY_BYTES = 96 MiB` and small enough to parse/fsync comfortably inside the
/// 1.5 s Raft RPC deadline).
pub const MAX_APPEND_ENTRIES_ENCODED_BYTES: usize = 8 * 1024 * 1024;
/// Upper bound on the number of log entries sent in a single `AppendEntries` RPC batch.
pub const MAX_APPEND_ENTRIES_BATCH_COUNT: usize = 256;
/// Conservative upper bound on the JSON envelope framing bytes around `entries` in `AppendEntries`.
pub const APPEND_ENTRIES_ENVELOPE_OVERHEAD_BYTES: usize = 256;

/// Conservative upper bound on the JSON-encoded wire size contributed by a single Raft log entry
/// (`4 * ceil(cmd_len / 3)` base64 bytes plus per-entry JSON object/field/comma framing).
#[inline]
pub fn estimate_append_entry_encoded_bytes(cmd_len: usize) -> usize {
    cmd_len.div_ceil(3).saturating_mul(4).saturating_add(96)
}

impl RaftNode {
    pub fn new(node_id: u64, peers: Vec<u64>, persist_dir: Option<PathBuf>) -> Result<Self> {
        Self::open_with_keyring(node_id, peers, persist_dir, None)
    }

    /// Open (or initialize) a `RaftNode` with optional KMS `KeyRing` AES-256-GCM encryption-at-rest
    /// for `raft_log.bin` and `raft_snapshot.bin`.
    pub fn open_with_keyring(
        node_id: u64,
        peers: Vec<u64>,
        persist_dir: Option<PathBuf>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        Self::open_with_keyring_and_shard(node_id, 0, peers, persist_dir, key_ring)
    }

    /// Open (or initialize) a shard-bound `RaftNode` with optional KMS `KeyRing` encryption-at-rest.
    pub fn open_with_keyring_and_shard(
        node_id: u64,
        shard_id: u32,
        peers: Vec<u64>,
        persist_dir: Option<PathBuf>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        let mut node = Self {
            node_id,
            peers,
            persist_dir: persist_dir.clone(),
            shard_id,
            key_ring,
            current_term: 0,
            voted_for: None,
            snapshot_index: 0,
            snapshot_term: 0,
            snapshot_data: Vec::new(),
            log: Vec::new(),
            role: RaftRole::Follower,
            leader_id: None,
            commit_index: 0,
            last_applied: 0,
            next_index: HashMap::new(),
            match_index: HashMap::new(),
            voters_granted: HashSet::new(),
        };
        if let Some(dir) = &persist_dir {
            fs::create_dir_all(dir)?;
            node.load_persisted(dir)?;
        }
        Ok(node)
    }

    /// Builder-style setter attaching a KMS `KeyRing` for subsequent log/snapshot writes.
    pub fn with_key_ring(mut self, key_ring: KeyRing) -> Self {
        self.key_ring = Some(key_ring);
        self
    }

    /// Update or rotate the active KMS `KeyRing` for subsequent log/snapshot writes.
    pub fn set_key_ring(&mut self, key_ring: Option<KeyRing>) {
        self.key_ring = key_ring;
    }

    /// Return the configured KMS `KeyRing`, if any.
    pub fn key_ring(&self) -> Option<&KeyRing> {
        self.key_ring.as_ref()
    }

    #[inline]
    fn active_key_ring(&self) -> Option<&KeyRing> {
        self.key_ring.as_ref().filter(|kr| kr.has_master_key())
    }

    pub fn cluster_size(&self) -> usize {
        self.peers.len() + 1
    }

    pub fn quorum(&self) -> usize {
        (self.cluster_size() / 2) + 1
    }

    pub fn last_log_index(&self) -> u64 {
        self.log
            .last()
            .map(|e| e.index)
            .unwrap_or(self.snapshot_index)
    }

    pub fn last_log_term(&self) -> u64 {
        self.log
            .last()
            .map(|e| e.term)
            .unwrap_or(self.snapshot_term)
    }

    pub fn term_at(&self, index: u64) -> u64 {
        if index == 0 {
            return 0;
        }
        if index == self.snapshot_index {
            return self.snapshot_term;
        }
        if index < self.snapshot_index {
            return 0;
        }
        self.log
            .get((index - self.snapshot_index - 1) as usize)
            .map(|e| e.term)
            .unwrap_or(0)
    }

    pub fn snapshot(&self) -> RaftStateSnapshot {
        RaftStateSnapshot {
            node_id: self.node_id,
            role: self.role,
            current_term: self.current_term,
            leader_id: self.leader_id,
            commit_index: self.commit_index,
            last_applied: self.last_applied,
            snapshot_index: self.snapshot_index,
            log_len: self.log.len(),
        }
    }

    /// Next free log index, or an error once the log has reached `MAX_RAFT_LOG_INDEX`.
    fn next_log_index(&self) -> Result<u64> {
        self.last_log_index()
            .checked_add(1)
            .filter(|&idx| idx <= MAX_RAFT_LOG_INDEX)
            .ok_or_else(|| DbError::Storage("Raft log index exhausted".into()))
    }

    /// The term the next election would use. Fails at `MAX_RAFT_TERM`, and also when the log has
    /// no index left for the current-term barrier a new leader must append (`TRA-65`).
    pub(crate) fn next_election_term(&self) -> Result<u64> {
        self.next_log_index()?;
        self.current_term
            .checked_add(1)
            .filter(|&t| t <= MAX_RAFT_TERM)
            .ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "Raft term overflow: current_term={} cannot exceed MAX_RAFT_TERM ({MAX_RAFT_TERM})",
                    self.current_term
                ))
            })
    }

    /// Abandon a local campaign or leadership and become a Follower without changing this term's
    /// durable vote (`TRA-65`).
    pub(crate) fn retire_campaign(&mut self) {
        self.role = RaftRole::Follower;
        self.leader_id = None;
        self.voters_granted.clear();
    }

    /// Trigger election timeout: increment term, vote for self, and produce RequestVote RPC.
    ///
    /// A node that cannot campaign (term or log range exhausted) or cannot persist its new term
    /// and vote retires to Follower in its current term instead of staying Leader or Candidate.
    pub fn start_election(&mut self) -> Result<RequestVoteReq> {
        let term = self
            .next_election_term()
            .inspect_err(|_| self.retire_campaign())?;
        let self_id = self.node_id;
        self.persist_meta(term, Some(self_id))
            .inspect_err(|_| self.retire_campaign())?;
        self.role = RaftRole::Candidate;
        self.leader_id = None;
        self.voters_granted.clear();
        self.voters_granted.insert(self_id);

        // Single-node cluster immediately becomes leader
        if self.voters_granted.len() >= self.quorum() {
            self.become_leader()?;
        }

        Ok(RequestVoteReq {
            term: self.current_term,
            candidate_id: self.node_id,
            last_log_index: self.last_log_index(),
            last_log_term: self.last_log_term(),
        })
    }

    /// Handle incoming RequestVote RPC from a candidate.
    pub fn handle_request_vote(&mut self, req: &RequestVoteReq) -> Result<RequestVoteResp> {
        validate_raft_term_jump(self.current_term, req.term, "RequestVote.term")?;
        validate_raft_term(req.last_log_term, "RequestVote.last_log_term")?;
        if req.term < self.current_term {
            return Ok(RequestVoteResp {
                term: self.current_term,
                vote_granted: false,
            });
        }
        if req.term > self.current_term {
            self.step_down(req.term)?;
        }

        let log_ok = req.last_log_term > self.last_log_term()
            || (req.last_log_term == self.last_log_term()
                && req.last_log_index >= self.last_log_index());

        let can_vote = self.voted_for.is_none() || self.voted_for == Some(req.candidate_id);

        if can_vote && log_ok {
            let term = self.current_term;
            self.persist_meta(term, Some(req.candidate_id))?;
            Ok(RequestVoteResp {
                term: self.current_term,
                vote_granted: true,
            })
        } else {
            Ok(RequestVoteResp {
                term: self.current_term,
                vote_granted: false,
            })
        }
    }

    /// Process a RequestVote response from `voter_id`; returns `true` if this node just won election.
    /// Deduplicates votes by `voter_id` so retried RPCs can NEVER inflate quorum!
    pub fn handle_vote_response(&mut self, voter_id: u64, resp: &RequestVoteResp) -> Result<bool> {
        validate_raft_term_jump(self.current_term, resp.term, "RequestVoteResp.term")?;
        if resp.term > self.current_term {
            self.step_down(resp.term)?;
            return Ok(false);
        }
        if self.role != RaftRole::Candidate || resp.term != self.current_term {
            return Ok(false);
        }
        if resp.vote_granted {
            self.voters_granted.insert(voter_id);
            if self.voters_granted.len() >= self.quorum() {
                self.become_leader()?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Propose a new replicated command on the Leader (O(1) append-only log fsync!).
    /// A leader whose log has no index left retires to Follower (`TRA-65`).
    pub fn propose(&mut self, command: Vec<u8>) -> Result<u64> {
        if self.role != RaftRole::Leader {
            return Err(DbError::Storage(format!(
                "node {} is {:?}, not Raft leader (leader={:?})",
                self.node_id, self.role, self.leader_id
            )));
        }
        let idx = self
            .next_log_index()
            .inspect_err(|_| self.retire_campaign())?;
        let entry = RaftLogEntry {
            index: idx,
            term: self.current_term,
            command,
        };
        self.append_log_entry_durable(&entry)?;
        self.log.push(entry);
        if self.quorum() == 1 {
            self.commit_index = idx;
        }
        Ok(idx)
    }

    /// Build AppendEntries RPC tailored for a specific follower peer.
    /// Returns `None` if not leader OR if `next_index[peer_id] <= snapshot_index`
    /// (in which case the caller MUST send `build_install_snapshot(peer_id)`!).
    ///
    /// Caps each batch by both encoded wire size (`MAX_APPEND_ENTRIES_ENCODED_BYTES`) and entry
    /// count (`MAX_APPEND_ENTRIES_BATCH_COUNT`), while always sending at least the first missing
    /// entry when the follower is behind.
    pub fn build_append_entries(&self, peer_id: u64) -> Option<AppendEntriesReq> {
        if self.role != RaftRole::Leader {
            return None;
        }
        let next_idx = *self.next_index.get(&peer_id).unwrap_or(&1);
        if next_idx <= self.snapshot_index {
            return None;
        }
        let prev_log_index = next_idx.saturating_sub(1);
        let prev_log_term = self.term_at(prev_log_index);
        let start = prev_log_index.saturating_sub(self.snapshot_index) as usize;
        let mut entries = Vec::new();
        if start < self.log.len() {
            let mut est_bytes = APPEND_ENTRIES_ENVELOPE_OVERHEAD_BYTES;
            for entry in &self.log[start..] {
                let entry_bytes = estimate_append_entry_encoded_bytes(entry.command.len());
                if !entries.is_empty()
                    && (entries.len() >= MAX_APPEND_ENTRIES_BATCH_COUNT
                        || est_bytes.saturating_add(entry_bytes)
                            > MAX_APPEND_ENTRIES_ENCODED_BYTES)
                {
                    break;
                }
                est_bytes = est_bytes.saturating_add(entry_bytes);
                entries.push(entry.clone());
            }
        }
        Some(AppendEntriesReq {
            term: self.current_term,
            leader_id: self.node_id,
            prev_log_index,
            prev_log_term,
            entries,
            leader_commit: self.commit_index,
        })
    }

    /// Build `InstallSnapshot` RPC when a lagging follower's `next_index <= snapshot_index`.
    pub fn build_install_snapshot(&self, peer_id: u64) -> Option<InstallSnapshotReq> {
        if self.role != RaftRole::Leader || self.snapshot_index == 0 {
            return None;
        }
        let next_idx = *self.next_index.get(&peer_id).unwrap_or(&1);
        if next_idx > self.snapshot_index {
            return None;
        }
        Some(InstallSnapshotReq {
            term: self.current_term,
            leader_id: self.node_id,
            last_included_index: self.snapshot_index,
            last_included_term: self.snapshot_term,
            data: self.snapshot_data.clone(),
        })
    }

    /// Force the leader to ship its latest snapshot to `peer_id` on the next replication round
    /// (used to repair a halted follower whose local state diverged).
    pub fn reset_peer_for_snapshot_repair(&mut self, peer_id: u64) -> bool {
        if self.role != RaftRole::Leader || self.snapshot_index == 0 {
            return false;
        }
        if !self.peers.contains(&peer_id) {
            return false;
        }
        self.next_index.insert(peer_id, 1);
        true
    }

    /// Compact committed log prefix `<= up_to_index` into a crash-atomic state-machine snapshot.
    /// Strict persist-BEFORE-mutate: if writing snapshot or compacted log fails, in-memory state stays untouched!
    pub fn compact_log(&mut self, up_to_index: u64, snapshot_bytes: Vec<u8>) -> Result<()> {
        if up_to_index <= self.snapshot_index || up_to_index > self.commit_index {
            return Ok(());
        }
        let snap_term = self.term_at(up_to_index);
        if snap_term == 0 {
            return Err(DbError::InvalidArgument(format!(
                "cannot compact Raft log at index {up_to_index}: term not found"
            )));
        }
        let drop_count = (up_to_index - self.snapshot_index) as usize;
        let remaining = if drop_count < self.log.len() {
            self.log[drop_count..].to_vec()
        } else {
            Vec::new()
        };
        // Crash-safe ordering: persist snapshot FIRST, then rewritten truncated log, BEFORE mutating RAM!
        self.persist_snapshot_parts(up_to_index, snap_term, &snapshot_bytes)?;
        self.persist_log_slice(&remaining)?;
        self.snapshot_index = up_to_index;
        self.snapshot_term = snap_term;
        self.snapshot_data = snapshot_bytes;
        self.log = remaining;
        Ok(())
    }

    /// Handle incoming `InstallSnapshot` RPC from Leader (strict persist-BEFORE-mutate!).
    pub fn handle_install_snapshot(
        &mut self,
        req: &InstallSnapshotReq,
    ) -> Result<InstallSnapshotResp> {
        self.handle_install_snapshot_with_repair(req, false)
    }

    /// Handle incoming `InstallSnapshot` RPC, optionally allowing a halted follower whose
    /// `last_applied < commit_index` to repair its local state from a snapshot whose
    /// `last_included_index > last_applied` even when `last_included_index <= commit_index`.
    pub fn handle_install_snapshot_with_repair(
        &mut self,
        req: &InstallSnapshotReq,
        allow_committed_repair: bool,
    ) -> Result<InstallSnapshotResp> {
        validate_raft_term_jump(self.current_term, req.term, "InstallSnapshot.term")?;
        validate_raft_term(req.last_included_term, "InstallSnapshot.last_included_term")?;
        if req.term < self.current_term {
            return Ok(InstallSnapshotResp {
                term: self.current_term,
                success: false,
            });
        }
        if req.term > self.current_term || self.role != RaftRole::Follower {
            self.step_down(req.term)?;
        }
        self.leader_id = Some(req.leader_id);

        let already_covered = if allow_committed_repair {
            req.last_included_index <= self.snapshot_index
                || req.last_included_index <= self.last_applied
        } else {
            req.last_included_index <= self.snapshot_index
                || req.last_included_index <= self.commit_index
        };
        if already_covered {
            return Ok(InstallSnapshotResp {
                term: self.current_term,
                success: true,
            });
        }

        // Preserve log suffix ONLY if existing entry at last_included_index matches last_included_term
        let suffix = if req.last_included_index <= self.last_log_index()
            && self.term_at(req.last_included_index) == req.last_included_term
        {
            let keep_from = (req.last_included_index - self.snapshot_index) as usize;
            if keep_from < self.log.len() {
                self.log[keep_from..].to_vec()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        // Persist durably BEFORE mutating in-memory snapshot/log/commit state!
        self.persist_snapshot_parts(req.last_included_index, req.last_included_term, &req.data)?;
        self.persist_log_slice(&suffix)?;

        self.snapshot_index = req.last_included_index;
        self.snapshot_term = req.last_included_term;
        self.snapshot_data = req.data.clone();
        self.log = suffix;
        self.commit_index = self.commit_index.max(req.last_included_index);
        self.last_applied = self.last_applied.max(req.last_included_index);

        Ok(InstallSnapshotResp {
            term: self.current_term,
            success: true,
        })
    }

    /// Process `InstallSnapshot` response from follower.
    pub fn handle_install_snapshot_response(
        &mut self,
        peer_id: u64,
        resp: &InstallSnapshotResp,
        sent_last_included: u64,
    ) -> Result<()> {
        validate_raft_term_jump(self.current_term, resp.term, "InstallSnapshotResp.term")?;
        if resp.term > self.current_term {
            self.step_down(resp.term)?;
            return Ok(());
        }
        if self.role != RaftRole::Leader || resp.term != self.current_term {
            return Ok(());
        }
        if resp.success {
            let prev = self.match_index.get(&peer_id).copied().unwrap_or(0);
            let new_match = prev.max(sent_last_included);
            let next = new_match.checked_add(1).ok_or_else(|| {
                self.retire_campaign();
                DbError::Storage("Raft match index exhausted".into())
            })?;
            self.match_index.insert(peer_id, new_match);
            self.next_index.insert(peer_id, next);
            self.advance_commit_index();
        }
        Ok(())
    }

    /// Handle incoming AppendEntries (heartbeat or log replication) from Leader.
    pub fn handle_append_entries(&mut self, req: &AppendEntriesReq) -> Result<AppendEntriesResp> {
        validate_raft_term_jump(self.current_term, req.term, "AppendEntries.term")?;
        validate_raft_term(req.prev_log_term, "AppendEntries.prev_log_term")?;
        for entry in &req.entries {
            validate_raft_term(entry.term, "AppendEntries.entry.term")?;
        }
        if req.term < self.current_term {
            return Ok(AppendEntriesResp {
                term: self.current_term,
                success: false,
                match_index: 0,
            });
        }
        if req.term > self.current_term || self.role != RaftRole::Follower {
            self.step_down(req.term)?;
        }
        self.leader_id = Some(req.leader_id);

        // R2: Strictly validate contiguous entry indices (`prev_log_index + 1 + k`) so malformed
        // RPCs can never panic on underflow or corrupt the log index invariant!
        for (k, entry) in req.entries.iter().enumerate() {
            let expected_idx = req.prev_log_index.saturating_add((k as u64) + 1);
            if entry.index == 0 || entry.index != expected_idx {
                return Err(DbError::InvalidArgument(format!(
                    "malformed AppendEntries: expected entry index {expected_idx}, got {}",
                    entry.index
                )));
            }
        }

        let last_new_index = req.prev_log_index.saturating_add(req.entries.len() as u64);

        // If the entire RPC predates our already-committed snapshot, fast-forward the leader cleanly!
        if last_new_index < self.snapshot_index {
            return Ok(AppendEntriesResp {
                term: self.current_term,
                success: true,
                match_index: self.snapshot_index,
            });
        }

        // Log consistency check at prev_log_index (for indices >= snapshot_index)
        if req.prev_log_index >= self.snapshot_index {
            if req.prev_log_index > 0
                && (req.prev_log_index > self.last_log_index()
                    || self.term_at(req.prev_log_index) != req.prev_log_term)
            {
                return Ok(AppendEntriesResp {
                    term: self.current_term,
                    success: false,
                    match_index: self.last_log_index(),
                });
            }
        } else {
            // req.prev_log_index < snapshot_index <= last_new_index: verify overlapping snapshot entry term
            if let Some(snap_entry) = req.entries.iter().find(|e| e.index == self.snapshot_index)
                && snap_entry.term != self.snapshot_term {
                    return Ok(AppendEntriesResp {
                        term: self.current_term,
                        success: false,
                        match_index: self.snapshot_index,
                    });
                }
        }

        // Strict persist-BEFORE-mutate: compute delta first, fsync to disk FIRST, and ONLY THEN mutate RAM!
        // Ensures a follower NEVER acknowledges entries that failed to reach disk (ENOSPC / EIO).
        let mut conflict_truncate_pos: Option<usize> = None;
        let mut newly_appended: Vec<RaftLogEntry> = Vec::new();
        for entry in &req.entries {
            if entry.index <= self.snapshot_index {
                continue;
            }
            let pos = (entry.index - self.snapshot_index - 1) as usize;
            if let Some(_tpos) = conflict_truncate_pos {
                newly_appended.push(entry.clone());
            } else if pos < self.log.len() {
                if self.log[pos].term != entry.term && entry.index > self.commit_index {
                    conflict_truncate_pos = Some(pos);
                    newly_appended.push(entry.clone());
                }
            } else {
                newly_appended.push(entry.clone());
            }
        }
        if let Some(tpos) = conflict_truncate_pos {
            let mut candidate = self.log[..tpos].to_vec();
            candidate.extend(newly_appended);
            self.persist_log_slice(&candidate)?;
            self.log = candidate;
        } else if !newly_appended.is_empty() {
            self.append_log_entries_durable(&newly_appended)?;
            self.log.extend(newly_appended);
        }

        // Raft Figure 2 §5.3 + R3 monotonicity: advance commit_index monotonically and cap at `last_new_index`!
        if req.leader_commit > self.commit_index {
            let candidate = req.leader_commit.min(last_new_index);
            self.commit_index = self.commit_index.max(candidate);
        }

        Ok(AppendEntriesResp {
            term: self.current_term,
            success: true,
            match_index: last_new_index.max(self.snapshot_index),
        })
    }

    /// Process AppendEntries response from follower and advance quorum `commit_index`.
    pub fn handle_append_response(&mut self, peer_id: u64, resp: &AppendEntriesResp) -> Result<()> {
        validate_raft_term_jump(self.current_term, resp.term, "AppendEntriesResp.term")?;
        if resp.term > self.current_term {
            self.step_down(resp.term)?;
            return Ok(());
        }
        if self.role != RaftRole::Leader || resp.term != self.current_term {
            return Ok(());
        }
        if resp.success {
            let prev = self.match_index.get(&peer_id).copied().unwrap_or(0);
            let new_match = prev.max(resp.match_index);
            let next = new_match.checked_add(1).ok_or_else(|| {
                self.retire_campaign();
                DbError::Storage("Raft match index exhausted".into())
            })?;
            self.match_index.insert(peer_id, new_match);
            self.next_index.insert(peer_id, next);
            self.advance_commit_index();
        } else {
            let cur = *self.next_index.get(&peer_id).unwrap_or(&1);
            let fast_back = resp.match_index.saturating_add(1).min(cur.saturating_sub(1));
            self.next_index.insert(peer_id, fast_back.max(1));
        }
        Ok(())
    }

    /// Drain newly committed entries `(last_applied + 1 ..= commit_index)` ready to apply to state machine.
    pub fn drain_committed(&mut self) -> Vec<RaftLogEntry> {
        let mut out = Vec::new();
        if self.last_applied < self.snapshot_index {
            self.last_applied = self.snapshot_index;
        }
        while self.last_applied < self.commit_index {
            self.last_applied += 1;
            let pos = (self.last_applied - self.snapshot_index - 1) as usize;
            if let Some(e) = self.log.get(pos) {
                out.push(e.clone());
            }
        }
        out
    }

    fn become_leader(&mut self) -> Result<()> {
        let next = self
            .next_log_index()
            .inspect_err(|_| self.retire_campaign())?;
        self.role = RaftRole::Leader;
        self.leader_id = Some(self.node_id);
        for &p in &self.peers {
            self.next_index.insert(p, next);
            self.match_index.insert(p, 0);
        }
        Ok(())
    }

    /// Leader check-quorum step-down: demotes a partitioned leader back to Follower in the same term
    /// (preserving `voted_for`!) so it never serves stale reads or accepts futile proposals.
    pub fn step_down_quorum_lost(&mut self) {
        if self.role == RaftRole::Leader {
            self.retire_campaign();
        }
    }

    /// Observe a strictly higher Raft term from an external fencing barrier or redirect hint.
    /// Steps down to Follower, then persists the new term; returns `true` if advanced. If the
    /// write fails the node stays a Follower in its old term (`TRA-65`).
    pub fn observe_higher_term(&mut self, new_term: u64) -> Result<bool> {
        validate_raft_term(new_term, "observed term")?;
        if new_term > self.current_term {
            self.step_down(new_term)?;
            return Ok(true);
        }
        Ok(false)
    }

    /// Raft Figure 2 §5.1 safety: ONLY clear `voted_for` when advancing to a STRICTLY higher term!
    /// Stepping down from Candidate -> Follower within the SAME term preserves `voted_for` so a
    /// node can NEVER vote twice in the same term! The node retires before the new term is
    /// written, so a failed write never leaves it leading or campaigning (`TRA-65`).
    fn step_down(&mut self, new_term: u64) -> Result<()> {
        validate_raft_term(new_term, "step_down term")?;
        self.retire_campaign();
        if new_term > self.current_term {
            self.persist_meta(new_term, None)?;
        }
        Ok(())
    }

    fn advance_commit_index(&mut self) {
        let mut indices: Vec<u64> = self.match_index.values().copied().collect();
        indices.push(self.last_log_index()); // leader itself
        indices.sort_unstable();
        let quorum_idx = indices[indices.len() - self.quorum()];
        if quorum_idx > self.commit_index && self.term_at(quorum_idx) == self.current_term {
            self.commit_index = quorum_idx;
        }
    }

    /// Persist `term` and `voted_for`, and only then adopt them in memory (`TRA-65`). A failure
    /// before the rename leaves both the file and the in-memory state unchanged. Once the rename
    /// has happened the new state is adopted even if the directory sync then fails, so memory
    /// always matches the visible file.
    fn persist_meta(&mut self, term: u64, voted_for: Option<u64>) -> Result<()> {
        validate_raft_term(term, "persist_meta current_term")?;
        if let Some(dir) = &self.persist_dir {
            let content = format!(
                "term={term}\nvoted_for={}\n",
                voted_for.map(|v| v.to_string()).unwrap_or_default()
            );
            let tmp = dir.join("raft_meta.tmp");
            let dst = dir.join("raft_meta.state");
            {
                let mut f = File::create(&tmp)?;
                f.write_all(content.as_bytes())?;
                f.sync_data()?;
            }
            fs::rename(&tmp, &dst)?;
        }
        self.current_term = term;
        self.voted_for = voted_for;
        if let Some(dir) = &self.persist_dir {
            crate::storage::kernel_io::sync_dir(dir)?;
        }
        Ok(())
    }

    fn encode_log_entry_frame(&self, e: &RaftLogEntry) -> Result<Vec<u8>> {
        let payload: Cow<'_, [u8]> = if let Some(kr) = self.active_key_ring() {
            let aad = raft_log_aad(self.node_id, self.shard_id, e.term, e.index);
            Cow::Owned(kr.encrypt(&aad, &e.command)?)
        } else {
            Cow::Borrowed(&e.command)
        };
        let plen = u32::try_from(payload.len())
            .map_err(|_| DbError::PayloadTooLarge("Raft log entry exceeds u32 length".into()))?;
        let mut rec = Vec::with_capacity(20 + payload.len());
        rec.extend_from_slice(&e.index.to_le_bytes());
        rec.extend_from_slice(&e.term.to_le_bytes());
        rec.extend_from_slice(&plen.to_le_bytes());
        rec.extend_from_slice(&payload);
        let c = crc32c(&rec);
        let mut frame = Vec::with_capacity(8 + rec.len());
        frame.extend_from_slice(&(rec.len() as u32).to_le_bytes());
        frame.extend_from_slice(&c.to_le_bytes());
        frame.extend_from_slice(&rec);
        Ok(frame)
    }

    fn append_log_entry_durable(&self, e: &RaftLogEntry) -> Result<()> {
        self.append_log_entries_durable(std::slice::from_ref(e))
    }

    fn append_log_entries_durable(&self, entries: &[RaftLogEntry]) -> Result<()> {
        let Some(dir) = &self.persist_dir else {
            return Ok(());
        };
        let dst = dir.join("raft_log.bin");
        let existed = dst.exists();
        let mut buf = Vec::new();
        for e in entries {
            buf.extend_from_slice(&self.encode_log_entry_frame(e)?);
        }
        let mut f = OpenOptions::new().create(true).append(true).open(&dst)?;
        let orig_len = f.metadata()?.len();
        if let Err(e) = f.write_all(&buf).and_then(|_| f.sync_data()) {
            let _ = f.set_len(orig_len);
            return Err(e.into());
        }
        if !existed {
            crate::storage::kernel_io::sync_dir(dir)?;
        }
        Ok(())
    }

    fn persist_log_slice(&self, entries: &[RaftLogEntry]) -> Result<()> {
        let Some(dir) = &self.persist_dir else {
            return Ok(());
        };
        let mut buf = Vec::new();
        for e in entries {
            buf.extend_from_slice(&self.encode_log_entry_frame(e)?);
        }
        let tmp = dir.join("raft_log.tmp");
        let dst = dir.join("raft_log.bin");
        {
            let mut f = OpenOptions::new()
                .create(true)
                .truncate(true)
                .write(true)
                .open(&tmp)?;
            f.write_all(&buf)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, &dst)?;
        crate::storage::kernel_io::sync_dir(dir)?;
        Ok(())
    }

    fn persist_snapshot_parts(&self, snap_idx: u64, snap_term: u64, snap_data: &[u8]) -> Result<()> {
        let Some(dir) = &self.persist_dir else {
            return Ok(());
        };
        let (magic, payload): (&[u8; 4], Cow<'_, [u8]>) = if let Some(kr) = self.active_key_ring() {
            let aad = raft_snapshot_aad(self.shard_id, snap_idx, RAFT_SNAP_MANIFEST_CHUNK_IDX);
            (
                RAFT_SNAP_MAGIC_ENC,
                Cow::Owned(kr.encrypt(&aad, snap_data)?),
            )
        } else {
            (RAFT_SNAP_MAGIC_PLAIN, Cow::Borrowed(snap_data))
        };
        let dlen = u32::try_from(payload.len())
            .map_err(|_| DbError::PayloadTooLarge("Raft snapshot exceeds u32 length".into()))?;
        let mut body = Vec::with_capacity(24 + payload.len());
        body.extend_from_slice(magic);
        body.extend_from_slice(&snap_idx.to_le_bytes());
        body.extend_from_slice(&snap_term.to_le_bytes());
        body.extend_from_slice(&dlen.to_le_bytes());
        body.extend_from_slice(&payload);
        let c = crc32c(&body);
        body.extend_from_slice(&c.to_le_bytes());

        let tmp = dir.join("raft_snapshot.tmp");
        let dst = dir.join("raft_snapshot.bin");
        {
            let mut f = File::create(&tmp)?;
            f.write_all(&body)?;
            f.sync_data()?;
        }
        fs::rename(&tmp, &dst)?;
        crate::storage::kernel_io::sync_dir(dir)?;
        Ok(())
    }

    fn load_persisted(&mut self, dir: &Path) -> Result<()> {
        let meta = dir.join("raft_meta.state");
        if meta.exists() {
            let text = fs::read_to_string(&meta)?;
            for line in text.lines() {
                if let Some(t) = line.strip_prefix("term=") {
                    let parsed_term: u64 = t.trim().parse().map_err(|_| {
                        DbError::Corruption(format!("corrupt raft_meta term value: '{t}'"))
                    })?;
                    if parsed_term > MAX_RAFT_TERM {
                        return Err(DbError::Corruption(format!(
                            "persisted raft_meta term {parsed_term} exceeds MAX_RAFT_TERM ({MAX_RAFT_TERM})"
                        )));
                    }
                    self.current_term = parsed_term;
                } else if let Some(v) = line.strip_prefix("voted_for=") {
                    let vt = v.trim();
                    if vt.is_empty() {
                        self.voted_for = None;
                    } else {
                        self.voted_for = Some(vt.parse().map_err(|_| {
                            DbError::Corruption(format!("corrupt raft_meta voted_for: '{vt}'"))
                        })?);
                    }
                }
            }
        }
        let snap_path = dir.join("raft_snapshot.bin");
        if snap_path.exists() {
            let raw = fs::read(&snap_path)?;
            if raw.len() < 28
                || (&raw[0..4] != RAFT_SNAP_MAGIC_PLAIN && &raw[0..4] != RAFT_SNAP_MAGIC_ENC)
            {
                return Err(DbError::Corruption("corrupt raft_snapshot.bin header".into()));
            }
            let payload = &raw[..raw.len() - 4];
            let stored_crc = u32::from_le_bytes(raw[raw.len() - 4..].try_into().unwrap());
            if crc32c(payload) != stored_crc {
                return Err(DbError::Corruption("raft_snapshot.bin CRC32C mismatch".into()));
            }
            let snap_idx = u64::from_le_bytes(payload[4..12].try_into().unwrap());
            let snap_term = u64::from_le_bytes(payload[12..20].try_into().unwrap());
            if snap_term > MAX_RAFT_TERM {
                return Err(DbError::Corruption(format!(
                    "persisted raft_snapshot term {snap_term} exceeds MAX_RAFT_TERM ({MAX_RAFT_TERM})"
                )));
            }
            let dlen = u32::from_le_bytes(payload[20..24].try_into().unwrap()) as usize;
            if 24 + dlen != payload.len() {
                return Err(DbError::Corruption("raft_snapshot.bin length mismatch".into()));
            }
            let stored_data = &payload[24..24 + dlen];
            let is_enc = &raw[0..4] == RAFT_SNAP_MAGIC_ENC || is_aead_envelope(stored_data);
            let plain_data = if is_enc {
                let kr = self.active_key_ring().ok_or_else(|| {
                    DbError::Corruption(
                        "raft_snapshot.bin is AEAD-encrypted but no KMS KeyRing was provided"
                            .into(),
                    )
                })?;
                let aad = raft_snapshot_aad(self.shard_id, snap_idx, RAFT_SNAP_MANIFEST_CHUNK_IDX);
                kr.decrypt(&aad, stored_data)?
            } else if self.active_key_ring().is_some() {
                return Err(DbError::Corruption(
                    "plaintext raft_snapshot.bin rejected while KMS KeyRing is configured".into(),
                ));
            } else {
                stored_data.to_vec()
            };
            self.snapshot_index = snap_idx;
            self.snapshot_term = snap_term;
            self.snapshot_data = plain_data;
            self.commit_index = snap_idx;
            self.last_applied = snap_idx;
        }
        let log_path = dir.join("raft_log.bin");
        if log_path.exists() {
            let data = fs::read(&log_path)?;
            let mut pos = 0usize;
            let mut torn_tail = false;
            let mut snapshot_term_conflict = false;
            let mut stale_snapshot_suffix = false;
            let mut loaded_suffix: Vec<RaftLogEntry> = Vec::new();
            while pos < data.len() {
                if pos + 8 > data.len() {
                    // Partial header at EOF is a torn tail
                    torn_tail = true;
                    break;
                }
                let rlen = u32::from_le_bytes(data[pos..pos + 4].try_into().unwrap()) as usize;
                let expected = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap());
                let frame_end = pos.saturating_add(8).saturating_add(rlen);
                if frame_end > data.len() {
                    // Incomplete trailing frame at EOF is a torn tail
                    torn_tail = true;
                    break;
                }
                let rec = &data[pos + 8..frame_end];
                let crc_ok = crc32c(rec) == expected && rec.len() >= 20;
                if !crc_ok {
                    // Fail CLOSED on mid-log bit-flip corruption, or ANY full-frame corruption when
                    // KMS encryption is enabled or an AEAD envelope is detected!
                    let has_aead_payload = rec.len() >= 20 && is_aead_envelope(&rec[20..]);
                    if frame_end < data.len() || self.active_key_ring().is_some() || has_aead_payload {
                        return Err(DbError::Corruption(format!(
                            "raft log CRC32C corruption at offset {pos} (frame_end={frame_end}, file_len={}); refusing to silently truncate committed entries",
                            data.len()
                        )));
                    }
                    torn_tail = true;
                    break;
                }
                let index = u64::from_le_bytes(rec[0..8].try_into().unwrap());
                let term = u64::from_le_bytes(rec[8..16].try_into().unwrap());
                if term > MAX_RAFT_TERM {
                    return Err(DbError::Corruption(format!(
                        "persisted raft_log entry term {term} exceeds MAX_RAFT_TERM ({MAX_RAFT_TERM})"
                    )));
                }
                let clen = u32::from_le_bytes(rec[16..20].try_into().unwrap()) as usize;
                if 20 + clen > rec.len() {
                    if frame_end < data.len() || self.active_key_ring().is_some() {
                        return Err(DbError::Corruption(format!(
                            "raft log truncated payload at offset {pos}"
                        )));
                    }
                    torn_tail = true;
                    break;
                }
                let raw_cmd = &rec[20..20 + clen];
                let command = if is_aead_envelope(raw_cmd) {
                    let kr = self.active_key_ring().ok_or_else(|| {
                        DbError::Corruption(format!(
                            "raft_log.bin entry index {index} is AEAD-encrypted but no KMS KeyRing was provided"
                        ))
                    })?;
                    let aad = raft_log_aad(self.node_id, self.shard_id, term, index);
                    kr.decrypt(&aad, raw_cmd)?
                } else if self.active_key_ring().is_some() {
                    return Err(DbError::Corruption(format!(
                        "plaintext raft_log.bin entry index {index} rejected while KMS KeyRing is configured"
                    )));
                } else {
                    raw_cmd.to_vec()
                };
                // Crash-atomic compaction / InstallSnapshot recovery:
                // If an entry at `snapshot_index` is present in `raft_log.bin`, its term MUST
                // match `snapshot_term`; otherwise `raft_log.bin` is a pre-crash stale log from
                // before `persist_log_slice` completed after `persist_snapshot_parts`!
                if index <= self.snapshot_index {
                    if self.snapshot_index > 0
                        && index == self.snapshot_index
                        && term != self.snapshot_term
                    {
                        snapshot_term_conflict = true;
                    }
                    pos += 8 + rlen;
                    continue;
                }
                let expected_idx = self.snapshot_index + (loaded_suffix.len() as u64) + 1;
                if self.snapshot_index > 0 {
                    let prev_term = loaded_suffix
                        .last()
                        .map(|e| e.term)
                        .unwrap_or(self.snapshot_term);
                    if snapshot_term_conflict
                        || index != expected_idx
                        || term < self.snapshot_term
                        || term < prev_term
                    {
                        stale_snapshot_suffix = true;
                        break;
                    }
                } else if index != expected_idx {
                    return Err(DbError::Corruption(format!(
                        "raft log index discontinuity: expected {expected_idx}, found {index}"
                    )));
                }
                loaded_suffix.push(RaftLogEntry {
                    index,
                    term,
                    command,
                });
                pos += 8 + rlen;
            }
            if stale_snapshot_suffix || (self.snapshot_index > 0 && snapshot_term_conflict) {
                // Discard pre-crash stale/conflicting suffix and immediately rewrite `raft_log.bin` empty
                // so Raft term monotonicity (`last_log_term >= snapshot_term`) is strictly preserved!
                self.log.clear();
                self.persist_log_slice(&[])?;
            } else {
                self.log = loaded_suffix;
                // R1: Truncate torn tail back to exact last good offset & fsync so subsequent appends
                // are NEVER hidden behind corrupt trailing bytes on the next restart!
                if torn_tail {
                    let f = OpenOptions::new().write(true).open(&log_path)?;
                    f.set_len(pos as u64)?;
                    f.sync_data()?;
                }
            }
        }
        Ok(())
    }
}

/// Deterministic in-memory multi-node Raft consensus group (supports live leader kill & failover!).
pub struct RaftClusterGroup {
    pub nodes: BTreeMap<u64, RaftNode>,
    pub crashed: HashMap<u64, bool>,
}

impl RaftClusterGroup {
    pub fn new(node_ids: &[u64], base_dir: Option<&Path>) -> Result<Self> {
        Self::new_with_keyring(node_ids, base_dir, None)
    }

    pub fn new_with_keyring(
        node_ids: &[u64],
        base_dir: Option<&Path>,
        key_ring: Option<KeyRing>,
    ) -> Result<Self> {
        let mut nodes = BTreeMap::new();
        let mut crashed = HashMap::new();
        for &id in node_ids {
            let peers: Vec<u64> = node_ids.iter().copied().filter(|&p| p != id).collect();
            let dir = base_dir.map(|d| d.join(format!("raft_node_{id}")));
            nodes.insert(
                id,
                RaftNode::open_with_keyring(id, peers, dir, key_ring.clone())?,
            );
            crashed.insert(id, false);
        }
        Ok(Self { nodes, crashed })
    }

    pub fn kill_node(&mut self, id: u64) {
        self.crashed.insert(id, true);
    }

    pub fn revive_node(&mut self, id: u64) {
        self.crashed.insert(id, false);
    }

    /// Run an election initiated by `candidate_id`; returns true if elected leader.
    pub fn elect(&mut self, candidate_id: u64) -> Result<bool> {
        if *self.crashed.get(&candidate_id).unwrap_or(&false) {
            return Ok(false);
        }
        let req = self.nodes.get_mut(&candidate_id).unwrap().start_election()?;
        let peers: Vec<u64> = self.nodes[&candidate_id].peers.clone();
        for p in peers {
            if *self.crashed.get(&p).unwrap_or(&false) {
                continue;
            }
            let resp = self.nodes.get_mut(&p).unwrap().handle_request_vote(&req)?;
            if self
                .nodes
                .get_mut(&candidate_id)
                .unwrap()
                .handle_vote_response(p, &resp)?
            {
                return Ok(true);
            }
        }
        Ok(self.nodes[&candidate_id].role == RaftRole::Leader)
    }

    pub fn leader_id(&self) -> Option<u64> {
        self.nodes
            .values()
            .filter(|n| !*self.crashed.get(&n.node_id).unwrap_or(&false))
            .find(|n| n.role == RaftRole::Leader)
            .map(|n| n.node_id)
    }

    /// Propose a command on the current leader and replicate to a quorum of live followers.
    pub fn propose_and_replicate(&mut self, command: Vec<u8>) -> Result<u64> {
        let lid = self
            .leader_id()
            .ok_or_else(|| DbError::Storage("no active Raft leader".into()))?;
        let idx = self.nodes.get_mut(&lid).unwrap().propose(command)?;
        self.sync_leader_to_followers(lid)?;
        if self.nodes[&lid].commit_index < idx {
            return Err(DbError::Storage(format!(
                "quorum not reached for Raft log index {idx}"
            )));
        }
        Ok(idx)
    }

    pub fn sync_leader_to_followers(&mut self, lid: u64) -> Result<()> {
        let peers: Vec<u64> = self.nodes[&lid].peers.clone();
        for _round in 0..4 {
            for &p in &peers {
                if *self.crashed.get(&p).unwrap_or(&false) {
                    continue;
                }
                if let Some(req) = self.nodes[&lid].build_append_entries(p) {
                    let resp = self.nodes.get_mut(&p).unwrap().handle_append_entries(&req)?;
                    self.nodes
                        .get_mut(&lid)
                        .unwrap()
                        .handle_append_response(p, &resp)?;
                }
            }
        }
        // Final heartbeat round so followers advance their local commit_index
        for &p in &peers {
            if *self.crashed.get(&p).unwrap_or(&false) {
                continue;
            }
            if let Some(req) = self.nodes[&lid].build_append_entries(p) {
                let _ = self.nodes.get_mut(&p).unwrap().handle_append_entries(&req)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_raft_3_node_election_replication_and_leader_failover() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_raft_test_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let mut group = RaftClusterGroup::new(&[1, 2, 3], Some(&dir)).unwrap();
        assert!(group.elect(1).unwrap());
        assert_eq!(group.leader_id(), Some(1));

        // Commit 3 commands across quorum
        assert_eq!(group.propose_and_replicate(b"span_1".to_vec()).unwrap(), 1);
        assert_eq!(group.propose_and_replicate(b"span_2".to_vec()).unwrap(), 2);
        assert_eq!(group.propose_and_replicate(b"span_3".to_vec()).unwrap(), 3);
        assert_eq!(group.nodes[&2].commit_index, 3);
        assert_eq!(group.nodes[&3].commit_index, 3);

        // KILL LEADER 1 mid-flight!
        group.kill_node(1);
        assert_eq!(group.leader_id(), None);

        // Node 2 wins election with node 3's vote (quorum 2/3)
        assert!(group.elect(2).unwrap());
        assert_eq!(group.leader_id(), Some(2));
        assert_eq!(group.propose_and_replicate(b"span_4_after_failover".to_vec()).unwrap(), 4);
        assert_eq!(group.nodes[&3].commit_index, 4);

        // Revive old leader 1 -> catches up cleanly to index 4!
        group.revive_node(1);
        group.sync_leader_to_followers(2).unwrap();
        assert_eq!(group.nodes[&1].role, RaftRole::Follower);
        assert_eq!(group.nodes[&1].commit_index, 4);
        assert_eq!(group.nodes[&1].log[3].command, b"span_4_after_failover");

        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-65: a leader at the last term cannot start another election, and a leader at the last
    /// log index cannot append. Both retire to Follower without moving the term, the vote or
    /// the log.
    #[test]
    fn tra65_exhausted_leader_retires_without_advancing() {
        let mut node = RaftNode::new(1, vec![], None).unwrap();
        node.current_term = MAX_RAFT_TERM;
        node.role = RaftRole::Leader;
        node.leader_id = Some(1);
        node.voted_for = Some(1);
        assert!(node.next_election_term().is_err());
        assert!(node.start_election().is_err());
        assert_eq!(node.role, RaftRole::Follower);
        assert_eq!(node.leader_id, None);
        assert_eq!(node.voted_for, Some(1));
        assert_eq!(node.current_term, MAX_RAFT_TERM);

        // The log has no index left for a write or a new leader's barrier.
        node.current_term = 1;
        node.snapshot_index = MAX_RAFT_LOG_INDEX;
        node.role = RaftRole::Leader;
        node.leader_id = Some(1);
        assert!(node.propose(vec![]).is_err());
        assert_eq!(node.role, RaftRole::Follower);
        assert!(node.log.is_empty());
        assert!(node.next_election_term().is_err());
        assert!(node.start_election().is_err());
        assert_eq!(node.current_term, 1);
        assert_eq!(node.role, RaftRole::Follower);

        // One index below the limit still leaves room for exactly one entry.
        node.snapshot_index = MAX_RAFT_LOG_INDEX - 1;
        assert_eq!(node.next_election_term().unwrap(), 2);
        node.start_election().unwrap();
        assert_eq!(node.role, RaftRole::Leader);
        assert_eq!(node.propose(vec![]).unwrap(), MAX_RAFT_LOG_INDEX);
        assert!(node.propose(vec![]).is_err());
        assert_eq!(node.role, RaftRole::Follower);
        assert_eq!(node.log.len(), 1);
    }

    /// TRA-65: the term and vote move in memory only after `raft_meta.state` is replaced. A
    /// failed write leaves the node a Follower in its old term with its old vote, on disk and in
    /// memory.
    #[test]
    fn tra65_failed_meta_write_keeps_term_and_vote() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_raft_meta_{}",
            crate::model::ids::SpanId::new_random().to_hex()
        ));
        let mut node = RaftNode::new(1, vec![2, 3], Some(dir.clone())).unwrap();
        node.start_election().unwrap();
        assert_eq!(node.role, RaftRole::Candidate);
        let meta = dir.join("raft_meta.state");
        let saved = fs::read(&meta).unwrap();

        // A directory where the staging file goes makes the next write fail before the rename.
        let staging = dir.join("raft_meta.tmp");
        fs::create_dir(&staging).unwrap();
        assert!(node.observe_higher_term(5).is_err());
        assert_eq!(node.role, RaftRole::Follower);
        assert_eq!(node.current_term, 1);
        assert_eq!(node.voted_for, Some(1));
        assert!(node.start_election().is_err());
        assert_eq!(node.role, RaftRole::Follower);
        assert_eq!(node.current_term, 1);
        assert_eq!(node.voted_for, Some(1));
        assert!(node
            .handle_request_vote(&RequestVoteReq {
                term: 4,
                candidate_id: 2,
                last_log_index: 0,
                last_log_term: 0,
            })
            .is_err());
        assert_eq!(node.current_term, 1);
        assert_eq!(node.voted_for, Some(1));
        assert_eq!(fs::read(&meta).unwrap(), saved);

        fs::remove_dir(&staging).unwrap();
        assert!(node.observe_higher_term(5).unwrap());
        assert_eq!((node.current_term, node.voted_for), (5, None));
        drop(node);
        let reopened = RaftNode::new(1, vec![2, 3], Some(dir.clone())).unwrap();
        assert_eq!((reopened.current_term, reopened.voted_for), (5, None));
        drop(reopened);
        let _ = fs::remove_dir_all(&dir);
    }

    /// TRA-65: status metadata above `i64::MAX` is written as a decimal string instead of a
    /// negative integer, and the reader refuses negative, fractional or malformed values.
    #[test]
    fn tra65_health_and_epoch_metadata_are_lossless() {
        for value in [0, 1, i64::MAX as u64, (i64::MAX as u64) + 1, u64::MAX] {
            let mut node = RaftNode::new(value, vec![], None).unwrap();
            node.current_term = value;
            node.commit_index = value;
            let text = node.snapshot().health_json().to_canonical_string();
            let health = crate::codec::json::parse(&text).unwrap();
            for field in ["node_id", "term", "commit_index"] {
                assert_eq!(required_lossless_u64(&health, field).unwrap(), value);
            }
            let reply = crate::cluster::raft_net::ClusterCatalogStateMachine::proposal_json(value)
                .to_canonical_string();
            let reply = crate::codec::json::parse(&reply).unwrap();
            assert_eq!(required_lossless_u64(&reply, "epoch").unwrap(), value);
            assert_eq!(reply.get("ok").and_then(JsonValue::as_bool), Some(true));
        }
        let parse = |s: &str| crate::codec::json::parse(s).unwrap();
        assert_eq!(optional_lossless_u64(&parse("{}"), "epoch").unwrap(), None);
        assert_eq!(
            optional_lossless_u64(&parse(r#"{"epoch":null}"#), "epoch").unwrap(),
            None
        );
        assert_eq!(
            optional_lossless_u64(&parse(r#"{"epoch":"18446744073709551615"}"#), "epoch")
                .unwrap(),
            Some(u64::MAX)
        );
        for bad in [
            r#"{"epoch":-1}"#,
            r#"{"epoch":1.5}"#,
            r#"{"epoch":"x"}"#,
            r#"{"epoch":"18446744073709551616"}"#,
            r#"{"epoch":true}"#,
        ] {
            assert!(optional_lossless_u64(&parse(bad), "epoch").is_err(), "{bad}");
        }
        assert!(required_lossless_u64(&parse("{}"), "epoch").is_err());
    }
}
