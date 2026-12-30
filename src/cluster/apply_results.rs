//! Per-entry apply results check for Multi-Raft shard groups.
//!
//! Every replica of a shard group applies the same committed log entries. While the replicas
//! hold the same state, each entry ends the same way on every replica: it applies, it records
//! the same kind of deterministic error, or a replayed HTTP write answers with a status in the
//! same class (2xx, 4xx). Each replica hashes that outcome per entry, together with the entry's
//! index and term, and keeps a running sum over its most recent entries. A follower reports the
//! sum over a window of indexes in its `AppendEntries` replies, and the leader compares it with
//! its own sum over the same window. A difference means that at least one entry in the window
//! ended differently on the two replicas, so their states may have diverged.
//!
//! The check only observes. A mismatch raises `trajectdb_multi_raft_apply_results_mismatch_total`
//! once per peer, lists the peer in the leader's shard group status until that peer installs a
//! snapshot from the leader that covers the differing entries or another term's leader takes
//! over, and is logged. It neither halts nor repairs a replica.
//!
//! Only an install that replaced the peer's state clears the listing. The peer says so with the
//! optional `SNAPSHOT_INSTALLED_INDEX_REPLY_KEY` in its `InstallSnapshot` reply. A successful
//! reply without that key, as sent for a snapshot the peer already covers or by a peer on a
//! previous release, leaves the peer listed.
//!
//! Only the index, the term and the outcome class are hashed. Error messages and HTTP bodies are
//! left out because they can name node-local details. Row counts and idempotent-replay flags are
//! left out too: hashing a summary of each entry's logical effect, such as its applied row count,
//! is deferred. The counts that idempotent writes report (custom-table rows, DDL that finds its
//! object already present) have not been shown to be equal on every replica for the first
//! entries hashed after a snapshot install, and a false mismatch would ask an operator to
//! resynchronize a healthy replica.
//!
//! An entry that a replica may already have applied once is not hashed, and the window restarts
//! after it. This covers entries already in the log when the replica opened and every entry of
//! an apply pass that is retried. A snapshot install restarts the window at the snapshot index.
//! A reply without a report, for example from a previous release, is not compared, and a
//! previous release ignores the report because replies are read by key.
//!
//! The leader lists every peer whose results differ from its own. When the leader is the replica
//! that diverged, every peer that reports is listed.
//!
//! Coverage is best effort. A report covers at most `MAX_APPLY_RESULTS_REPORT_ENTRIES` entries
//! and is compared only when the leader has hashed every entry in it. Entries applied between two
//! reports beyond that bound are not compared. After a leader restarts, reports from followers
//! that started earlier begin before the leader's first hashed entry, so they are not compared
//! until the reported window starts at or after that entry; entries that leave the window before
//! then are never compared.
//! The same entry outcome class on two replicas does not prove equal state: an `UPDATE` that
//! changes different rows on two replicas applies on both, and so does a write that stores a
//! different number of rows on each.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::codec::json::JsonValue;

/// Version of the per-entry digest scheme carried in every report. Replicas compare reports
/// only when both use the same scheme.
pub const APPLY_RESULTS_SCHEME_VERSION: u64 = 1;

/// Key of the report in an `AppendEntries` reply.
pub const APPLY_RESULTS_REPLY_KEY: &str = "apply_results";

/// Key of the snapshot index in an `InstallSnapshot` reply, sent only by a replica whose state
/// that reply's install replaced. A reply to a snapshot the replica already covered carries no
/// such key, and a previous release neither sends nor reads it.
pub const SNAPSHOT_INSTALLED_INDEX_REPLY_KEY: &str = "installed_index";

/// Number of most recent applied entries whose running sums a replica keeps.
pub const MAX_TRACKED_APPLY_RESULTS: usize = 8192;

/// Largest number of entries one report covers. It is half of `MAX_TRACKED_APPLY_RESULTS`, so a
/// leader can still compare the report of a follower that trails it by up to that many entries.
pub const MAX_APPLY_RESULTS_REPORT_ENTRIES: u64 = (MAX_TRACKED_APPLY_RESULTS / 2) as u64;

static APPLY_RESULTS_MISMATCH_TOTAL: AtomicU64 = AtomicU64::new(0);

/// Process-wide count of detected apply results mismatches, exported as
/// `trajectdb_multi_raft_apply_results_mismatch_total`. It rises once per peer for each
/// detection, not once per report.
pub fn apply_results_mismatch_total() -> u64 {
    APPLY_RESULTS_MISMATCH_TOTAL.load(Ordering::Relaxed)
}

/// Outcome class of one applied entry, as hashed into its digest.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApplyResultClass {
    /// Applied without a recorded error and without an HTTP response.
    Applied,
    /// A deterministic error of this kind was recorded and the entry advanced.
    RecordedError(&'static str),
    /// A replayed HTTP write answered with a status in this hundred (`2` for 2xx, `4` for 4xx).
    HttpStatusClass(u16),
}

impl ApplyResultClass {
    /// Class of a replayed HTTP write that answered with `status`. Statuses are grouped by
    /// hundred, so 200 and 201 fall in the same class.
    pub fn from_http_status(status: u16) -> Self {
        Self::HttpStatusClass(status / 100)
    }

    fn write_tag(self, out: &mut Vec<u8>) {
        match self {
            Self::Applied => out.extend_from_slice(b"applied"),
            Self::RecordedError(kind) => {
                out.extend_from_slice(b"error:");
                out.extend_from_slice(kind.as_bytes());
            }
            Self::HttpStatusClass(class) => {
                out.extend_from_slice(b"http:");
                out.extend_from_slice(class.to_string().as_bytes());
            }
        }
    }
}

/// Digest of one applied entry: the first 8 bytes of SHA-256 over a scheme tag, the index, the
/// term and the outcome class. Every replica and every release with the same scheme version
/// computes the same value for the same inputs.
pub fn entry_result_digest(index: u64, term: u64, class: ApplyResultClass) -> u64 {
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(b"trajectdb-apply-result-v1\0");
    buf.extend_from_slice(&index.to_be_bytes());
    buf.extend_from_slice(&term.to_be_bytes());
    class.write_tag(&mut buf);
    let hash = crate::crypto::blake3::sha256(&buf);
    let mut first = [0u8; 8];
    first.copy_from_slice(&hash[..8]);
    u64::from_be_bytes(first)
}

/// Sum of entry digests over the indexes `from + 1 ..= to`, as reported by a follower.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplyResultsWindow {
    pub from: u64,
    pub to: u64,
    pub digest: u64,
}

fn index_json(v: u64) -> JsonValue {
    i64::try_from(v)
        .map(JsonValue::Int)
        .unwrap_or_else(|_| JsonValue::String(v.to_string()))
}

fn strict_index(v: &JsonValue) -> Option<u64> {
    match v {
        JsonValue::Int(i) if *i >= 0 => Some(*i as u64),
        JsonValue::String(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) => {
            s.parse::<u64>().ok()
        }
        _ => None,
    }
}

impl ApplyResultsWindow {
    pub fn to_json(self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "v".into(),
            JsonValue::Int(APPLY_RESULTS_SCHEME_VERSION as i64),
        );
        m.insert("from".into(), index_json(self.from));
        m.insert("to".into(), index_json(self.to));
        m.insert(
            "digest".into(),
            JsonValue::String(format!("{:016x}", self.digest)),
        );
        JsonValue::Object(m)
    }

    /// Read the report from an `AppendEntries` reply. Returns `None` when the reply has no
    /// report, uses another scheme version, or carries a malformed one, so such a reply is
    /// simply not compared.
    pub fn from_reply_json(reply: &JsonValue) -> Option<Self> {
        let report = reply.get(APPLY_RESULTS_REPLY_KEY)?;
        let version = report.get("v").and_then(strict_index)?;
        if version != APPLY_RESULTS_SCHEME_VERSION {
            return None;
        }
        let from = report.get("from").and_then(strict_index)?;
        let to = report.get("to").and_then(strict_index)?;
        let digest_hex = report.get("digest")?.as_str()?;
        if digest_hex.len() != 16 || !digest_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        let digest = u64::from_str_radix(digest_hex, 16).ok()?;
        if from >= to {
            return None;
        }
        Some(Self { from, to, digest })
    }

    /// Insert this report into an encoded `AppendEntries` reply object.
    pub fn insert_into_reply(&self, reply: &mut JsonValue) {
        if let JsonValue::Object(m) = reply {
            m.insert(APPLY_RESULTS_REPLY_KEY.into(), self.to_json());
        }
    }
}

/// Insert the index of a snapshot whose install replaced this replica's state into an encoded
/// `InstallSnapshot` reply object.
pub fn insert_snapshot_installed_index(reply: &mut JsonValue, index: u64) {
    if let JsonValue::Object(m) = reply {
        m.insert(SNAPSHOT_INSTALLED_INDEX_REPLY_KEY.into(), index_json(index));
    }
}

/// Read the installed snapshot index from an `InstallSnapshot` reply. Returns `None` when the
/// reply has no such key or a malformed value, so the reply never counts as an install.
pub fn snapshot_installed_index_from_reply(reply: &JsonValue) -> Option<u64> {
    reply
        .get(SNAPSHOT_INSTALLED_INDEX_REPLY_KEY)
        .and_then(strict_index)
}

/// A detected difference between the leader's and a follower's results over one window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ApplyResultsMismatch {
    pub peer_id: u64,
    pub from: u64,
    pub to: u64,
    pub local_digest: u64,
    pub peer_digest: u64,
}

/// Running sums of entry digests on one replica, plus the leader's view of its peers.
#[derive(Debug)]
pub struct ApplyResultsState {
    /// Index whose running sum is `cums[0]`. Indexes `base_index + 1 ..= last_index()` are
    /// hashed, without gaps.
    base_index: u64,
    /// `cums[k]` is the wrapping sum of entry digests through index `base_index + k`.
    cums: VecDeque<u64>,
    /// Highest index that an earlier apply pass may already have applied.
    attempted_through: u64,
    /// Highest window end each peer reported with a matching sum.
    verified_through: HashMap<u64, u64>,
    /// First detected mismatch per peer, kept until that peer reports installing a snapshot
    /// that covers it.
    mismatches: BTreeMap<u64, ApplyResultsMismatch>,
    /// Mismatches detected by this replica while leader.
    mismatch_events: u64,
}

impl ApplyResultsState {
    /// Start with no hashed entries. Entries at or below `floor` may already have been applied
    /// by an earlier process, so they are never hashed.
    pub fn new(floor: u64) -> Self {
        let mut cums = VecDeque::with_capacity(64);
        cums.push_back(0);
        Self {
            base_index: floor,
            cums,
            attempted_through: floor,
            verified_through: HashMap::new(),
            mismatches: BTreeMap::new(),
            mismatch_events: 0,
        }
    }

    /// Highest hashed index, or the base index when nothing is hashed yet.
    pub fn last_index(&self) -> u64 {
        self.base_index + (self.cums.len() as u64).saturating_sub(1)
    }

    /// Highest index that a pass of this or an earlier process may already have applied.
    pub fn attempted_through(&self) -> u64 {
        self.attempted_through
    }

    /// Note the start of an apply pass that may apply entries up to `target`. Returns the
    /// highest index an earlier pass may already have applied; pass it to `record`.
    pub fn begin_pass(&mut self, target: u64) -> u64 {
        let previous = self.attempted_through;
        self.attempted_through = previous.max(target);
        previous
    }

    /// Record the outcome of an applied entry. An entry at or below `rerun_through` may have been
    /// applied before, so it is not hashed and the window restarts after it. A gap also restarts
    /// the window.
    pub fn record(&mut self, rerun_through: u64, index: u64, term: u64, class: ApplyResultClass) {
        let next = self.last_index().saturating_add(1);
        if index < next {
            return;
        }
        if index <= rerun_through {
            self.restart_at(index);
            return;
        }
        if index > next {
            self.restart_at(index - 1);
        }
        let digest = entry_result_digest(index, term, class);
        let last = self.cums.back().copied().unwrap_or(0);
        self.cums.push_back(last.wrapping_add(digest));
        while self.cums.len() > MAX_TRACKED_APPLY_RESULTS + 1 {
            self.cums.pop_front();
            self.base_index += 1;
        }
    }

    /// Drop every hashed entry and continue after `index`, for example after a snapshot install.
    pub fn restart_at(&mut self, index: u64) {
        self.base_index = index;
        self.cums.clear();
        self.cums.push_back(0);
        self.attempted_through = self.attempted_through.max(index);
    }

    /// Wrapping sum of entry digests over `from + 1 ..= to`, when all of them are hashed here.
    pub fn sum_over(&self, from: u64, to: u64) -> Option<u64> {
        if from >= to || from < self.base_index || to > self.last_index() {
            return None;
        }
        let start = self.cums.get(usize::try_from(from - self.base_index).ok()?)?;
        let end = self.cums.get(usize::try_from(to - self.base_index).ok()?)?;
        Some(end.wrapping_sub(*start))
    }

    /// The report this replica sends: its most recent hashed entries, at most
    /// `MAX_APPLY_RESULTS_REPORT_ENTRIES` of them.
    pub fn report_window(&self) -> Option<ApplyResultsWindow> {
        let to = self.last_index();
        if to <= self.base_index {
            return None;
        }
        let from = self
            .base_index
            .max(to.saturating_sub(MAX_APPLY_RESULTS_REPORT_ENTRIES));
        Some(ApplyResultsWindow {
            from,
            to,
            digest: self.sum_over(from, to)?,
        })
    }

    /// Compare a peer's report with this replica's own results. Returns the mismatch when it is
    /// newly detected for that peer. A report this replica cannot cover is ignored.
    pub fn compare_peer(
        &mut self,
        peer_id: u64,
        window: &ApplyResultsWindow,
    ) -> Option<ApplyResultsMismatch> {
        let local = self.sum_over(window.from, window.to)?;
        if local == window.digest {
            let verified = self.verified_through.entry(peer_id).or_insert(0);
            *verified = (*verified).max(window.to);
            return None;
        }
        if self.mismatches.contains_key(&peer_id) {
            return None;
        }
        let mismatch = ApplyResultsMismatch {
            peer_id,
            from: window.from,
            to: window.to,
            local_digest: local,
            peer_digest: window.digest,
        };
        self.mismatches.insert(peer_id, mismatch);
        self.mismatch_events = self.mismatch_events.saturating_add(1);
        APPLY_RESULTS_MISMATCH_TOTAL.fetch_add(1, Ordering::Relaxed);
        Some(mismatch)
    }

    /// After a peer reported a successful install of this replica's snapshot at
    /// `snapshot_index`, forget its mismatch when the snapshot covers every entry of the window
    /// that differed: the peer then holds this replica's state again.
    pub fn clear_peer_after_snapshot(&mut self, peer_id: u64, snapshot_index: u64) {
        if self
            .mismatches
            .get(&peer_id)
            .is_some_and(|m| m.to <= snapshot_index)
        {
            self.mismatches.remove(&peer_id);
        }
    }

    /// Forget what is known about every peer, when this replica becomes leader. A list kept from
    /// an earlier term could name a peer that another leader has since repaired.
    pub fn clear_all_peers(&mut self) {
        self.mismatches.clear();
        self.verified_through.clear();
    }

    /// Peers with a detected mismatch, in ascending order.
    pub fn mismatched_peers(&self) -> Vec<u64> {
        self.mismatches.keys().copied().collect()
    }

    /// Highest window end the peer reported with a matching sum.
    pub fn verified_through(&self, peer_id: u64) -> Option<u64> {
        self.verified_through.get(&peer_id).copied()
    }

    /// Mismatches detected by this replica.
    pub fn mismatch_events(&self) -> u64 {
        self.mismatch_events
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply_all(
        state: &mut ApplyResultsState,
        rerun_through: u64,
        items: &[(u64, u64, ApplyResultClass)],
    ) {
        for &(index, term, class) in items {
            state.record(rerun_through, index, term, class);
        }
    }

    #[test]
    fn digest_covers_index_term_and_class_only() {
        let a = entry_result_digest(7, 2, ApplyResultClass::Applied);
        assert_eq!(a, entry_result_digest(7, 2, ApplyResultClass::Applied));
        assert_ne!(a, entry_result_digest(8, 2, ApplyResultClass::Applied));
        assert_ne!(a, entry_result_digest(7, 3, ApplyResultClass::Applied));
        assert_ne!(
            a,
            entry_result_digest(7, 2, ApplyResultClass::RecordedError("query_exec"))
        );
        assert_ne!(
            entry_result_digest(7, 2, ApplyResultClass::RecordedError("query_exec")),
            entry_result_digest(7, 2, ApplyResultClass::RecordedError("not_found"))
        );
        // A write that stored its rows and one that was answered 4xx must differ.
        assert_ne!(
            entry_result_digest(7, 2, ApplyResultClass::from_http_status(200)),
            entry_result_digest(7, 2, ApplyResultClass::from_http_status(400))
        );
        // Statuses in the same hundred are one class.
        assert_eq!(
            entry_result_digest(7, 2, ApplyResultClass::from_http_status(200)),
            entry_result_digest(7, 2, ApplyResultClass::from_http_status(201))
        );
        assert_eq!(
            ApplyResultClass::from_http_status(404),
            ApplyResultClass::from_http_status(400)
        );
    }

    #[test]
    fn digest_input_layout_is_pinned() {
        // The digest is compared across releases with the same scheme version, so the bytes it
        // hashes for fixed inputs, and the way the digest is cut from the hash, must never
        // change. Every input below is written out literally, one per outcome class tag.
        // SHA-256 itself is pinned by the known-answer tests in `crate::crypto::blake3`.
        let mut prefix = b"trajectdb-apply-result-v1\0".to_vec();
        prefix.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 5]); // index 5, big-endian
        prefix.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]); // term 1, big-endian
        let first_eight_bytes = |tag: &[u8]| -> u64 {
            let mut buf = prefix.clone();
            buf.extend_from_slice(tag);
            let hash = crate::crypto::blake3::sha256(&buf);
            let mut first = [0u8; 8];
            first.copy_from_slice(&hash[..8]);
            u64::from_be_bytes(first)
        };
        assert_eq!(
            entry_result_digest(5, 1, ApplyResultClass::Applied),
            first_eight_bytes(b"applied")
        );
        assert_eq!(
            entry_result_digest(5, 1, ApplyResultClass::RecordedError("query_parse")),
            first_eight_bytes(b"error:query_parse")
        );
        assert_eq!(
            entry_result_digest(5, 1, ApplyResultClass::from_http_status(201)),
            first_eight_bytes(b"http:2")
        );
        assert_eq!(
            entry_result_digest(5, 1, ApplyResultClass::from_http_status(404)),
            first_eight_bytes(b"http:4")
        );
    }

    #[test]
    fn snapshot_installed_index_is_an_optional_reply_key() {
        let mut reply = crate::codec::json::parse(r#"{"term":3,"success":true}"#).unwrap();
        // A reply without the key, as for a snapshot the replica already covered or from a
        // previous release, never counts as an install.
        assert_eq!(snapshot_installed_index_from_reply(&reply), None);
        insert_snapshot_installed_index(&mut reply, 42);
        let parsed = crate::codec::json::parse(&reply.to_canonical_string()).unwrap();
        assert_eq!(snapshot_installed_index_from_reply(&parsed), Some(42));
        for bad in [
            r#"{"installed_index":-1}"#,
            r#"{"installed_index":"x"}"#,
            r#"{"installed_index":true}"#,
            r#"{"installed_index":null}"#,
        ] {
            let parsed = crate::codec::json::parse(bad).unwrap();
            assert_eq!(snapshot_installed_index_from_reply(&parsed), None, "{bad}");
        }
    }

    #[test]
    fn equal_outcomes_give_equal_reports_and_the_leader_verifies_them() {
        let items = [
            (1, 1, ApplyResultClass::Applied),
            (2, 1, ApplyResultClass::RecordedError("query_parse")),
            (3, 1, ApplyResultClass::from_http_status(201)),
            (4, 2, ApplyResultClass::Applied),
        ];
        let mut leader = ApplyResultsState::new(0);
        let mut follower = ApplyResultsState::new(0);
        apply_all(&mut leader, 0, &items);
        apply_all(&mut follower, 0, &items);
        let window = follower.report_window().unwrap();
        assert_eq!(window.from, 0);
        assert_eq!(window.to, 4);
        assert_eq!(leader.report_window(), Some(window));
        assert_eq!(leader.compare_peer(2, &window), None);
        assert_eq!(leader.verified_through(2), Some(4));
        assert!(leader.mismatched_peers().is_empty());
        assert_eq!(leader.mismatch_events(), 0);
    }

    #[test]
    fn a_different_outcome_is_detected_once_and_cleared_by_a_snapshot() {
        let before = apply_results_mismatch_total();
        let mut leader = ApplyResultsState::new(0);
        let mut follower = ApplyResultsState::new(0);
        apply_all(
            &mut leader,
            0,
            &[
                (1, 1, ApplyResultClass::Applied),
                (2, 1, ApplyResultClass::from_http_status(200)),
                (3, 1, ApplyResultClass::Applied),
            ],
        );
        // The follower answered the replayed write at index 2 with 400: it stored no rows.
        apply_all(
            &mut follower,
            0,
            &[
                (1, 1, ApplyResultClass::Applied),
                (2, 1, ApplyResultClass::from_http_status(400)),
                (3, 1, ApplyResultClass::Applied),
            ],
        );
        let window = follower.report_window().unwrap();
        let mismatch = leader.compare_peer(2, &window).expect("mismatch detected");
        assert_eq!(mismatch.peer_id, 2);
        assert_eq!((mismatch.from, mismatch.to), (0, 3));
        assert_ne!(mismatch.local_digest, mismatch.peer_digest);
        assert_eq!(leader.mismatched_peers(), vec![2]);
        assert!(apply_results_mismatch_total() > before);

        // Later reports that still cover the entry are not counted again.
        follower.record(0, 4, 1, ApplyResultClass::Applied);
        leader.record(0, 4, 1, ApplyResultClass::Applied);
        assert_eq!(leader.compare_peer(2, &follower.report_window().unwrap()), None);
        assert_eq!(leader.mismatch_events(), 1);
        assert_eq!(leader.mismatched_peers(), vec![2]);

        // A report over entries after the divergence matches, but the peer stays listed.
        let after = ApplyResultsWindow {
            from: 3,
            to: 4,
            digest: follower.sum_over(3, 4).unwrap(),
        };
        assert_eq!(leader.compare_peer(2, &after), None);
        assert_eq!(leader.verified_through(2), Some(4));
        assert_eq!(leader.mismatched_peers(), vec![2]);

        // A snapshot that stops before the differing window leaves the peer listed.
        leader.clear_peer_after_snapshot(2, 2);
        assert_eq!(leader.mismatched_peers(), vec![2]);
        // A snapshot that covers the window clears it.
        leader.clear_peer_after_snapshot(2, 3);
        assert!(leader.mismatched_peers().is_empty());

        // A replica that becomes leader again starts without any listed or verified peer.
        assert!(leader.compare_peer(3, &window).is_some());
        assert_eq!(leader.mismatched_peers(), vec![3]);
        leader.clear_all_peers();
        assert!(leader.mismatched_peers().is_empty());
        assert_eq!(leader.verified_through(2), None);
    }

    #[test]
    fn entries_that_may_be_applied_twice_are_not_hashed() {
        // Opened with entries up to index 5 already in the log: none of them is hashed.
        let mut state = ApplyResultsState::new(5);
        let rerun = state.begin_pass(7);
        assert_eq!(rerun, 5);
        for index in 1..=5 {
            state.record(rerun, index, 1, ApplyResultClass::Applied);
        }
        assert_eq!(state.report_window(), None);
        state.record(rerun, 6, 1, ApplyResultClass::Applied);
        state.record(rerun, 7, 1, ApplyResultClass::Applied);
        let window = state.report_window().unwrap();
        assert_eq!((window.from, window.to), (5, 7));

        // A pass up to index 10 that stopped at index 9 is retried: indexes 8..=10 were all part
        // of the first pass, so the retry hashes none of them.
        let first = state.begin_pass(10);
        assert_eq!(first, 7);
        state.record(first, 8, 1, ApplyResultClass::Applied);
        let retry = state.begin_pass(10);
        assert_eq!(retry, 10);
        state.record(retry, 9, 1, ApplyResultClass::RecordedError("query_exec"));
        state.record(retry, 10, 1, ApplyResultClass::Applied);
        assert_eq!(state.report_window(), None);
        let next = state.begin_pass(11);
        state.record(next, 11, 1, ApplyResultClass::Applied);
        let window = state.report_window().unwrap();
        assert_eq!((window.from, window.to), (10, 11));
    }

    #[test]
    fn a_report_the_leader_cannot_cover_is_not_compared() {
        let mut leader = ApplyResultsState::new(10);
        for index in 11..=20 {
            leader.record(0, index, 1, ApplyResultClass::Applied);
        }
        // Starts before the leader's first hashed entry.
        let early = ApplyResultsWindow { from: 5, to: 15, digest: 0 };
        assert_eq!(leader.compare_peer(2, &early), None);
        // Ends after the leader's last applied entry.
        let ahead = ApplyResultsWindow { from: 12, to: 25, digest: 0 };
        assert_eq!(leader.compare_peer(2, &ahead), None);
        assert!(leader.mismatched_peers().is_empty());
        assert_eq!(leader.verified_through(2), None);
    }

    #[test]
    fn a_gap_or_snapshot_restarts_the_window() {
        let mut state = ApplyResultsState::new(0);
        state.record(0, 1, 1, ApplyResultClass::Applied);
        state.record(0, 2, 1, ApplyResultClass::Applied);
        state.record(0, 5, 1, ApplyResultClass::Applied);
        let window = state.report_window().unwrap();
        assert_eq!((window.from, window.to), (4, 5));
        assert_eq!(window.digest, entry_result_digest(5, 1, ApplyResultClass::Applied));

        state.restart_at(40);
        assert_eq!(state.report_window(), None);
        // Entries at or below the snapshot index are not hashed again.
        assert_eq!(state.begin_pass(41), 40);
        state.record(40, 41, 2, ApplyResultClass::Applied);
        let window = state.report_window().unwrap();
        assert_eq!((window.from, window.to), (40, 41));
    }

    #[test]
    fn tracking_and_reports_stay_bounded() {
        let mut leader = ApplyResultsState::new(0);
        let mut follower = ApplyResultsState::new(0);
        let total = MAX_TRACKED_APPLY_RESULTS as u64 + 500;
        for index in 1..=total {
            leader.record(0, index, 1, ApplyResultClass::Applied);
            follower.record(0, index, 1, ApplyResultClass::Applied);
        }
        assert_eq!(leader.cums.len(), MAX_TRACKED_APPLY_RESULTS + 1);
        assert_eq!(leader.last_index(), total);
        let window = follower.report_window().unwrap();
        assert_eq!(window.to, total);
        assert_eq!(window.to - window.from, MAX_APPLY_RESULTS_REPORT_ENTRIES);
        assert_eq!(leader.compare_peer(2, &window), None);
        assert_eq!(leader.verified_through(2), Some(total));
    }

    #[test]
    fn report_json_round_trips_and_bad_reports_are_ignored() {
        let window = ApplyResultsWindow {
            from: 3,
            to: 9,
            digest: 0xfedc_ba98_7654_3210,
        };
        let mut reply = JsonValue::Object(BTreeMap::new());
        window.insert_into_reply(&mut reply);
        let text = reply.to_canonical_string();
        let parsed = crate::codec::json::parse(&text).unwrap();
        assert_eq!(ApplyResultsWindow::from_reply_json(&parsed), Some(window));

        // A reply from a release without the check carries no report.
        let old = crate::codec::json::parse(r#"{"term":1,"success":true,"match_index":4}"#).unwrap();
        assert_eq!(ApplyResultsWindow::from_reply_json(&old), None);

        for bad in [
            r#"{"apply_results":{"v":2,"from":3,"to":9,"digest":"fedcba9876543210"}}"#,
            r#"{"apply_results":{"v":1,"from":9,"to":3,"digest":"fedcba9876543210"}}"#,
            r#"{"apply_results":{"v":1,"from":-1,"to":3,"digest":"fedcba9876543210"}}"#,
            r#"{"apply_results":{"v":1,"from":3,"to":9,"digest":"+edcba9876543210"}}"#,
            r#"{"apply_results":{"v":1,"from":3,"to":9,"digest":"fedcba987654321"}}"#,
            r#"{"apply_results":{"v":1,"from":3,"to":9}}"#,
            r#"{"apply_results":"fedcba9876543210"}"#,
        ] {
            let parsed = crate::codec::json::parse(bad).unwrap();
            assert_eq!(
                ApplyResultsWindow::from_reply_json(&parsed),
                None,
                "report must be ignored: {bad}"
            );
        }
    }
}
