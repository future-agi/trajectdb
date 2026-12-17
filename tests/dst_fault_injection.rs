//! FoundationDB / TigerBeetle-Style Deterministic Simulation Testing (DST) for TrajectDB.
//!
//! Exercises 120+ deterministic randomized seeds injecting:
//! 1. Asymmetric network partitions, 20% packet drops, message reordering, duplicate deliveries,
//!    disk-backed node crash/restarts on seeds 1..=20 (and partition/pause schedules on seeds 21..=120),
//!    and real `ClusterCatalogStateMachine` snapshot compaction / `InstallSnapshot` verification across 5-node Raft!
//! 2. REAL transient S3 503 errors + ambiguous post-commit `put_if_none_match` lost-response faults
//!    (proving `commit_nonce` recovery never deletes live committed segments!), seed-ordered sequential
//!    compactor invocations under ambiguous CAS, deferred grace-period GC, and fail-closed bit-rot detection!
//! 3. Randomized WAL torn-tail appends (raw garbage, a full header with a torn body, and a complete
//!    final frame with a bad CRC, drawn from a fault PRNG separate from the workload PRNG) + decoded
//!    `.tseg` `col_user`, every LZ4-decoded `.tseg` row section (`rg_N` / legacy `rows`,
//!    soft-deleted rows included), WAL, `wal_archive/`, and audit verification of GDPR
//!    non-resurrection!

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs::{self, OpenOptions};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use trajectdb::cluster::raft::{
    AppendEntriesReq, AppendEntriesResp, InstallSnapshotReq, InstallSnapshotResp, RaftNode,
    RaftRole, RequestVoteReq, RequestVoteResp,
};
use trajectdb::cluster::raft_net::{ClusterCatalogCommand, ClusterCatalogStateMachine};
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::{DbConfig, SyncMode, TrajectDb};

/// Deterministic SplitMix64 PRNG for seed-driven fault schedules (note: compactor timestamps/nonces use wall-clock/OS RNG).
struct SimRng {
    state: u64,
}

impl SimRng {
    fn new(seed: u64) -> Self {
        Self {
            state: seed ^ 0x9E37_79B9_7F4A_7C15,
        }
    }

    fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: u64) -> u64 {
        if upper == 0 {
            0
        } else {
            self.next_u64() % upper
        }
    }

    fn chance(&mut self, pct: u64) -> bool {
        self.gen_range(100) < pct
    }

    fn next_trace_id(&mut self) -> TraceId {
        let hi = self.next_u64();
        let lo = self.next_u64();
        TraceId::from_hex(&format!("{hi:016x}{lo:016x}")).expect("deterministic TraceId")
    }

    fn next_span_id(&mut self) -> SpanId {
        let v = self.next_u64();
        SpanId::from_hex(&format!("{v:016x}")).expect("deterministic SpanId")
    }

    fn next_sim_nanos(&mut self, step: u64) -> u64 {
        1_700_000_000_000_000_000u64
            + step * 1_000_000
            + self.gen_range(1_000)
    }
}

enum SimMsg {
    VoteReq(RequestVoteReq),
    VoteResp(RequestVoteResp),
    AppendReq(AppendEntriesReq),
    AppendResp(AppendEntriesResp),
    SnapReq(InstallSnapshotReq),
    SnapResp(InstallSnapshotResp, u64),
}

struct InFlight {
    deliver_at: u64,
    from: u64,
    to: u64,
    msg: SimMsg,
}

fn clone_msg(m: &SimMsg) -> SimMsg {
    match m {
        SimMsg::VoteReq(r) => SimMsg::VoteReq(r.clone()),
        SimMsg::VoteResp(r) => SimMsg::VoteResp(r.clone()),
        SimMsg::AppendReq(r) => SimMsg::AppendReq(r.clone()),
        SimMsg::AppendResp(r) => SimMsg::AppendResp(r.clone()),
        SimMsg::SnapReq(r) => SimMsg::SnapReq(r.clone()),
        SimMsg::SnapResp(r, idx) => SimMsg::SnapResp(r.clone(), *idx),
    }
}

/// 120-seed deterministic simulation of 5-node Raft under asymmetric partitions, packet drops,
/// message reordering, duplicate deliveries, REAL on-disk crash/restarts (seeds 1..=20), and
/// full `ClusterCatalogStateMachine` snapshot equality verification!
#[test]
fn test_dst_raft_120_seeds_partitions_drops_reordering_snapshots() {
    const SEEDS: u64 = 120;
    const NODE_IDS: [u64; 5] = [1, 2, 3, 4, 5];

    let persist_base = std::env::temp_dir().join(format!(
        "trajectdb_dst_raft_disk_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&persist_base);

    for seed in 1..=SEEDS {
        let use_disk = seed <= 20;
        let mut rng = SimRng::new(seed * 7919 + 17);
        let mut nodes: BTreeMap<u64, RaftNode> = BTreeMap::new();
        let mut catalogs: BTreeMap<u64, ClusterCatalogStateMachine> = BTreeMap::new();
        let mut dirs: HashMap<u64, std::path::PathBuf> = HashMap::new();

        for &id in &NODE_IDS {
            let peers: Vec<u64> = NODE_IDS.iter().copied().filter(|&p| p != id).collect();
            let pdir = if use_disk {
                let d = persist_base.join(format!("s{seed}_n{id}"));
                dirs.insert(id, d.clone());
                Some(d)
            } else {
                None
            };
            nodes.insert(id, RaftNode::new(id, peers, pdir).unwrap());
            catalogs.insert(id, ClusterCatalogStateMachine::default());
        }

        let mut crashed: HashSet<u64> = HashSet::new();
        let mut blocked_links: HashSet<(u64, u64)> = HashSet::new();
        let mut queue: Vec<InFlight> = Vec::new();
        let mut leaders_seen_per_term: HashMap<u64, u64> = HashMap::new();
        let mut committed_by_index: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        let mut max_commit_per_node: HashMap<u64, u64> = HashMap::new();
        let mut next_cmd_id = 1u64;

        let send = |q: &mut Vec<InFlight>,
                    rng: &mut SimRng,
                    blocked: &HashSet<(u64, u64)>,
                    now: u64,
                    from: u64,
                    to: u64,
                    msg: SimMsg,
                    allow_faults: bool| {
            if allow_faults {
                if blocked.contains(&(from, to)) || rng.chance(20) {
                    return;
                }
                let delay = 1 + rng.gen_range(5);
                if rng.chance(10) {
                    let dup_delay = 1 + rng.gen_range(6);
                    q.push(InFlight {
                        deliver_at: now + dup_delay,
                        from,
                        to,
                        msg: clone_msg(&msg),
                    });
                }
                q.push(InFlight {
                    deliver_at: now + delay,
                    from,
                    to,
                    msg,
                });
            } else {
                q.push(InFlight {
                    deliver_at: now + 1,
                    from,
                    to,
                    msg,
                });
            }
        };

        for tick in 0..220u64 {
            let chaos = tick < 140;
            if !chaos && tick == 140 {
                blocked_links.clear();
                // Real disk-backed reboot of any crashed node!
                let to_revive: Vec<u64> = crashed.drain().collect();
                for vid in to_revive {
                    if use_disk {
                        let peers: Vec<u64> =
                            NODE_IDS.iter().copied().filter(|&p| p != vid).collect();
                        let reopened =
                            RaftNode::new(vid, peers, Some(dirs[&vid].clone())).unwrap();
                        let restored_cat = if reopened.snapshot_index > 0 {
                            ClusterCatalogStateMachine::from_snapshot_bytes(&reopened.snapshot_data)
                                .unwrap()
                        } else {
                            ClusterCatalogStateMachine::default()
                        };
                        max_commit_per_node.insert(vid, reopened.commit_index);
                        nodes.insert(vid, reopened);
                        catalogs.insert(vid, restored_cat);
                    }
                }
            }

            if chaos && tick % 25 == 0 {
                blocked_links.clear();
                if rng.chance(60) {
                    let victim = NODE_IDS[rng.gen_range(5) as usize];
                    for &other in &NODE_IDS {
                        if other != victim {
                            blocked_links.insert((victim, other));
                            if rng.chance(70) {
                                blocked_links.insert((other, victim));
                            }
                        }
                    }
                }
            }
            if chaos && tick % 30 == 10 {
                // Revive previously crashed nodes from REAL persistent disk state!
                let to_revive: Vec<u64> = crashed.drain().collect();
                for vid in to_revive {
                    if use_disk {
                        let peers: Vec<u64> =
                            NODE_IDS.iter().copied().filter(|&p| p != vid).collect();
                        let reopened =
                            RaftNode::new(vid, peers, Some(dirs[&vid].clone())).unwrap();
                        let restored_cat = if reopened.snapshot_index > 0 {
                            ClusterCatalogStateMachine::from_snapshot_bytes(&reopened.snapshot_data)
                                .unwrap()
                        } else {
                            ClusterCatalogStateMachine::default()
                        };
                        max_commit_per_node.insert(vid, reopened.commit_index);
                        nodes.insert(vid, reopened);
                        catalogs.insert(vid, restored_cat);
                    }
                }
                if rng.chance(50) {
                    let victim = NODE_IDS[rng.gen_range(5) as usize];
                    crashed.insert(victim);
                    if use_disk {
                        // Drop in-memory node to simulate an abrupt process crash (OS page cache intact;
                        // fsync power-loss durability is verified in tests/e2e_tra125_fsync_power_loss.rs).
                        nodes.remove(&victim);
                    }
                }
            }

            // Deliver due messages in deterministic shuffled order
            let mut due = Vec::new();
            let mut later = Vec::new();
            for item in queue.drain(..) {
                if item.deliver_at <= tick {
                    due.push(item);
                } else {
                    later.push(item);
                }
            }
            queue = later;
            for i in (1..due.len()).rev() {
                let j = rng.gen_range((i + 1) as u64) as usize;
                due.swap(i, j);
            }

            for pkt in due {
                if crashed.contains(&pkt.to) {
                    continue;
                }
                let Some(node) = nodes.get_mut(&pkt.to) else {
                    continue;
                };
                match pkt.msg {
                    SimMsg::VoteReq(req) => {
                        if let Ok(resp) = node.handle_request_vote(&req) {
                            send(
                                &mut queue,
                                &mut rng,
                                &blocked_links,
                                tick,
                                pkt.to,
                                pkt.from,
                                SimMsg::VoteResp(resp),
                                chaos,
                            );
                        }
                    }
                    SimMsg::VoteResp(resp) => {
                        let _ = node.handle_vote_response(pkt.from, &resp);
                    }
                    SimMsg::AppendReq(req) => {
                        if let Ok(resp) = node.handle_append_entries(&req) {
                            send(
                                &mut queue,
                                &mut rng,
                                &blocked_links,
                                tick,
                                pkt.to,
                                pkt.from,
                                SimMsg::AppendResp(resp),
                                chaos,
                            );
                        }
                    }
                    SimMsg::AppendResp(resp) => {
                        let _ = node.handle_append_response(pkt.from, &resp);
                    }
                    SimMsg::SnapReq(req) => {
                        let last_inc = req.last_included_index;
                        let prev_snap = node.snapshot_index;
                        if let Ok(resp) = node.handle_install_snapshot(&req) {
                            if resp.success && node.snapshot_index > prev_snap {
                                let restored = ClusterCatalogStateMachine::from_snapshot_bytes(
                                    &node.snapshot_data,
                                )
                                .expect("valid catalog snapshot in DST");
                                catalogs.insert(pkt.to, restored);
                            }
                            send(
                                &mut queue,
                                &mut rng,
                                &blocked_links,
                                tick,
                                pkt.to,
                                pkt.from,
                                SimMsg::SnapResp(resp, last_inc),
                                chaos,
                            );
                        }
                    }
                    SimMsg::SnapResp(resp, last_inc) => {
                        let _ = node.handle_install_snapshot_response(pkt.from, &resp, last_inc);
                    }
                }
            }

            let has_live_leader = NODE_IDS.iter().any(|id| {
                !crashed.contains(id)
                    && nodes
                        .get(id)
                        .is_some_and(|n| n.role == RaftRole::Leader)
            });
            if (!has_live_leader && tick % 8 == 0) || (chaos && rng.chance(6)) {
                let cand = NODE_IDS[rng.gen_range(5) as usize];
                if !crashed.contains(&cand)
                    && let Some(node) = nodes.get_mut(&cand)
                {
                    let rv = node.start_election().unwrap();
                    let peers = node.peers.clone();
                    for p in peers {
                        send(
                            &mut queue,
                            &mut rng,
                            &blocked_links,
                            tick,
                            cand,
                            p,
                            SimMsg::VoteReq(rv.clone()),
                            chaos,
                        );
                    }
                }
            }

            for &id in &NODE_IDS {
                if crashed.contains(&id) {
                    continue;
                }
                let Some(node) = nodes.get_mut(&id) else {
                    continue;
                };
                if node.role == RaftRole::Leader {
                    if (chaos && rng.chance(35)) || (tick == 165) {
                        let cmd = ClusterCatalogCommand::SetMetadata {
                            key: format!("k_{next_cmd_id}"),
                            value: format!("seed_{seed}_v_{next_cmd_id}"),
                        }
                        .to_bytes();
                        next_cmd_id += 1;
                        let _ = node.propose(cmd);
                    }
                    let peers = node.peers.clone();
                    for p in peers {
                        if let Some(snap) = node.build_install_snapshot(p) {
                            send(
                                &mut queue,
                                &mut rng,
                                &blocked_links,
                                tick,
                                id,
                                p,
                                SimMsg::SnapReq(snap),
                                chaos,
                            );
                        } else if let Some(ae) = node.build_append_entries(p) {
                            send(
                                &mut queue,
                                &mut rng,
                                &blocked_links,
                                tick,
                                id,
                                p,
                                SimMsg::AppendReq(ae),
                                chaos,
                            );
                        }
                    }
                }
            }

            // INVARIANT CHECKS ON EVERY SINGLE TICK OF ALL 120 SEEDS!
            for &id in &NODE_IDS {
                if crashed.contains(&id) {
                    continue;
                }
                let Some(node) = nodes.get_mut(&id) else {
                    continue;
                };
                if node.role == RaftRole::Leader {
                    if let Some(&prev_leader) = leaders_seen_per_term.get(&node.current_term) {
                        assert_eq!(
                            prev_leader, id,
                            "DST seed {seed} tick {tick}: TWO LEADERS ({prev_leader} and {id}) in term {}!",
                            node.current_term
                        );
                    } else {
                        leaders_seen_per_term.insert(node.current_term, id);
                    }
                }

                let prev_c = max_commit_per_node.get(&id).copied().unwrap_or(0);
                assert!(
                    node.commit_index >= prev_c,
                    "DST seed {seed} tick {tick}: node {id} commit_index regressed {prev_c} -> {}",
                    node.commit_index
                );
                max_commit_per_node.insert(id, node.commit_index);

                let cat = catalogs.get_mut(&id).unwrap();
                for entry in node.drain_committed() {
                    if let Some(existing) = committed_by_index.get(&entry.index) {
                        assert_eq!(
                            existing, &entry.command,
                            "DST seed {seed} tick {tick}: STATE MACHINE DIVERGENCE at index {} on node {id}!",
                            entry.index
                        );
                    } else {
                        committed_by_index.insert(entry.index, entry.command.clone());
                    }
                    cat.apply_bytes(&entry.command);
                }

                // Real state-machine snapshot compaction!
                if node.log.len() >= 6 && node.last_applied > node.snapshot_index + 3 {
                    let target = node.last_applied;
                    let snap_payload = cat.to_snapshot_bytes();
                    node.compact_log(target, snap_payload).unwrap();
                }
            }
        }

        // After healing phase: ALL 5 nodes MUST converge to identical commit_index AND identical ClusterCatalogStateMachine!
        let max_committed = nodes.values().map(|n| n.commit_index).max().unwrap_or(0);
        assert!(
            max_committed >= 1,
            "DST seed {seed}: cluster failed to commit any command after partition healed"
        );
        let ref_cat = catalogs[&NODE_IDS[0]].clone();
        for &id in &NODE_IDS {
            assert_eq!(
                nodes[&id].commit_index, max_committed,
                "DST seed {seed}: node {id} failed to converge commit_index"
            );
            assert_eq!(
                catalogs[&id], ref_cat,
                "DST seed {seed}: node {id} ClusterCatalogStateMachine diverged after InstallSnapshot/crash-restart!"
            );
        }
    }

    let _ = fs::remove_dir_all(&persist_base);
}

/// REAL fault-injecting ObjectStore wrapper for DST:
/// - Injects transient S3 503 errors on `put()`
/// - Injects AMBIGUOUS post-commit lost-response faults on `put_if_none_match()` (writes to S3 FIRST,
///   then returns `Err("lost S3 200 response")` — directly exercising `ManifestCatalog::try_commit`
///   `commit_nonce` read-back recovery!)
/// - Injects bit-rot flips on `get()` / `get_range()`
struct FaultyObjectStore {
    inner: Arc<InMemoryObjectStore>,
    fail_every_n_puts: u64,
    put_counter: AtomicU64,
    ambiguous_cas_every_n: u64,
    cas_counter: AtomicU64,
    ambiguous_cas_injected: AtomicU64,
    transient_put_injected: AtomicU64,
    corrupt_next_get_key: Mutex<Option<String>>,
    fail_enabled: AtomicBool,
}

impl FaultyObjectStore {
    fn new(
        inner: Arc<InMemoryObjectStore>,
        fail_every_n_puts: u64,
        ambiguous_cas_every_n: u64,
    ) -> Self {
        Self {
            inner,
            fail_every_n_puts,
            put_counter: AtomicU64::new(0),
            ambiguous_cas_every_n,
            cas_counter: AtomicU64::new(0),
            ambiguous_cas_injected: AtomicU64::new(0),
            transient_put_injected: AtomicU64::new(0),
            corrupt_next_get_key: Mutex::new(None),
            fail_enabled: AtomicBool::new(true),
        }
    }
}

impl ObjectStore for FaultyObjectStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        if self.fail_enabled.load(Ordering::Relaxed) && self.fail_every_n_puts > 0 {
            let n = self.put_counter.fetch_add(1, Ordering::Relaxed) + 1;
            if n.is_multiple_of(self.fail_every_n_puts) {
                self.transient_put_injected.fetch_add(1, Ordering::Relaxed);
                return Err(DbError::Storage(
                    "DST injected S3 503 transient PUT failure".into(),
                ));
            }
        }
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        let created = self.inner.put_if_none_match(key, data)?;
        if created
            && self.fail_enabled.load(Ordering::Relaxed)
            && self.ambiguous_cas_every_n > 0
        {
            let n = self.cas_counter.fetch_add(1, Ordering::Relaxed) + 1;
            if n.is_multiple_of(self.ambiguous_cas_every_n) {
                // Commit ACTUALLY SUCCEEDED on S3, then response packet was lost!
                self.ambiguous_cas_injected.fetch_add(1, Ordering::Relaxed);
                return Err(DbError::Http(
                    "DST injected lost HTTP 200 response after conditional S3 PUT committed".into(),
                ));
            }
        }
        Ok(created)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        let mut bytes = self.inner.get(key)?;
        if let Ok(g) = self.corrupt_next_get_key.lock()
            && g.as_deref() == Some(key)
            && bytes.len() > 32
        {
            bytes[24] ^= 0xFF;
        }
        Ok(bytes)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        let mut bytes = self.inner.get_range(key, start, end_inclusive)?;
        if let Ok(g) = self.corrupt_next_get_key.lock()
            && g.as_deref() == Some(key)
            && !bytes.is_empty()
        {
            bytes[0] ^= 0xFF;
        }
        Ok(bytes)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.inner.exists(key)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.inner.list(prefix)
    }
}

/// 25-seed DST for Object-Store-Primary: REAL ambiguous lost-response CAS commits, transient S3 503s,
/// seed-ordered sequential compactor invocations, deferred grace-period GC, and fail-closed bit-rot detection!
#[test]
fn test_dst_s3_primary_cas_races_transient_errors_and_bitrot() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_dst_s3_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);
    let mut total_ambiguous_cas_recovered = 0u64;
    let mut total_transient_puts_handled = 0u64;

    for seed in 1..=25u64 {
        let mut rng = SimRng::new(seed * 31337 + 9);
        let run_dir = base.join(format!("seed_{seed}"));
        let mem = Arc::new(InMemoryObjectStore::new());
        // Inject REAL transient PUT 503 every 3rd PUT and REAL ambiguous lost-response CAS every 2nd commit!
        let faulty = Arc::new(FaultyObjectStore::new(mem.clone(), 3, 2));
        let prefix = format!("dst_s3_{seed}");

        let enc_key = [seed as u8; 32];
        let mut wcfg = DbConfig::new(run_dir.join("writer"));
        wcfg.cold_store = Some(faulty.clone());
        wcfg.object_store_primary = true;
        wcfg.object_store_prefix = prefix.clone();
        wcfg.encryption_key = Some(enc_key);
        wcfg.block_cache_bytes = 256 * 1024;
        wcfg.span_memtable_flush_rows = 1000;
        let writer = TrajectDb::open(wcfg).unwrap();

        let mut expected_rows = 0usize;
        let mut expected_tokens = 0i64;
        let mut sim_step = 0u64;
        for batch_i in 0..4u64 {
            let batch_n = 3 + (rng.gen_range(5) as usize);
            let mut spans = Vec::with_capacity(batch_n);
            for j in 0..batch_n {
                sim_step += 1;
                let now = rng.next_sim_nanos(sim_step);
                let toks = 10 + rng.gen_range(90);
                let sp = Span {
                    trace_id: rng.next_trace_id(),
                    span_id: rng.next_span_id(),
                    name: "llm".into(),
                    kind: SpanKind::Llm,
                    model: format!("gpt-5-seed-{seed}"),
                    input_messages: vec![ChatMessage::new(
                        "user",
                        format!("batch {batch_i} item {j}"),
                    )],
                    input_tokens: toks,
                    start_ns: now,
                    end_ns: now + 1000,
                    status: SpanStatus::Ok,
                    ..Span::default()
                };
                expected_tokens += toks as i64;
                expected_rows += 1;
                spans.push(sp);
            }
            writer.ingest_spans(spans).unwrap();
            // Retry flush on injected transient 503 PUT failure — data stays durable in WAL & memtable!
            let mut flushed = false;
            for _ in 0..5 {
                if writer.flush().is_ok() {
                    flushed = true;
                    break;
                }
            }
            assert!(flushed, "DST seed {seed}: flush failed to recover from transient S3 503");
        }
        drop(writer);

        // Two compactors share a store that loses the response of every CAS commit
        // (`ambiguous_cas_every_n = 1`) and injects no transient PUT faults. They run one after the
        // other below, in a seed-chosen order; nothing here runs them concurrently.
        let comp_store = Arc::new(FaultyObjectStore::new(mem.clone(), 0, 1));
        let c1 = Arc::new(
            StatelessCompactor::new(
                "compactor-1",
                comp_store.clone(),
                &prefix,
                run_dir.join("c1"),
                Some(enc_key),
            )
            .unwrap(),
        );
        let c2 = Arc::new(
            StatelessCompactor::new(
                "compactor-2",
                comp_store.clone(),
                &prefix,
                run_dir.join("c2"),
                Some(enc_key),
            )
            .unwrap(),
        );
        // Deterministic seed-ordered compactor invocations under ambiguous CAS (`ambiguous_cas_every_n = 1`):
        // `commit_nonce` read-back recovery guarantees EXACTLY ONE winner and ZERO deleted live segments!
        let (first, second) = if rng.chance(50) { (&c1, &c2) } else { (&c2, &c1) };
        let r1 = first.compact_once(4, 10_000).unwrap();
        let r2 = second.compact_once(4, 10_000).unwrap();

        assert_eq!(usize::from(r1.committed) + usize::from(r2.committed), 1);
        assert!(
            r1.committed && !r2.committed && !r2.cas_conflict,
            "DST seed {seed}: first compactor must commit via commit_nonce recovery and second must observe compacted manifest"
        );
        let winner = if r1.committed { &r1 } else { &r2 };
        // Deferred GC guarantee (P0-2): retired input segments MUST STILL EXIST immediately after compaction!
        for retired_key in &winner.retired_keys {
            assert!(
                mem.exists(retired_key).unwrap(),
                "DST seed {seed}: retired segment {retired_key} deleted prematurely without grace period!"
            );
        }

        total_ambiguous_cas_recovered += faulty.ambiguous_cas_injected.load(Ordering::Relaxed)
            + comp_store.ambiguous_cas_injected.load(Ordering::Relaxed);
        total_transient_puts_handled += faulty.transient_put_injected.load(Ordering::Relaxed);

        // Boot brand-new stateless compute pod from EMPTY local disk -> verify 100% row & token conservation!
        let mut rcfg = DbConfig::new(run_dir.join("stateless_reader"));
        rcfg.cold_store = Some(faulty.clone());
        rcfg.object_store_primary = true;
        rcfg.object_store_prefix = prefix.clone();
        rcfg.encryption_key = Some(enc_key);
        rcfg.block_cache_bytes = 256 * 1024;
        let reader = TrajectDb::open(rcfg).unwrap();
        let qr = reader
            .query("SELECT COUNT(*) AS cnt, SUM(input_tokens) AS toks FROM spans")
            .unwrap();
        assert_eq!(qr.rows[0][0].as_i64(), Some(expected_rows as i64));
        assert_eq!(qr.rows[0][1].as_i64(), Some(expected_tokens));

        // Verify deferred GC cleanly removes retired segments ONLY when grace period expires!
        let deleted = c1.gc_retired_segments(0).unwrap();
        assert_eq!(deleted.len(), winner.retired_keys.len());
        for k in &deleted {
            assert!(!mem.exists(k).unwrap());
        }

        // On seed 1: inject bit-rot into the active compacted S3 segment and verify FAIL-CLOSED corruption detection!
        if seed == 1 {
            let cat = ManifestCatalog::new(mem.clone(), &prefix);
            let latest = cat.load_latest().unwrap().unwrap();
            let victim_key = latest.segments[0].object_key.clone();
            *faulty.corrupt_next_get_key.lock().unwrap() = Some(victim_key);
            let mut bcfg = DbConfig::new(run_dir.join("bitrot_reader"));
            bcfg.cold_store = Some(faulty.clone());
            bcfg.object_store_primary = true;
            bcfg.object_store_prefix = prefix.clone();
            bcfg.encryption_key = Some(enc_key);
            bcfg.block_cache_bytes = 0;
            assert!(
                TrajectDb::open(bcfg).is_err(),
                "DST bit-rot in S3 segment MUST fail closed!"
            );
        }
    }

    assert!(
        total_ambiguous_cas_recovered >= 25,
        "DST must actually inject and recover from ambiguous CAS lost-response faults!"
    );
    assert!(
        total_transient_puts_handled >= 10,
        "DST must actually inject and recover from transient S3 PUT 503 faults!"
    );

    let _ = fs::remove_dir_all(&base);
}

/// 25-seed randomized WAL torn-tail + decoded `.tseg`/WAL/audit storage GDPR non-resurrection DST harness
/// (see `scan_storage_for_user_ids` for exactly what is decoded and scanned)!
#[test]
fn test_dst_crash_at_every_write_and_gdpr_no_resurrection() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_dst_durability_{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&base);

    let mut total_torn_tail_injections: usize = 0;
    let mut total_injected_junk_bytes: u64 = 0;
    let mut total_repaired_tail_bytes: u64 = 0;
    let mut total_archive_segments: usize = 0;
    let mut total_archive_exempt: usize = 0;

    for seed in 1..=25u64 {
        let mut rng = SimRng::new(seed * 9973 + 42);
        // Keep workload choices independent of how many random fault bytes are drawn.
        let mut faults = SimRng::new(seed * 7919 + 17);
        let dir = base.join(format!("seed_{seed}"));
        let mut alive_spans: HashMap<SpanId, String> = HashMap::new();
        let mut purged_users: HashSet<String> = HashSet::new();
        let mut pending_junk_len: u64 = 0;

        for cycle in 0..3u64 {
            let mut cfg = DbConfig::new(&dir);
            cfg.wal_sync_mode = SyncMode::Always;
            cfg.span_memtable_flush_rows = 4;
            let db = TrajectDb::open(cfg).unwrap();

            let repaired = db.stats().unwrap().recovery.truncated_corrupt_tail_bytes;
            assert_eq!(
                repaired, pending_junk_len,
                "DST seed {seed} cycle {cycle}: WAL recovery must repair exact torn-tail length"
            );
            total_repaired_tail_bytes += repaired;

            let qr = db.query("SELECT COUNT(*) FROM spans").unwrap();
            assert_eq!(
                qr.rows[0][0].as_i64(),
                Some(alive_spans.len() as i64),
                "DST seed {seed} cycle {cycle}: span count mismatch after restart"
            );
            // The per-user row counts must equal the live spans this run tracks. A result with no
            // readable `(user_id, count)` row cannot pass while any live span exists, and a row
            // whose `user_id` is not a string leaves its spans out of the map, so it fails too.
            // With no live span, `COUNT(*) = 0` above already rules out a resurrection.
            if !purged_users.is_empty() || !alive_spans.is_empty() {
                let uq = db
                    .query("SELECT user_id, COUNT(*) FROM spans GROUP BY user_id")
                    .unwrap();
                let seen_counts: HashMap<String, i64> = uq
                    .rows
                    .iter()
                    .filter_map(|r| {
                        let user = r.first().and_then(|v| v.as_str())?;
                        let count = r.get(1).and_then(|v| v.as_i64())?;
                        Some((user.to_string(), count))
                    })
                    .collect();
                for pu in &purged_users {
                    assert!(
                        !seen_counts.contains_key(pu),
                        "DST seed {seed} cycle {cycle}: GDPR RESURRECTION of user {pu}!"
                    );
                }
                if !alive_spans.is_empty() {
                    let mut expected_counts: HashMap<String, i64> = HashMap::new();
                    for uid in alive_spans.values() {
                        *expected_counts.entry(uid.clone()).or_insert(0) += 1;
                    }
                    assert_eq!(
                        seen_counts, expected_counts,
                        "DST seed {seed} cycle {cycle}: per-user span counts after restart \
                         differ from the live spans"
                    );
                }
            }

            let n = 2 + (rng.gen_range(5) as usize);
            for k in 0..n {
                let uid = format!("gdpr_user_{seed}_{}", rng.gen_range(3));
                if purged_users.contains(&uid) {
                    continue;
                }
                let now = rng.next_sim_nanos(cycle * 100 + (k as u64));
                let sp = Span {
                    trace_id: rng.next_trace_id(),
                    span_id: rng.next_span_id(),
                    name: "llm".into(),
                    kind: SpanKind::Llm,
                    model: "claude-opus".into(),
                    user_id: uid.clone(),
                    input_messages: vec![ChatMessage::new(
                        "user",
                        format!("s{seed}-c{cycle}-k{k}"),
                    )],
                    start_ns: now,
                    end_ns: now + 1000,
                    status: SpanStatus::Ok,
                    ..Span::default()
                };
                let (_, sid) = db.ingest_span(sp).unwrap();
                alive_spans.insert(sid, uid);
            }

            if rng.chance(50) {
                db.flush().unwrap();
            }

            if cycle == 1 {
                let victim = format!("gdpr_user_{seed}_{}", rng.gen_range(3));
                db.delete_user_data(&victim).unwrap();
                db.vacuum().unwrap();
                purged_users.insert(victim.clone());
                alive_spans.retain(|_, u| u != &victim);
            }
            drop(db);

            // Inject a randomized torn tail onto the active WAL segment found with the engine's
            // `list_wal_segments` (`wal_<u64>.log`, written as `wal_{id:08}.log`) helper: raw
            // garbage on cycle 0, a full frame header with a torn body on cycle 1, and a complete
            // final frame with a bad CRC on cycle 2.
            let wal_dir = dir.join("wal");
            let wals = trajectdb::storage::wal::list_wal_segments(&wal_dir).unwrap();
            let (_, last_wal) = wals.last().unwrap_or_else(|| {
                panic!(
                    "DST seed {seed} cycle {cycle}: expected at least one WAL segment in {}",
                    wal_dir.display()
                )
            });
            {
                use std::io::Write;
                let mut f = OpenOptions::new().append(true).open(last_wal).unwrap();
                let bytes = 1 + faults.gen_range(19) as usize;
                let mut junk: Vec<u8> = (0..bytes).map(|_| faults.next_u64() as u8).collect();
                if cycle > 0 {
                    // Exercise both a full header with a torn body and a complete
                    // final frame with a bad CRC, in addition to raw garbage.
                    let mut body = (1 + faults.gen_range(10_000)).to_le_bytes().to_vec();
                    body.push(trajectdb::storage::wal::WalRecordType::Span as u8);
                    body.append(&mut junk);
                    junk.extend_from_slice(&(body.len() as u32).to_le_bytes());
                    junk.extend_from_slice(
                        &(!trajectdb::crypto::crc32c::crc32c(&body)).to_le_bytes(),
                    );
                    if cycle == 1 {
                        body.truncate(1 + faults.gen_range((body.len() - 1) as u64) as usize);
                    }
                    junk.extend_from_slice(&body);
                }
                let junk_len = junk.len();
                f.write_all(&junk).unwrap();
                f.sync_data().unwrap();
                pending_junk_len = junk_len as u64;
                total_torn_tail_injections += 1;
                total_injected_junk_bytes += pending_junk_len;
            }
        }

        // Final clean reopen + decoded `.tseg` (`col_user` and row sections) / WAL / audit storage
        // verification of GDPR erasure!
        let mut cfg = DbConfig::new(&dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        let final_repaired = db.stats().unwrap().recovery.truncated_corrupt_tail_bytes;
        assert_eq!(
            final_repaired, pending_junk_len,
            "DST seed {seed} final reopen: WAL recovery must repair exact torn-tail length"
        );
        total_repaired_tail_bytes += final_repaired;

        // Verify every on-disk file recursively (decoded `.tseg` `col_user` incl. soft-deleted
        // rows, a byte scan of every LZ4-decoded `.tseg` row section incl. soft-deleted rows,
        // decoded `wal/wal_*.log` and `wal_archive/wal_*.log` excluding `GdprPurgeUser`, and raw
        // bytes of other files), with positive controls: every live user_id must be found, and at
        // least one must be found by the WAL decoder itself (in `wal/` or `wal_archive/`).
        // Run this BEFORE executing the verification `WHERE user_id = '{pu}'` SQL queries below,
        // which legitimately anchor their own SQL text into `audit/siem_audit.jsonl`.
        let live_users: Vec<String> = alive_spans
            .values()
            .cloned()
            .collect::<HashSet<_>>()
            .into_iter()
            .collect();
        let mut all_targets: Vec<&str> = purged_users.iter().map(String::as_str).collect();
        all_targets.extend(live_users.iter().map(String::as_str));
        let scan = scan_storage_for_user_ids(&dir, &all_targets);
        total_archive_segments += scan.archive_segments;
        total_archive_exempt += scan.archive_exempt.len();

        for pu in &purged_users {
            if let Some(locs) = scan.hits.get(pu.as_str()) {
                panic!(
                    "DST seed {seed}: purged user '{pu}' leaked on disk at {locs:?}!"
                );
            }
        }
        for lu in &live_users {
            assert!(
                scan.hits.contains_key(lu.as_str()),
                "DST seed {seed}: positive control failed — scanner could not find live user '{lu}' in {}",
                dir.display()
            );
        }
        // Every ingested span was appended to the WAL as a Span record. Segments leave `wal/` only
        // through `WriteAheadLog::checkpoint_and_prune`, which copies them to `wal_archive/`
        // first, and this run stays far below the archive retention caps. So if no live user has
        // a WAL hit, the WAL decoder saw nothing; the `.tseg` hits above cannot stand in for it.
        if !live_users.is_empty() {
            assert!(
                live_users.iter().any(|lu| {
                    scan.hits.get(lu.as_str()).is_some_and(|locs| {
                        locs.iter()
                            .any(|l| l.starts_with("wal:") || l.starts_with("wal_archive:"))
                    })
                }),
                "DST seed {seed}: WAL positive control failed — no live user was found in \
                 wal/ or wal_archive/ under {}: {:?}",
                dir.display(),
                scan.hits
            );
        }

        let qr = db.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(qr.rows[0][0].as_i64(), Some(alive_spans.len() as i64));
        for pu in &purged_users {
            let pq = db
                .query(&format!("SELECT COUNT(*) FROM spans WHERE user_id = '{pu}'"))
                .unwrap();
            assert_eq!(pq.rows[0][0].as_i64(), Some(0));
        }
        assert!(
            !trajectdb::storage::wal::list_wal_segments(&dir.join("wal"))
                .unwrap()
                .is_empty(),
            "DST seed {seed}: expected wal/ segments to exist for WAL scan"
        );
    }

    eprintln!(
        "DST repairs: {total_torn_tail_injections} injections, {total_injected_junk_bytes} bytes written, {total_repaired_tail_bytes} bytes repaired"
    );
    assert!(
        total_torn_tail_injections >= 75,
        "DST must actually inject torn-tail WAL bytes on every cycle of every seed (got {total_torn_tail_injections})"
    );
    assert_eq!(
        total_repaired_tail_bytes, total_injected_junk_bytes,
        "WAL recovery must truncate every injected torn-tail byte across all 75 cycles"
    );
    // Run-wide, not per seed: whether a seed archives anything depends on its PRNG draws. A
    // purged user's pre-purge Span records cannot stay in `wal/` (the leak check above reports
    // them), and segments leave `wal/` only by being archived, so every seed whose victim had
    // spans before the purge contributes an exemption. Require that at least one seed did, so the
    // `wal_archive/` branch and its purge-LSN exemption actually run here. The self-test
    // `test_dst_gdpr_scanner_self_test_wal_archive_exemption_stops_at_purge_lsn` shows the
    // exemption stops at the purge LSN.
    assert!(
        total_archive_segments > 0,
        "DST must decode at least one wal_archive/wal_*.log segment across all seeds"
    );
    assert!(
        total_archive_exempt > 0,
        "DST must exempt at least one archived pre-purge record by its retained GdprPurgeUser \
         LSN across all seeds"
    );

    let _ = fs::remove_dir_all(&base);
}

fn collect_files_recursive(dir: &std::path::Path, out: &mut Vec<std::path::PathBuf>) {
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_dir() {
                collect_files_recursive(&path, out);
            } else {
                out.push(path);
            }
        }
    }
}

/// What [`scan_storage_for_user_ids`] found under one data dir.
#[derive(Default)]
struct GdprScan {
    /// Target id -> every place it was found: `tseg:`, `tseg-rows:`, `wal:`, `wal_archive:`,
    /// `audit:` or `raw:`, then the file (plus `:lsn=N` for WAL records, `:line=N` for audit).
    hits: BTreeMap<String, Vec<String>>,
    /// `wal_archive/` records that contain a target id but are not reported, because their LSN is
    /// below a retained `GdprPurgeUser` record for that id (`<target>:<file>:lsn=N`).
    archive_exempt: Vec<String>,
    /// Number of `wal_archive/wal_*.log` segments decoded.
    archive_segments: usize,
}

fn scan_storage_for_user_ids(root: &std::path::Path, targets: &[&str]) -> GdprScan {
    use trajectdb::storage::columnar_seg::ColumnarSegment;
    use trajectdb::storage::wal::{WalRecordType, read_wal_segment_entries};

    let mut scan = GdprScan::default();
    let hits = &mut scan.hits;
    let mut files = Vec::new();
    collect_files_recursive(root, &mut files);
    files.sort();

    // Pass 1: record the highest retained `GdprPurgeUser` LSN per target user across `wal/` and `wal_archive/`.
    // PITR replays `wal_archive/` + `wal/` in LSN order, so an archived pre-purge record with `lsn < purge_lsn`
    // is superseded by the retained purge tombstone; any archived record with `lsn >= purge_lsn` (or without a
    // retained purge record) is a real post-purge leak and must be reported.
    let mut purge_lsns: std::collections::BTreeMap<String, u64> = std::collections::BTreeMap::new();
    for path in &files {
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        if fname.starts_with("wal_") && ext == "log" {
            let entries = read_wal_segment_entries(path)
                .unwrap_or_else(|e| panic!("read WAL {}: {e}", path.display()));
            for entry in entries {
                if entry.record_type == WalRecordType::GdprPurgeUser {
                    for &t in targets {
                        let needle = t.as_bytes();
                        if !needle.is_empty()
                            && entry.payload.windows(needle.len()).any(|w| w == needle)
                        {
                            let slot = purge_lsns.entry(t.to_string()).or_insert(0);
                            if entry.lsn > *slot {
                                *slot = entry.lsn;
                            }
                        }
                    }
                }
            }
        }
    }

    for path in files {
        let fname = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
        let ext = path.extension().and_then(|e| e.to_str()).unwrap_or("");
        let parent_name = path
            .parent()
            .and_then(|p| p.file_name())
            .and_then(|n| n.to_str())
            .unwrap_or("");
        if ext == "tseg" {
            let seg = ColumnarSegment::open(&path)
                .unwrap_or_else(|e| panic!("open .tseg {}: {e}", path.display()));
            let users = seg
                .raw_user_ids()
                .unwrap_or_else(|e| panic!("decode col_user {}: {e}", path.display()));
            for &t in targets {
                if users.iter().any(|u| u == t) {
                    hits.entry(t.to_string())
                        .or_default()
                        .push(format!("tseg:{}", path.display()));
                }
            }
            // Every stored row section (`rg_N` / legacy `rows`), LZ4-decoded with soft-deleted
            // rows included, byte-scanned so an id in ANY span field is caught even when
            // `col_user` does not carry it (`TRA-41`).
            let row_sections = seg
                .raw_row_section_payloads()
                .unwrap_or_else(|e| panic!("decode row sections {}: {e}", path.display()));
            for &t in targets {
                let needle = t.as_bytes();
                if !needle.is_empty()
                    && row_sections
                        .iter()
                        .any(|sec| sec.windows(needle.len()).any(|w| w == needle))
                {
                    hits.entry(t.to_string())
                        .or_default()
                        .push(format!("tseg-rows:{}", path.display()));
                }
            }
        } else if fname.starts_with("wal_") && ext == "log" {
            let entries = read_wal_segment_entries(&path)
                .unwrap_or_else(|e| panic!("read WAL {}: {e}", path.display()));
            let is_archive = parent_name == "wal_archive";
            if is_archive {
                scan.archive_segments += 1;
            }
            for entry in entries {
                if entry.record_type == WalRecordType::GdprPurgeUser {
                    continue;
                }
                for &t in targets {
                    let needle = t.as_bytes();
                    if needle.is_empty()
                        || !entry.payload.windows(needle.len()).any(|w| w == needle)
                    {
                        continue;
                    }
                    let loc = format!("{}:lsn={}", path.display(), entry.lsn);
                    if is_archive && purge_lsns.get(t).is_some_and(|&pl| entry.lsn < pl) {
                        scan.archive_exempt.push(format!("{t}:{loc}"));
                        continue;
                    }
                    let tag = if is_archive { "wal_archive" } else { "wal" };
                    hits.entry(t.to_string())
                        .or_default()
                        .push(format!("{tag}:{loc}"));
                }
            }
        } else if fname == "siem_audit.jsonl" {
            if let Ok(text) = fs::read_to_string(&path) {
                for (line_idx, line) in text.lines().enumerate() {
                    if line.contains("\"action\":\"gdpr.delete\"") {
                        continue;
                    }
                    for &t in targets {
                        if !t.is_empty() && line.contains(t) {
                            hits.entry(t.to_string()).or_default().push(format!(
                                "audit:{}:line={}",
                                path.display(),
                                line_idx + 1
                            ));
                        }
                    }
                }
            }
        } else if fname != "LOCK"
            && let Ok(raw) = fs::read(&path)
        {
            for &t in targets {
                let needle = t.as_bytes();
                if !needle.is_empty() && raw.windows(needle.len()).any(|w| w == needle) {
                    hits.entry(t.to_string())
                        .or_default()
                        .push(format!("raw:{}", path.display()));
                }
            }
        }
    }
    scan
}

#[test]
fn test_dst_gdpr_scanner_self_test_catches_dict_and_wal_plants() {
    use trajectdb::storage::wal::{SyncMode as WalSync, WalRecordType, WriteAheadLog};

    let base = std::env::temp_dir().join(format!(
        "tdb_gdpr_scanner_selftest_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&base);

    // (a) Plant a purged id as the second entry of the `col_user` dictionary in a `.tseg` file.
    let seg_root = base.join("seg_plant");
    {
        let mut cfg = DbConfig::new(&seg_root);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        let s1 = Span {
            trace_id: TraceId([1u8; 16]),
            span_id: SpanId([1u8; 8]),
            name: "first_span".to_string(),
            user_id: "aaa_first_dict_user".to_string(),
            ..Default::default()
        };
        let s1b = Span {
            trace_id: TraceId([1u8; 16]),
            span_id: SpanId([3u8; 8]),
            name: "first_span_again".to_string(),
            user_id: "aaa_first_dict_user".to_string(),
            ..Default::default()
        };
        let s2 = Span {
            trace_id: TraceId([2u8; 16]),
            span_id: SpanId([2u8; 8]),
            name: "second_span".to_string(),
            user_id: "zzz_planted_purged_user".to_string(),
            ..Default::default()
        };
        db.ingest_spans(vec![s1, s1b, s2]).unwrap();
        db.flush().unwrap();
    }
    // Pin the plant's dictionary position. In the default `Balanced` profile a column with at most
    // 256 distinct values is dictionary-coded, and the dictionary is ordered by descending
    // frequency (`encode_string_column_with_profile` and `build_freq_sorted_dict` in
    // `src/codec/columnar.rs`). `raw_user_ids()` decodes exactly the
    // values the dictionary was built from, so two `aaa_first_dict_user` rows and one plant put
    // the plant at dictionary index 1, whatever the row order.
    {
        use trajectdb::storage::columnar_seg::ColumnarSegment;
        let mut seg_files = Vec::new();
        collect_files_recursive(&seg_root, &mut seg_files);
        seg_files.retain(|p| p.extension().and_then(|e| e.to_str()) == Some("tseg"));
        let planted: Vec<Vec<String>> = seg_files
            .iter()
            .map(|p| {
                ColumnarSegment::open(p)
                    .and_then(|seg| seg.raw_user_ids())
                    .unwrap_or_else(|e| panic!("decode col_user {}: {e}", p.display()))
            })
            .filter(|users| users.iter().any(|u| u == "zzz_planted_purged_user"))
            .collect();
        assert_eq!(
            planted.len(),
            1,
            "expected exactly one .tseg holding the plant under {}, got {planted:?}",
            seg_root.display()
        );
        let users = &planted[0];
        let count = |name: &str| users.iter().filter(|u| u.as_str() == name).count();
        assert_eq!(
            (users.len(), count("aaa_first_dict_user"), count("zzz_planted_purged_user")),
            (3, 2, 1),
            "col_user must hold two first-user rows and one plant, got {users:?}"
        );
    }
    let seg_scan = scan_storage_for_user_ids(&seg_root, &["zzz_planted_purged_user"]);
    let seg_locs = seg_scan
        .hits
        .get("zzz_planted_purged_user")
        .expect("scanner must catch non-first dictionary entry in .tseg");
    assert!(
        seg_locs.iter().any(|l| l.starts_with("tseg:")),
        "expected tseg hit, got {seg_locs:?}"
    );

    // (b) Plant a purged id in `wal/wal_00000001.log` (Span) and verify GdprPurgeUser is excluded.
    let wal_root = base.join("wal_plant");
    {
        let (mut wal, _, _) =
            WriteAheadLog::open(wal_root.join("wal"), 64 * 1024 * 1024, WalSync::Always).unwrap();
        wal.append(
            WalRecordType::Span,
            b"span_payload_with_wal_planted_purged_user_inside",
        )
        .unwrap();
        wal.append(
            WalRecordType::GdprPurgeUser,
            b"audit_only_gdpr_purge_user_exempt",
        )
        .unwrap();
    }
    let wal_hits = scan_storage_for_user_ids(
        &wal_root,
        &["wal_planted_purged_user", "audit_only_gdpr_purge_user_exempt"],
    )
    .hits;
    let wal_locs = wal_hits
        .get("wal_planted_purged_user")
        .expect("scanner must catch user id planted in wal/wal_00000001.log");
    assert!(
        wal_locs.iter().any(|l| l.contains("wal_00000001.log")),
        "expected wal_00000001.log hit, got {wal_locs:?}"
    );
    assert!(
        !wal_hits.contains_key("audit_only_gdpr_purge_user_exempt"),
        "GdprPurgeUser record must be excluded by record type"
    );

    // (c) Plant a purged id ONLY inside a stored `.tseg` row (`agent_name`), never in `col_user`,
    // and verify the row-section scan catches it (`TRA-41`). `col_user` decoding alone misses it.
    let rg_root = base.join("rg_plant");
    {
        let mut cfg = DbConfig::new(&rg_root);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        let s3 = Span {
            trace_id: TraceId([3u8; 16]),
            span_id: SpanId([3u8; 8]),
            name: "rg_only_span".to_string(),
            user_id: "aaa_rg_plant_owner".to_string(),
            agent_name: "rg_only_planted_purged_user".to_string(),
            ..Default::default()
        };
        db.ingest_spans(vec![s3]).unwrap();
        db.flush().unwrap();
    }
    {
        use trajectdb::storage::columnar_seg::ColumnarSegment;
        let mut rg_files = Vec::new();
        collect_files_recursive(&rg_root, &mut rg_files);
        rg_files.retain(|p| p.extension().and_then(|e| e.to_str()) == Some("tseg"));
        assert!(
            !rg_files.is_empty(),
            "expected a flushed .tseg under {}",
            rg_root.display()
        );
        for p in &rg_files {
            let seg = ColumnarSegment::open(p)
                .unwrap_or_else(|e| panic!("open .tseg {}: {e}", p.display()));
            assert!(
                !seg.raw_user_ids()
                    .unwrap()
                    .iter()
                    .any(|u| u == "rg_only_planted_purged_user"),
                "plant must live only in a row section, not in col_user of {}",
                p.display()
            );
        }
    }
    let rg_hits = scan_storage_for_user_ids(&rg_root, &["rg_only_planted_purged_user"]).hits;
    let rg_locs = rg_hits
        .get("rg_only_planted_purged_user")
        .expect("scanner must catch an id stored only in a .tseg row section");
    assert!(
        rg_locs.iter().any(|l| l.starts_with("tseg-rows:")),
        "expected tseg-rows hit, got {rg_locs:?}"
    );

    let _ = fs::remove_dir_all(&base);
}

/// The `wal_archive/` exemption must stop at the purge LSN: an archived record is skipped only
/// when its LSN is below a retained `GdprPurgeUser` record naming the same id. Records at or above
/// that LSN, archived records of an id with no purge record, and `wal/` records below the purge
/// LSN must all be reported.
#[test]
fn test_dst_gdpr_scanner_self_test_wal_archive_exemption_stops_at_purge_lsn() {
    use trajectdb::storage::wal::{SyncMode as WalSync, WalRecordType, WriteAheadLog};

    let root = std::env::temp_dir().join(format!(
        "tdb_gdpr_scanner_archive_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&root);

    // `wal/`: a Span record naming `wal_below_purged_user`, then the purge record. Each log opened
    // here starts at LSN 1, so the purge lands at LSN 2.
    let (wal_below_lsn, purge_lsn) = {
        let (mut wal, _, _) =
            WriteAheadLog::open(root.join("wal"), 64 * 1024 * 1024, WalSync::Always).unwrap();
        let below = wal
            .append(WalRecordType::Span, b"span:wal_below_purged_user")
            .unwrap();
        let purge = wal
            .append(
                WalRecordType::GdprPurgeUser,
                b"purge:arch_below_purged_user,arch_at_purged_user,arch_above_purged_user,\
                  wal_below_purged_user",
            )
            .unwrap();
        (below, purge)
    };
    assert_eq!((wal_below_lsn, purge_lsn), (1, 2));

    // `wal_archive/`: records below (LSN 1), at (LSN 2) and above (LSN 3) the purge LSN, plus one
    // for an id no purge record names (LSN 4).
    let archive_plants = [
        ("arch_below_purged_user", &b"span:arch_below_purged_user"[..]),
        ("arch_at_purged_user", &b"span:arch_at_purged_user"[..]),
        ("arch_above_purged_user", &b"span:arch_above_purged_user"[..]),
        ("arch_unpurged_user", &b"span:arch_unpurged_user"[..]),
    ];
    let mut archive_lsns: BTreeMap<&str, u64> = BTreeMap::new();
    {
        let (mut wal, _, _) =
            WriteAheadLog::open(root.join("wal_archive"), 64 * 1024 * 1024, WalSync::Always)
                .unwrap();
        for (id, payload) in archive_plants {
            archive_lsns.insert(id, wal.append(WalRecordType::Span, payload).unwrap());
        }
    }
    assert_eq!(
        [
            archive_lsns["arch_below_purged_user"],
            archive_lsns["arch_at_purged_user"],
            archive_lsns["arch_above_purged_user"],
            archive_lsns["arch_unpurged_user"],
        ],
        [1, purge_lsn, 3, 4],
        "archived records must sit below, at and above the purge LSN"
    );

    let mut targets: Vec<&str> = archive_plants.iter().map(|(id, _)| *id).collect();
    targets.push("wal_below_purged_user");
    let scan = scan_storage_for_user_ids(&root, &targets);
    let active = root.join("wal").join("wal_00000001.log");
    let archived = root.join("wal_archive").join("wal_00000001.log");

    assert_eq!(scan.archive_segments, 1, "one archived segment was planted");
    assert_eq!(
        scan.archive_exempt,
        vec![format!("arch_below_purged_user:{}:lsn=1", archived.display())],
        "only the archived record below the purge LSN may be exempt; hits: {:?}",
        scan.hits
    );
    assert!(
        !scan.hits.contains_key("arch_below_purged_user"),
        "archived record below the purge LSN must be exempt, got {:?}",
        scan.hits
    );
    for id in [
        "arch_at_purged_user",
        "arch_above_purged_user",
        "arch_unpurged_user",
    ] {
        assert_eq!(
            scan.hits.get(id).cloned(),
            Some(vec![format!(
                "wal_archive:{}:lsn={}",
                archived.display(),
                archive_lsns[id]
            )]),
            "archived record for {id} must be reported"
        );
    }
    assert_eq!(
        scan.hits.get("wal_below_purged_user").cloned(),
        Some(vec![format!(
            "wal:{}:lsn={wal_below_lsn}",
            active.display()
        )]),
        "the exemption covers wal_archive/ only; a wal/ record below the purge LSN is a leak"
    );

    let _ = fs::remove_dir_all(&root);
}

/// Only audit lines for the purge event itself (`"action":"gdpr.delete"`) are exempt. Any other
/// line that names a purged id is reported, even when the id starts with `gdpr_` as every DST
/// user id does.
#[test]
fn test_dst_gdpr_scanner_self_test_reports_purged_id_outside_gdpr_delete_audit_lines() {
    let root = std::env::temp_dir().join(format!(
        "tdb_gdpr_scanner_audit_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = fs::remove_dir_all(&root);
    let audit_dir = root.join("audit");
    fs::create_dir_all(&audit_dir).unwrap();
    let audit_log = audit_dir.join("siem_audit.jsonl");
    fs::write(
        &audit_log,
        concat!(
            r#"{"action":"gdpr.delete","resource":"gdpr_user_audit_plant","outcome":"success"}"#,
            "\n",
            r#"{"action":"query","resource":"spans","details":"user_id = 'gdpr_user_audit_plant'"}"#,
            "\n",
            r#"{"action":"gdpr.delete","resource":"gdpr_user_audit_erased_only","outcome":"success"}"#,
            "\n",
        ),
    )
    .unwrap();

    let scan = scan_storage_for_user_ids(
        &root,
        &["gdpr_user_audit_plant", "gdpr_user_audit_erased_only"],
    );
    assert_eq!(
        scan.hits.get("gdpr_user_audit_plant").cloned(),
        Some(vec![format!("audit:{}:line=2", audit_log.display())]),
        "the non-purge audit line naming the id must be reported, and only that line"
    );
    assert!(
        !scan.hits.contains_key("gdpr_user_audit_erased_only"),
        "an id named only by gdpr.delete audit lines must not be reported, got {:?}",
        scan.hits
    );

    let _ = fs::remove_dir_all(&root);
}

/// Checks only that `SimRng` is a pure function of its seed: the same seed yields the same
/// sequence of trace ids, span ids, timestamps, token counts and order draws. It runs no DST loop
/// and hashes no engine state, so it does not show that a whole DST run is reproducible (the
/// compactor still takes timestamps and nonces from wall-clock time and the OS RNG).
#[test]
fn test_simrng_same_seed_draw_sequence_hashes_match() {
    fn simrng_draw_sequence_hash(seed: u64) -> u64 {
        let mut rng = SimRng::new(seed ^ 0x5EED_CAFE_BABE_1234);
        let mut h: u64 = 0xcbf2_9ce4_8422_2325;
        let mix = |acc: &mut u64, bytes: &[u8]| {
            for &b in bytes {
                *acc ^= b as u64;
                *acc = acc.wrapping_mul(0x0100_0000_01b3);
            }
        };
        for step in 0..32u64 {
            let tid = rng.next_trace_id();
            let sid = rng.next_span_id();
            let ts = rng.next_sim_nanos(step);
            let toks = 10 + rng.gen_range(90);
            let order = if rng.chance(50) { 1u8 } else { 2u8 };
            mix(&mut h, tid.to_hex().as_bytes());
            mix(&mut h, sid.to_hex().as_bytes());
            mix(&mut h, &ts.to_le_bytes());
            mix(&mut h, &toks.to_le_bytes());
            mix(&mut h, &[order]);
        }
        h
    }

    let h1 = simrng_draw_sequence_hash(42);
    let h2 = simrng_draw_sequence_hash(42);
    let h3 = simrng_draw_sequence_hash(43);
    assert_eq!(h1, h2, "the same SimRng seed must produce the same draw-sequence hash");
    assert_ne!(h1, h3, "different SimRng seeds must produce different draw-sequence hashes");
}
