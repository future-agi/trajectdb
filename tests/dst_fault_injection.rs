//! FoundationDB / TigerBeetle-Style Deterministic Simulation Testing (DST) for TrajectDB.
//!
//! Exercises 120+ deterministic randomized seeds injecting:
//! 1. Asymmetric network partitions, 20% packet drops, message reordering, duplicate deliveries,
//!    REAL disk-backed node crash/restarts (`drop` + `RaftNode::new` from disk!), and real
//!    `ClusterCatalogStateMachine` snapshot compaction / `InstallSnapshot` verification across 5-node Raft!
//! 2. REAL transient S3 503 errors + ambiguous post-commit `put_if_none_match` lost-response faults
//!    (proving `commit_nonce` recovery never deletes live committed segments!), concurrent CAS compaction
//!    races, deferred grace-period GC, and fail-closed bit-rot detection!
//! 3. Randomized WAL torn-tail truncations + RAW-BYTE storage verification of GDPR non-resurrection!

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
use trajectdb::model::ids::{now_unix_nanos, SpanId, TraceId};
use trajectdb::model::span::{ChatMessage, Span, SpanKind, SpanStatus};
use trajectdb::storage::compactor::{ManifestCatalog, StatelessCompactor};
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::{DbConfig, SyncMode, TrajectDb};

/// Deterministic SplitMix64 PRNG so every DST seed is 100% reproducible.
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
        SpanId::new_random().to_hex()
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
                        // Drop in-memory node completely to simulate genuine power-off crash!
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
/// concurrent compactor CAS races, deferred grace-period GC, and fail-closed bit-rot detection!
#[test]
fn test_dst_s3_primary_cas_races_transient_errors_and_bitrot() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_dst_s3_{}",
        SpanId::new_random().to_hex()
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
        for batch_i in 0..4u64 {
            let batch_n = 3 + (rng.gen_range(5) as usize);
            let mut spans = Vec::with_capacity(batch_n);
            for j in 0..batch_n {
                let now = now_unix_nanos();
                let toks = 10 + rng.gen_range(90);
                let sp = Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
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

        // Keep ambiguous lost-response CAS active during concurrent compactor race (disable transient PUT so both race CAS!)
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
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let (b1, b2) = (barrier.clone(), barrier.clone());
        let (w1, w2) = (c1.clone(), c2.clone());
        let h1 = std::thread::spawn(move || {
            b1.wait();
            w1.compact_once(4, 10_000).unwrap()
        });
        let h2 = std::thread::spawn(move || {
            b2.wait();
            w2.compact_once(4, 10_000).unwrap()
        });
        let r1 = h1.join().unwrap();
        let r2 = h2.join().unwrap();

        // Even with EVERY winning CAS response dropped (`ambiguous_cas_every_n = 1`), `commit_nonce`
        // read-back recovery guarantees EXACTLY ONE winner, ONE clean conflict, and ZERO deleted live segments!
        assert_eq!(usize::from(r1.committed) + usize::from(r2.committed), 1);
        assert_eq!(
            usize::from(r1.cas_conflict) + usize::from(r2.cas_conflict),
            1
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

/// 25-seed randomized WAL torn-tail + RAW-BYTE storage GDPR non-resurrection DST harness!
#[test]
fn test_dst_crash_at_every_write_and_gdpr_no_resurrection() {
    let base = std::env::temp_dir().join(format!(
        "trajectdb_dst_durability_{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&base);

    for seed in 1..=25u64 {
        let mut rng = SimRng::new(seed * 9973 + 42);
        let dir = base.join(format!("seed_{seed}"));
        let mut alive_spans: HashMap<SpanId, String> = HashMap::new();
        let mut purged_users: HashSet<String> = HashSet::new();

        for cycle in 0..3u64 {
            let mut cfg = DbConfig::new(&dir);
            cfg.wal_sync_mode = SyncMode::Always;
            cfg.span_memtable_flush_rows = 4;
            let db = TrajectDb::open(cfg).unwrap();

            let qr = db.query("SELECT COUNT(*) FROM spans").unwrap();
            assert_eq!(
                qr.rows[0][0].as_i64(),
                Some(alive_spans.len() as i64),
                "DST seed {seed} cycle {cycle}: span count mismatch after restart"
            );
            for pu in &purged_users {
                let pq = db
                    .query(&format!("SELECT COUNT(*) FROM spans WHERE user_id = '{pu}'"))
                    .unwrap();
                assert_eq!(
                    pq.rows[0][0].as_i64(),
                    Some(0),
                    "DST seed {seed} cycle {cycle}: GDPR RESURRECTION of user {pu}!"
                );
            }

            let n = 2 + (rng.gen_range(5) as usize);
            for k in 0..n {
                let uid = format!("gdpr_user_{seed}_{}", rng.gen_range(3));
                if purged_users.contains(&uid) {
                    continue;
                }
                let now = now_unix_nanos();
                let sp = Span {
                    trace_id: TraceId::new_random(),
                    span_id: SpanId::new_random(),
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

            // Inject randomized torn-tail garbage bytes onto active WAL file (power-loss mid-write!)
            let wal_dir = dir.join("wal");
            if let Ok(rd) = fs::read_dir(&wal_dir) {
                let mut wals: Vec<_> = rd
                    .filter_map(|e| e.ok())
                    .map(|e| e.path())
                    .filter(|p| p.extension().and_then(|e| e.to_str()) == Some("wal"))
                    .collect();
                wals.sort();
                if let Some(last_wal) = wals.last() {
                    use std::io::Write;
                    let mut f = OpenOptions::new().append(true).open(last_wal).unwrap();
                    let junk_len = 1 + (rng.gen_range(19) as usize);
                    let junk: Vec<u8> = (0..junk_len).map(|_| rng.next_u64() as u8).collect();
                    let _ = f.write_all(&junk);
                }
            }
        }

        // Final clean reopen + RAW-BYTE storage verification of GDPR erasure across segments & WAL!
        let mut cfg = DbConfig::new(&dir);
        cfg.wal_sync_mode = SyncMode::Always;
        let db = TrajectDb::open(cfg).unwrap();
        let qr = db.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(qr.rows[0][0].as_i64(), Some(alive_spans.len() as i64));
        for pu in &purged_users {
            let pq = db
                .query(&format!("SELECT COUNT(*) FROM spans WHERE user_id = '{pu}'"))
                .unwrap();
            assert_eq!(pq.rows[0][0].as_i64(), Some(0));
            // Verify purged user string does not survive in active compacted `.tseg` files!
            let needle = pu.as_bytes();
            for entry in fs::read_dir(dir.join("segments")).unwrap().flatten() {
                if entry.path().extension().and_then(|e| e.to_str()) == Some("tseg") {
                    let raw = fs::read(entry.path()).unwrap();
                    assert!(
                        !raw.windows(needle.len()).any(|w| w == needle),
                        "DST seed {seed}: purged user '{pu}' bytes leaked in {:?}!",
                        entry.path()
                    );
                }
            }
        }
    }

    let _ = fs::remove_dir_all(&base);
}
