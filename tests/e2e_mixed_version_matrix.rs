//! Rolling-upgrade matrix for Multi-Raft clusters, run against shipped `trajectdb` binaries.
//!
//! A plan starts shards of three replicas each and a coordinator on the previous build. It keeps
//! a workload running through the coordinator:
//!
//! - OTLP spans, half of them with an input message whose text is only in its `parts`;
//! - score upserts and deletes;
//! - custom-table inserts whose values use INTERVAL arithmetic and CAST, which every replica
//!   evaluates again when it applies the entry;
//! - `ALTER TABLE ... UPDATE` and `ALTER TABLE ... DELETE` of acknowledged custom-table rows,
//!   which every replica also evaluates again;
//! - migrations, `CREATE TABLE` statements, and `DROP TABLE` of acknowledged created tables;
//! - a weekly materialized view over spans, created before the workload starts.
//!
//! Writes are drawn from the plan's seed. Until every family of writes above has one
//! acknowledged write, every other write is of the first family that has none, and the plan
//! waits, before its first step, until each family has one. A family the coordinator never
//! acknowledges fails the plan with the last answer to a write of that family.
//!
//! Then, in an order drawn from the plan's seed, it:
//!
//! - upgrades every replica to the candidate build, one at a time;
//! - may restart one upgraded replica on the previous build (a rollback) and upgrade it again
//!   later;
//! - may stop one replica before the upgrades start and start it again on the previous build
//!   once the rest of its shard runs the candidate, or after the last upgrade when a rollback in
//!   its shard prevents that (a stale replica rejoining on the old binary);
//! - kills shard leaders with SIGKILL and starts them again;
//! - upgrades the coordinator last, as the upgrade guide prescribes.
//!
//! After every step, with the workload paused, the plan checks that:
//!
//! - every running replica of a shard applies up to the leader's commit index, reports no
//!   current apply error (`last_apply_error`) and answers `/readyz` with 200, except a lagging
//!   replica as described below;
//! - at that index, every running replica of the shard returns the same rows for the same
//!   queries, and lists the same recorded migrations;
//! - the shard leader lists no replica whose per-entry apply results differ from its own;
//! - every write the coordinator acknowledged is readable through the coordinator, and every
//!   score whose delete was acknowledged stays deleted;
//! - every acknowledged row update is visible through the coordinator, no row whose delete was
//!   acknowledged is readable, and no running replica lists a table whose `DROP TABLE` was
//!   acknowledged.
//!
//! A replica on the previous build may lag when its shard's leader runs the candidate. A leader
//! on Multi-Raft protocol version 3 sends a replica on an earlier protocol only the entries of
//! the baseline commands and the entries that leaders on earlier builds wrote, which carry no
//! `apply_level` key. At the first other entry, such as an `apply_local_http_write` entry that a
//! version 3 leader wrote, it sends only empty AppendEntries, so the replica stops there
//! instead of skipping the entry (see routed replication in `docs/operations/upgrades.md`).
//! Before the first entry of each of its terms that is outside the baseline set, such a leader
//! appends a `routed_replication_barrier` entry, and it sends that entry on the legacy action
//! once it is committed. The previous build does not know that command, so a replica on it that
//! is behind halts there and answers `/readyz` with 503, so the coordinator stops reading from
//! it. That covers a stale rejoin too: the replica first gets every entry the previous-build
//! leaders wrote while it was stopped. The plan accepts the lag of a previous-build replica in
//! one of two forms.
//!
//! Halted at the barrier, under a leader on either build (a halted replica stays halted until
//! its process restarts, whoever leads; the plan restarts a halted replica only to upgrade it,
//! since a halted replica never leads and so is never the target of a leader kill):
//!
//! - its `last_apply_error` starts with `index=<applied + 1> ` and names
//!   `unknown MultiRaftCmd op 'routed_replication_barrier'`, and its `apply_error_count` is at
//!   least 1;
//! - its commit index is strictly above its applied index (`committed > applied`) and at most
//!   the leader's commit index. Under rules (a)–(c) of `log_entry_goes_on_legacy_action`, a
//!   candidate leader sends baseline legacy-op entries not stamped above level 1 (rule a),
//!   committed barriers (rule b), and entries proposed by a previous-build leader without
//!   post-1.12.0 envelope keys (rule c) on the legacy action, so entries matching (a) or (c) after
//!   the barrier (as well as entries stored before a rollback or sent by a previous-build leader)
//!   can legitimately advance the halted replica's commit index past `applied + 1` while its
//!   applied index stays halted at the barrier;
//! - it answers `/readyz` with 503.
//!
//! Silent, under a candidate leader, only for a replica that the barrier cannot have reached,
//! as the steps and the statuses show:
//!
//! - the replica ran the candidate and was rolled back, and has not been in sync at a check
//!   since. It may have applied the barrier of the current term on the candidate, and it is
//!   held back from every entry once its shard has activated `span_parts_v1` (which needs every
//!   replica on the candidate, so only a rollback meets it); or
//! - the replica needs a snapshot: its last log index is below the leader's snapshot index, and
//!   a version 3 leader sends no snapshot to an earlier protocol;
//! - and its own commit index equals its applied index, and both are at or below the leader's
//!   commit index;
//! - it reports no current apply error and an `apply_error_count` of 0;
//! - it answers `/readyz`, with any status.
//!
//! In both forms, its indexes, the leader and the leader's commit index stay unchanged for
//! `LAG_HOLD`, so a replica that is still catching up is not excused; and its span rows and
//! recorded migrations, which the workload only adds to, are all held by a replica at the
//! leader's index, and the leader lists no replica whose apply results differ. A stale rejoin
//! and a leader kill leave a previous-build replica only the halted form (unless it needs a
//! snapshot): every entry outside the baseline set that it lacks either was written by a
//! previous-build leader, and reaches it, or comes from a candidate leader after that leader's
//! barrier.
//!
//! Such a replica is not compared row by row with the others, and the check that no replica
//! lists a dropped table skips it. The plan prints a line for each replica it excuses. A
//! previous-build replica that is at the leader's index gets every check. When both sides run
//! the same binary, no replica is excused.
//!
//! After the last step every process runs the candidate. The plan then stops the workload and
//! checks every shard and every acknowledged write once more. No replica may lag, and every
//! replica that lagged after an earlier step must have caught up to its shard's applied index
//! and pass every check above. This is the catch-up the upgrade guide promises once the replica
//! is upgraded.
//!
//! Environment:
//!
//! - `TRAJECTDB_MIXED_VERSION_PREVIOUS_BIN`: the previous release's `trajectdb` binary. The
//!   candidate is the binary built with this test.
//! - `TRAJECTDB_MIXED_VERSION_SEED`: seed of the first plan. Default: taken from the clock.
//! - `TRAJECTDB_MIXED_VERSION_PLANS`: number of plans; plan `k` uses the seed plus `k`.
//!   Default: 1.
//! - `TDB_STRICT_SKIPS=1`, or `TDB_REQUIRE_MIXED_VERSION=1`: fail instead of skipping when the
//!   previous binary is not set.
//!
//! The test against the previous release is `#[ignore]`, so a plain test run reports it as
//! ignored. The Rust gate workflow downloads the previous release's Linux binary and runs this
//! test with `--run-ignored ignored-only`, `TRAJECTDB_MIXED_VERSION_PREVIOUS_BIN` set to that
//! binary and `TDB_REQUIRE_MIXED_VERSION=1`.
//!
//! Each plan prints its seed and its steps before it starts. To repeat a failing plan, set
//! `TRAJECTDB_MIXED_VERSION_SEED` to its seed and `TRAJECTDB_MIXED_VERSION_PLANS=1`.
//!
//! Without a previous binary, one short plan still runs with the candidate on both sides, so the
//! driver itself runs with every test run.
//!
//! Limits:
//!
//! - A replica that lags silently after an in-place rollback (which `docs/operations/upgrades.md`
//!   forbids in production) can still answer `/readyz` with 200, so a previous-build coordinator
//!   can route a read to it and miss writes it has not applied yet. While the coordinator still
//!   runs the previous build and any shard has a silently lagging rolled-back replica, the
//!   acknowledged-write check verifies reads against the in-sync shard leaders instead of the
//!   previous coordinator (the candidate coordinator prefers shard leaders for reads via
//!   `leader_first_read_endpoints`, and `check_final` always checks through the upgraded
//!   coordinator with zero lagging replicas).
//! - Candidate builds adopt their highest apply level (`APPLY_LEVEL_MAX`) automatically once every
//!   voting replica of a shard runs the candidate and reports that level in the current term.
//!   Before all replicas of a shard have simultaneously run the candidate, the matrix verifies that
//!   no replica reports an `apply_level` above the highest level the previous build advertises;
//!   after the final step, once every replica runs the candidate, it verifies that every shard
//!   adopts `apply_level = APPLY_LEVEL_MAX`. In-process tests additionally
//!   cover `ShardRaftConfig::apply_level_max_override`, `preserve_downgrade`, snapshot level
//!   refusals, and clean apply halts on a simulated level-1 replica (`tests/e2e_apply_level_2_adoption.rs`
//!   and the `apply_level_*` tests in `src/cluster/multi_raft.rs`).
//! - Replicas are compared through the results of fixed queries, not through a checksum of their
//!   stored state. Multipart spans are compared through their `input_text`, not their context
//!   DAG head.
//! - No plan makes one replica miss a table that the others hold, so the matrix does not check a
//!   ClickHouse `INSERT ... FORMAT JSONEachRow` sent through a coordinator into a table that one
//!   follower lacks. The in-process Multi-Raft apply-divergence tests cover a replicated
//!   custom-table insert into such a table, not that ClickHouse insert path.
//! - The previous build must replicate the score delete flag (see the score delete note in the
//!   upgrade guide). The coordinator runs the previous build until the last step, and it is the
//!   coordinator that puts the flag into the Raft command. A coordinator build without the flag
//!   stores every acknowledged score delete as a live score on every replica, so the replicas
//!   still agree with each other, and the plan fails in the check that an acknowledged score
//!   delete stays deleted, at the first check after such a delete. The matrix cannot be used
//!   against such a build.
//! - A previous-build coordinator resends `ExecuteDdl` row mutations after an ambiguous propose
//!   attempt (such as a leader kill after replication and before reply), so an `ALTER TABLE ...
//!   UPDATE` acknowledged while the coordinator still runs the previous build can apply its suffix
//!   append once (`<id>_u`) or twice (`<id>_u_u`) behind a single 200. The oracle accepts either
//!   label for updates acknowledged by a previous-build coordinator (and lets deletes target those
//!   rows), while enforcing the exact `<id>_u` label once the coordinator runs the candidate.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::{self, JsonValue};

const PREVIOUS_BIN_ENV: &str = "TRAJECTDB_MIXED_VERSION_PREVIOUS_BIN";
const SEED_ENV: &str = "TRAJECTDB_MIXED_VERSION_SEED";
const PLANS_ENV: &str = "TRAJECTDB_MIXED_VERSION_PLANS";

/// Replicas per shard.
const REPLICAS: usize = 3;
/// Shards in a plan against the previous release.
const MATRIX_SHARDS: usize = 2;
const ADMIN_KEY: &str = "mixed-version-admin-key";
/// How long the workload runs after each step before the step is checked.
const SETTLE: Duration = Duration::from_millis(600);
/// How long a lagging previous-build replica, its shard's leader and the leader's commit index
/// must stay unchanged before the replica is excused from catching up.
const LAG_HOLD: Duration = Duration::from_secs(3);

/// Monday 2026-12-07 12:00 UTC, in nanoseconds. Spans start one hour apart from here, so the
/// weekly view gets several buckets.
const SPAN_BASE_NS: u64 = 1_796_644_800_000_000_000;
const HOUR_NS: u64 = 3_600_000_000_000;
const SPAN_TRACE_BASE: u128 = 0x6d76_0000_0000_0000_0000_0000_0000_0000;
const SCORE_TRACE_BASE: u128 = 0x6d77_0000_0000_0000_0000_0000_0000_0000;
const SPAN_ID_BASE: u64 = 0x6d76_0000_0000_0000;
const SCORES_INSERT_PATH: &str = "/?query=INSERT%20INTO%20scores%20FORMAT%20JSONEachRow";

const SETUP_STATEMENTS: [&str; 3] = [
    "CREATE TABLE IF NOT EXISTS mvm_rows (id Int64, shifted String, label String) ENGINE = MergeTree ORDER BY id",
    "CREATE TABLE IF NOT EXISTS mvm_weekly (week DateTime64(9), spans_in_week AggregateFunction(count)) ENGINE = AggregatingMergeTree() ORDER BY week",
    "CREATE MATERIALIZED VIEW mvm_weekly_mv TO mvm_weekly AS SELECT toStartOfInterval(start_ns, INTERVAL 1 WEEK) AS week, countState() AS spans_in_week FROM spans GROUP BY week",
];

/// Queries whose answers must be equal on every replica of a shard at the same applied index.
/// Each replica answers from its own data. Rows are compared as sorted lists. A build that
/// formats a stored value differently from another build also shows up as a difference; the
/// failure names the first differing row.
const REPLICA_QUERIES: [&str; 5] = [
    "SELECT trace_id, span_id, name, start_ns, input_text FROM spans ORDER BY trace_id, span_id LIMIT 1000000",
    "SELECT score_id, value_num FROM scores ORDER BY score_id LIMIT 1000000",
    "SELECT id, shifted, label FROM mvm_rows ORDER BY id LIMIT 1000000",
    "SELECT week, countMerge(spans_in_week) AS span_count FROM mvm_weekly GROUP BY week ORDER BY week",
    "SHOW TABLES",
];

/// Label of the per-replica list of recorded migration versions in a comparison.
const MIGRATIONS_ANSWER: &str = "GET /api/v1/admin/migrations (versions)";

/// Comparisons whose rows the workload only adds to: no write changes or removes a span or a
/// recorded migration. A lagging replica must hold a subset of an in-sync replica's rows here.
const APPEND_ONLY_ANSWERS: [&str; 2] = [REPLICA_QUERIES[0], MIGRATIONS_ANSWER];

static MATRIX_LOCK: Mutex<()> = Mutex::new(());
static USED_PORTS: Mutex<Vec<u16>> = Mutex::new(Vec::new());

type Rows = Vec<Vec<String>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Build {
    Previous,
    Candidate,
}

impl Build {
    fn name(self) -> &'static str {
        match self {
            Build::Previous => "previous",
            Build::Candidate => "candidate",
        }
    }
}

/// One step of a plan. Replicas are numbered `0..shards * REPLICAS`; replica `r` belongs to
/// shard `r / REPLICAS`. Every stop is a SIGKILL.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// Stop the replica and start it again on `build`.
    Restart { replica: usize, build: Build },
    /// Stop the replica. It stays down, and its shard keeps taking writes, until a later
    /// `Rejoin` starts it again.
    Stop { replica: usize },
    /// Start the stopped replica on `build`.
    Rejoin { replica: usize, build: Build },
    /// SIGKILL the shard's leader, wait for another leader when a quorum is left, and start the
    /// killed replica again on the build it ran.
    KillLeader { shard: usize },
    /// Stop the coordinator and start it again on `build`.
    RestartCoordinator { build: Build },
}

/// SplitMix64: a small seeded generator, so a seed always gives the same plan.
struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    /// A value in `0..n`, for `n > 0`.
    fn below(&mut self, n: usize) -> usize {
        (self.next_u64() % n as u64) as usize
    }

    fn chance(&mut self, percent: usize) -> bool {
        self.below(100) < percent
    }

    fn shuffle<T>(&mut self, items: &mut [T]) {
        for i in (1..items.len()).rev() {
            let j = self.below(i + 1);
            items.swap(i, j);
        }
    }
}

fn shard_replicas(shard: usize) -> std::ops::Range<usize> {
    shard * REPLICAS..(shard + 1) * REPLICAS
}

fn replica_name(replica: usize) -> String {
    format!("s{}_n{}", replica / REPLICAS, replica % REPLICAS + 1)
}

/// The steps of the plan for `seed`. Every replica ends on the candidate and the coordinator is
/// upgraded last.
fn plan_steps(seed: u64, shards: usize) -> Vec<Step> {
    let mut rng = SplitMix64(seed);
    let n = shards * REPLICAS;
    let mut order: Vec<usize> = (0..n).collect();
    rng.shuffle(&mut order);
    let stale = if rng.chance(50) {
        Some(order[rng.below(n)])
    } else {
        None
    };
    // A rollback to the previous release is only valid before every voting replica of that
    // replica's shard has simultaneously run the candidate (after which the shard may adopt
    // apply level 2 and cannot be rolled back in place to a level-1 binary).
    let mut shard_non_stale_seen = vec![0usize; shards];
    let mut rollback_candidates = Vec::new();
    for &r in &order {
        if Some(r) == stale {
            continue;
        }
        let s = r / REPLICAS;
        shard_non_stale_seen[s] += 1;
        let stale_in_shard = stale.is_some_and(|st| st / REPLICAS == s);
        if stale_in_shard || shard_non_stale_seen[s] < REPLICAS {
            rollback_candidates.push(r);
        }
    }
    let rollback_target = if rng.chance(50) && !rollback_candidates.is_empty() {
        Some(rollback_candidates[rng.below(rollback_candidates.len())])
    } else {
        None
    };

    let mut steps = Vec::new();
    let mut on_candidate = vec![false; n];
    let mut upgrade_last = Vec::new();
    let mut pending_rejoin = stale;
    if let Some(s) = stale {
        steps.push(Step::Stop { replica: s });
        upgrade_last.push(s);
    }
    for &r in &order {
        if rng.chance(25) {
            steps.push(Step::KillLeader {
                shard: rng.below(shards),
            });
        }
        if Some(r) == stale {
            continue;
        }
        steps.push(Step::Restart {
            replica: r,
            build: Build::Candidate,
        });
        on_candidate[r] = true;
        if rollback_target == Some(r) {
            steps.push(Step::Restart {
                replica: r,
                build: Build::Previous,
            });
            on_candidate[r] = false;
            upgrade_last.push(r);
        }
        if let Some(s) = pending_rejoin
            && shard_replicas(s / REPLICAS).all(|p| p == s || on_candidate[p])
        {
            steps.push(Step::Rejoin {
                replica: s,
                build: Build::Previous,
            });
            pending_rejoin = None;
        }
    }
    if let Some(s) = pending_rejoin {
        steps.push(Step::Rejoin {
            replica: s,
            build: Build::Previous,
        });
    }
    rng.shuffle(&mut upgrade_last);
    for r in upgrade_last {
        steps.push(Step::Restart {
            replica: r,
            build: Build::Candidate,
        });
    }
    steps.push(Step::RestartCoordinator {
        build: Build::Candidate,
    });
    steps
}

/// Replay `steps` on a model of the cluster and report the first step that breaks a rule of the
/// matrix.
fn check_plan(steps: &[Step], shards: usize) -> Result<(), String> {
    let n = shards * REPLICAS;
    let mut builds = vec![Build::Previous; n];
    let mut stopped = vec![false; n];
    let mut all_candidate_ever = vec![false; shards];
    let mut coordinator = Build::Previous;
    for (i, step) in steps.iter().enumerate() {
        if coordinator == Build::Candidate {
            return Err(format!("step {i} comes after the coordinator upgrade"));
        }
        match *step {
            Step::Restart { replica, build } => {
                if stopped[replica] {
                    return Err(format!("step {i} restarts stopped replica {replica}"));
                }
                let shard = replica / REPLICAS;
                if build == Build::Previous && all_candidate_ever[shard] {
                    return Err(format!(
                        "step {i} rolls replica {replica} back to Previous after every voter of \
                         shard {shard} already ran the candidate"
                    ));
                }
                builds[replica] = build;
                if shard_replicas(shard).all(|r| !stopped[r] && builds[r] == Build::Candidate) {
                    all_candidate_ever[shard] = true;
                }
            }
            Step::Stop { replica } => {
                if shard_replicas(replica / REPLICAS).any(|r| stopped[r]) {
                    return Err(format!("step {i} stops a second replica of one shard"));
                }
                stopped[replica] = true;
            }
            Step::Rejoin { replica, build } => {
                if !stopped[replica] {
                    return Err(format!("step {i} rejoins running replica {replica}"));
                }
                let shard = replica / REPLICAS;
                if build == Build::Previous && all_candidate_ever[shard] {
                    return Err(format!(
                        "step {i} rejoins replica {replica} on Previous after every voter of \
                         shard {shard} already ran the candidate"
                    ));
                }
                stopped[replica] = false;
                builds[replica] = build;
                if shard_replicas(shard).all(|r| !stopped[r] && builds[r] == Build::Candidate) {
                    all_candidate_ever[shard] = true;
                }
            }
            Step::KillLeader { shard } => {
                if shard >= shards {
                    return Err(format!("step {i} names shard {shard}"));
                }
            }
            Step::RestartCoordinator { build } => {
                if builds.contains(&Build::Previous) || stopped.contains(&true) {
                    return Err(format!(
                        "step {i} upgrades the coordinator before every replica runs the candidate"
                    ));
                }
                coordinator = build;
            }
        }
    }
    if coordinator != Build::Candidate {
        return Err("the coordinator never runs the candidate".to_string());
    }
    Ok(())
}

fn has_stale_rejoin(steps: &[Step]) -> bool {
    steps.iter().any(|s| {
        matches!(
            s,
            Step::Rejoin {
                build: Build::Previous,
                ..
            }
        )
    })
}

fn has_rollback(steps: &[Step]) -> bool {
    steps.iter().any(|s| {
        matches!(
            s,
            Step::Restart {
                build: Build::Previous,
                ..
            }
        )
    })
}

fn has_leader_kill(steps: &[Step]) -> bool {
    steps.iter().any(|s| matches!(s, Step::KillLeader { .. }))
}

/// The first seed whose one-shard plan has a stale rejoin, a rollback and a leader kill.
fn smoke_seed() -> u64 {
    (0..10_000u64)
        .find(|&seed| {
            let steps = plan_steps(seed, 1);
            has_stale_rejoin(&steps) && has_rollback(&steps) && has_leader_kill(&steps)
        })
        .expect("some seed below 10000 covers every kind of step")
}

fn loopback_addr() -> String {
    let mut used = USED_PORTS.lock().unwrap_or_else(|e| e.into_inner());
    loop {
        let port = TcpListener::bind("127.0.0.1:0")
            .and_then(|l| l.local_addr())
            .expect("bind an ephemeral port")
            .port();
        if !used.contains(&port) {
            used.push(port);
            return format!("127.0.0.1:{port}");
        }
    }
}

fn dechunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = data.windows(2).position(|w| w == b"\r\n") {
        let size = std::str::from_utf8(&data[..pos])
            .ok()
            .and_then(|s| usize::from_str_radix(s.split(';').next().unwrap_or("").trim(), 16).ok())
            .unwrap_or(0);
        data = &data[pos + 2..];
        if size == 0 || data.len() < size {
            break;
        }
        out.extend_from_slice(&data[..size]);
        data = &data[size..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

/// One HTTP/1.1 request. `None` when the peer cannot be reached or the answer is unreadable,
/// for example while the process is restarting.
fn http(addr: &str, method: &str, path: &str, auth: bool, body: &[u8]) -> Option<(u16, String)> {
    let socket: SocketAddr = addr.parse().ok()?;
    let mut stream = TcpStream::connect_timeout(&socket, Duration::from_secs(2)).ok()?;
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok()?;
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok()?;
    let auth_line = if auth {
        format!("Authorization: Bearer {ADMIN_KEY}\r\n")
    } else {
        String::new()
    };
    let head = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\nContent-Type: application/json\r\nContent-Length: {}\r\n{auth_line}\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).ok()?;
    stream.write_all(body).ok()?;
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).ok()?;
    let split = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let header = String::from_utf8_lossy(&raw[..split]).to_ascii_lowercase();
    let status = header.lines().next()?.split_whitespace().nth(1)?.parse().ok()?;
    let payload = &raw[split + 4..];
    let body = if header.contains("transfer-encoding: chunked") {
        dechunk(payload)
    } else {
        payload.to_vec()
    };
    Some((status, String::from_utf8_lossy(&body).into_owned()))
}

/// `POST` `body` to `path` with the admin key. `Err` carries the status and body of a refusal,
/// or says that no answer came.
fn post(addr: &str, path: &str, body: &str) -> Result<(), String> {
    match http(addr, "POST", path, true, body.as_bytes()) {
        Some((status, _)) if (200..300).contains(&status) => Ok(()),
        Some((status, text)) => Err(format!("HTTP {status}: {}", truncate(&text))),
        None => Err(format!("{addr}: no answer")),
    }
}

fn truncate(text: &str) -> &str {
    match text.char_indices().nth(600) {
        Some((i, _)) => &text[..i],
        None => text,
    }
}

fn query_body(sql: &str) -> String {
    let mut m = BTreeMap::new();
    m.insert("query".to_string(), JsonValue::String(sql.to_string()));
    JsonValue::Object(m).to_canonical_string()
}

/// Run a statement through `POST /api/v1/query`.
fn exec(addr: &str, sql: &str) -> Result<(), String> {
    let (status, text) = http(addr, "POST", "/api/v1/query", true, query_body(sql).as_bytes())
        .ok_or_else(|| format!("{addr}: no answer"))?;
    if status == 200 {
        Ok(())
    } else {
        Err(format!("HTTP {status}: {}", truncate(&text)))
    }
}

fn cell(v: &JsonValue) -> String {
    if let Some(s) = v.as_str() {
        return s.to_string();
    }
    if let Some(i) = v.as_i64() {
        return i.to_string();
    }
    if let Some(u) = v.as_u64() {
        return u.to_string();
    }
    v.to_canonical_string()
}

/// Rows of a query answer, each as its cells in column order, whether the server sends rows as
/// arrays or as objects.
fn query_rows(addr: &str, sql: &str) -> Result<Rows, String> {
    let (status, text) = http(addr, "POST", "/api/v1/query", true, query_body(sql).as_bytes())
        .ok_or_else(|| format!("{addr}: no answer"))?;
    if status != 200 {
        return Err(format!("{addr}: HTTP {status}: {}", truncate(&text)));
    }
    let v = json::parse(&text)
        .map_err(|e| format!("{addr}: invalid JSON ({e}): {}", truncate(&text)))?;
    let columns: Vec<String> = v
        .get("columns")
        .and_then(JsonValue::as_array)
        .map(|cols| {
            cols.iter()
                .map(|c| {
                    c.get("name")
                        .and_then(JsonValue::as_str)
                        .map_or_else(|| cell(c), str::to_string)
                })
                .collect()
        })
        .unwrap_or_default();
    let rows = v
        .get("rows")
        .and_then(JsonValue::as_array)
        .ok_or_else(|| format!("{addr}: no rows in {}", truncate(&text)))?;
    Ok(rows
        .iter()
        .map(|row| match row.as_array() {
            Some(cells) => cells.iter().map(cell).collect(),
            None => columns
                .iter()
                .map(|c| row.get(c).map(cell).unwrap_or_default())
                .collect(),
        })
        .collect())
}

/// First cell of every row.
fn column_set(addr: &str, sql: &str) -> Result<HashSet<String>, String> {
    Ok(query_rows(addr, sql)?
        .into_iter()
        .filter_map(|row| row.into_iter().next())
        .collect())
}

fn describe_difference(a: &[Vec<String>], b: &[Vec<String>]) -> String {
    let at = a
        .iter()
        .zip(b)
        .position(|(x, y)| x != y)
        .unwrap_or(a.len().min(b.len()));
    format!(
        "{} rows against {}; first difference at row {at}: {:?} against {:?}",
        a.len(),
        b.len(),
        a.get(at),
        b.get(at)
    )
}

/// Highest apply level a replica advertises: `apply_level_max`, else 1 for a build that lists
/// its supported commands but predates apply levels, else 0.
fn advertised_apply_level(status: &JsonValue) -> u64 {
    match status.get("apply_level_max").and_then(JsonValue::as_u64) {
        Some(level) if level > 0 => level,
        _ if status
            .get("supported_ops")
            .and_then(JsonValue::as_array)
            .is_some() =>
        {
            1
        }
        _ => 0,
    }
}

fn compact_status(status: &JsonValue) -> String {
    [
        "role",
        "current_term",
        "commit_index",
        "last_applied",
        "apply_error_count",
        "last_apply_error",
        "apply_level",
        "apply_level_max",
    ]
    .iter()
    .filter_map(|k| status.get(k).map(|v| format!("{k}={}", cell(v))))
    .collect::<Vec<_>>()
    .join(" ")
}

fn log_tail(log: &Path) -> String {
    let bytes = fs::read(log).unwrap_or_default();
    let start = bytes.len().saturating_sub(2000);
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

/// Start `cmd` with its output appended to `log`. Settings come only from the command line: the
/// child inherits no `TRAJECTDB_*` variable.
fn launch(mut cmd: Command, log: &Path, what: &str) -> Child {
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("TRAJECTDB_") {
            cmd.env_remove(key);
        }
    }
    let out = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(log)
        .unwrap_or_else(|e| panic!("open {}: {e}", log.display()));
    let err = out.try_clone().expect("clone the log handle");
    cmd.stdout(Stdio::from(out)).stderr(Stdio::from(err));
    cmd.spawn().unwrap_or_else(|e| panic!("start {what}: {e}"))
}

fn wait_healthy(child: &mut Child, addr: &str, what: &str, log: &Path) {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            panic!("{what} exited with {status}: {}", log_tail(log));
        }
        if http(addr, "GET", "/health", false, b"").is_some_and(|(st, _)| st == 200) {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{what} did not answer /health within 90 s: {}",
            log_tail(log)
        );
        thread::sleep(Duration::from_millis(50));
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ScoreState {
    /// The upsert was acknowledged and no delete was sent.
    Live,
    /// The delete was acknowledged.
    Deleted,
    /// A write for this score got no acknowledgement, so either outcome is allowed.
    Uncertain,
}

/// What the writes sent after an acknowledged `mvm_rows` insert leave of that row.
#[derive(Clone, Debug, PartialEq, Eq)]
enum RowState {
    /// Every write was acknowledged and the row holds this label.
    Label(String),
    /// An update was acknowledged while the coordinator ran a previous build, which may resend a
    /// non-idempotent `ALTER TABLE ... UPDATE` after an ambiguous attempt and apply the suffix
    /// append once or twice behind a single 200.
    LabelAtLeastOnce(String, String),
    /// An update got no acknowledgement, so the row holds the old or the new label.
    LabelUncertain,
    /// The delete was acknowledged.
    Deleted,
    /// A delete got no acknowledgement, so the row may or may not exist.
    Uncertain,
}

/// Writes the coordinator acknowledged.
#[derive(Clone, Default)]
struct Acked {
    spans: Vec<String>,
    /// Acknowledged spans whose input message carries `parts`.
    multipart_spans: usize,
    /// `id` of each acknowledged `mvm_rows` insert, with what later writes leave of the row.
    rows: BTreeMap<u64, RowState>,
    /// Acknowledged `ALTER TABLE mvm_rows UPDATE` statements.
    row_updates: usize,
    /// Acknowledged `ALTER TABLE mvm_rows DELETE` statements.
    row_deletes: usize,
    /// `n` of each acknowledged migration, which creates table `mvm_mig_<n>`.
    migrations: Vec<u64>,
    /// `n` of each acknowledged `CREATE TABLE mvm_ddl_<n>`.
    ddl: Vec<u64>,
    /// `n` of each `DROP TABLE mvm_ddl_<n>` sent, and whether it was acknowledged.
    drops: BTreeMap<u64, bool>,
    /// Score ID to its trace ID and state.
    scores: BTreeMap<String, (String, ScoreState)>,
    score_deletes: usize,
    /// For each kind of write ([`WriteKind::name`]), the answer to the last write of that kind
    /// the coordinator did not acknowledge.
    last_refusals: BTreeMap<&'static str, String>,
    /// For each kind of write ([`WriteKind::name`]), how many writes of that kind the
    /// coordinator did not acknowledge.
    refusal_counts: BTreeMap<&'static str, usize>,
}

impl Acked {
    /// Every family of writes a plan must exercise, with the kind of write that feeds it and the
    /// number of acknowledged writes in it. The order puts each kind after the kinds whose
    /// acknowledged writes it needs as targets (an inserted row, a live score, a created table).
    fn families(&self) -> [(&'static str, WriteKind, usize); 10] {
        let scores = self
            .scores
            .values()
            .filter(|(_, state)| *state != ScoreState::Uncertain)
            .count();
        let drops = self.drops.values().filter(|&&ok| ok).count();
        [
            ("spans", WriteKind::Span, self.spans.len()),
            ("multipart spans", WriteKind::Span, self.multipart_spans),
            ("custom-table inserts", WriteKind::InsertRow, self.rows.len()),
            ("custom-table updates", WriteKind::UpdateRow, self.row_updates),
            ("custom-table deletes", WriteKind::DeleteRow, self.row_deletes),
            ("migrations", WriteKind::Migration, self.migrations.len()),
            ("CREATE TABLE statements", WriteKind::CreateTable, self.ddl.len()),
            ("DROP TABLE statements", WriteKind::DropTable, drops),
            ("score writes", WriteKind::UpsertScore, scores),
            ("score deletes", WriteKind::DeleteScore, self.score_deletes),
        ]
    }

    /// The first family in [`Self::families`] with no acknowledged write, and its kind of write.
    fn first_unacknowledged(&self) -> Option<(&'static str, WriteKind)> {
        self.families()
            .into_iter()
            .find(|&(_, _, count)| count == 0)
            .map(|(family, kind, _)| (family, kind))
    }

    fn refused(&mut self, kind: WriteKind, answer: String) {
        *self.refusal_counts.entry(kind.name()).or_insert(0) += 1;
        self.last_refusals.insert(kind.name(), answer);
    }

    /// Each family in [`Self::families`] with its number of acknowledged writes.
    fn family_counts(&self) -> Vec<(&'static str, usize)> {
        self.families()
            .iter()
            .map(|&(family, _, count)| (family, count))
            .collect()
    }

    /// What the coordinator last answered to a write of `kind` that it did not acknowledge.
    fn refusal_note(&self, kind: WriteKind) -> String {
        match self.last_refusals.get(kind.name()) {
            Some(answer) => format!(
                "the last {} write it did not acknowledge got: {answer}",
                kind.name()
            ),
            None => format!("no {} write was sent and left unacknowledged", kind.name()),
        }
    }
}

/// Kind of write the workload sends. Each feeds the families listed by [`Acked::families`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum WriteKind {
    Span,
    InsertRow,
    UpsertScore,
    DeleteScore,
    Migration,
    CreateTable,
    UpdateRow,
    DeleteRow,
    DropTable,
}

impl WriteKind {
    /// A kind drawn with the workload's weights, out of 120.
    fn draw(rng: &mut SplitMix64) -> Self {
        match rng.below(120) {
            0..35 => Self::Span,
            35..58 => Self::InsertRow,
            58..73 => Self::UpsertScore,
            73..83 => Self::DeleteScore,
            83..92 => Self::Migration,
            92..100 => Self::CreateTable,
            100..108 => Self::UpdateRow,
            108..114 => Self::DeleteRow,
            _ => Self::DropTable,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Span => "OTLP span",
            Self::InsertRow => "custom-table insert",
            Self::UpsertScore => "score upsert",
            Self::DeleteScore => "score delete",
            Self::Migration => "migration",
            Self::CreateTable => "CREATE TABLE",
            Self::UpdateRow => "ALTER TABLE ... UPDATE",
            Self::DeleteRow => "ALTER TABLE ... DELETE",
            Self::DropTable => "DROP TABLE",
        }
    }
}

fn record(acked: &Mutex<Acked>, update: impl FnOnce(&mut Acked)) {
    let mut guard = acked.lock().unwrap_or_else(|e| e.into_inner());
    update(&mut guard);
}

fn upsert_score(coord: &str, n: u64, acked: &Mutex<Acked>) {
    let score_id = format!("mvs_{n}");
    let trace_id = format!("{:032x}", SCORE_TRACE_BASE + u128::from(n));
    let value = [0.25, 0.5, 0.75][(n % 3) as usize];
    let row = format!(
        r#"{{"score_id":"{score_id}","trace_id":"{trace_id}","name":"quality","value_num":{value},"_version":{n}}}"#
    );
    let result = post(coord, SCORES_INSERT_PATH, &format!("{row}\n"));
    record(acked, |a| {
        let state = match result {
            Ok(()) => ScoreState::Live,
            Err(answer) => {
                a.refused(WriteKind::UpsertScore, answer);
                ScoreState::Uncertain
            }
        };
        a.scores.insert(score_id, (trace_id, state));
    });
}

fn delete_score(coord: &str, rng: &mut SplitMix64, n: u64, acked: &Mutex<Acked>) {
    let mut live: Vec<(String, String)> = {
        let a = acked.lock().unwrap_or_else(|e| e.into_inner());
        a.scores
            .iter()
            .filter(|(_, (_, state))| *state == ScoreState::Live)
            .map(|(id, (trace, _))| (id.clone(), trace.clone()))
            .collect()
    };
    if live.is_empty() {
        upsert_score(coord, n, acked);
        return;
    }
    let (score_id, trace_id) = live.swap_remove(rng.below(live.len()));
    let row = format!(
        r#"{{"score_id":"{score_id}","trace_id":"{trace_id}","name":"quality","value_num":0.5,"_version":{n},"is_deleted":1}}"#
    );
    let result = post(coord, SCORES_INSERT_PATH, &format!("{row}\n"));
    record(acked, |a| {
        let state = match result {
            Ok(()) => {
                a.score_deletes += 1;
                ScoreState::Deleted
            }
            Err(answer) => {
                a.refused(WriteKind::DeleteScore, answer);
                ScoreState::Uncertain
            }
        };
        a.scores.insert(score_id, (trace_id, state));
    });
}

fn obj(fields: Vec<(&str, JsonValue)>) -> JsonValue {
    JsonValue::Object(
        fields
            .into_iter()
            .map(|(k, v)| (k.to_string(), v))
            .collect(),
    )
}

fn jstr(s: &str) -> JsonValue {
    JsonValue::String(s.to_string())
}

fn string_attribute(key: &str, value: &str) -> JsonValue {
    obj(vec![
        ("key", jstr(key)),
        ("value", obj(vec![("stringValue", jstr(value))])),
    ])
}

/// An OTLP JSON request with one span. With `multipart`, the span carries a
/// `gen_ai.input.messages` message whose text is only in its `parts`.
fn otlp_span_body(n: u64, trace_id: &str, span_id: &str, multipart: bool) -> String {
    let start = SPAN_BASE_NS + n * HOUR_NS;
    let mut attributes = Vec::new();
    if multipart {
        let message = obj(vec![
            ("role", jstr("user")),
            (
                "parts",
                JsonValue::Array(vec![obj(vec![
                    ("type", jstr("text")),
                    ("content", jstr(&format!("mixed-version prompt {n}"))),
                ])]),
            ),
        ]);
        let messages = JsonValue::Array(vec![message]).to_canonical_string();
        attributes.push(string_attribute("gen_ai.input.messages", &messages));
    }
    let span = obj(vec![
        ("traceId", jstr(trace_id)),
        ("spanId", jstr(span_id)),
        ("name", jstr(&format!("mv_span_{n}"))),
        ("startTimeUnixNano", jstr(&start.to_string())),
        ("endTimeUnixNano", jstr(&(start + 500_000).to_string())),
        ("attributes", JsonValue::Array(attributes)),
    ]);
    let resource = obj(vec![(
        "attributes",
        JsonValue::Array(vec![string_attribute("service.name", "mixed-version")]),
    )]);
    let scope_spans = obj(vec![("spans", JsonValue::Array(vec![span]))]);
    let resource_spans = obj(vec![
        ("resource", resource),
        ("scopeSpans", JsonValue::Array(vec![scope_spans])),
    ]);
    obj(vec![("resourceSpans", JsonValue::Array(vec![resource_spans]))]).to_canonical_string()
}

fn insert_row(coord: &str, n: u64, acked: &Mutex<Acked>) {
    // Interval arithmetic and CAST run again on every replica when the entry applies.
    let months = 1 + n % 12;
    let hours = ["1", "1.5", "0.25", "2"][(n % 4) as usize];
    let sql = format!(
        "INSERT INTO mvm_rows (id, shifted, label) VALUES ({n}, formatDateTime(toDateTime('2026-01-31 13:45:10') + INTERVAL {months} MONTH + {hours} * INTERVAL 1 HOUR, '%F %T'), CAST({n} AS String))"
    );
    let result = exec(coord, &sql);
    record(acked, |a| match result {
        Ok(()) => {
            a.rows.insert(n, RowState::Label(n.to_string()));
        }
        Err(answer) => a.refused(WriteKind::InsertRow, answer),
    });
}

/// `ALTER TABLE mvm_rows UPDATE` of one acknowledged row that no update or delete was sent
/// for. Every replica evaluates the expression again when it applies the entry. The update
/// appends to the label, so a replica that applies the entry twice also differs.
fn update_row(
    coord: &str,
    rng: &mut SplitMix64,
    n: u64,
    coord_is_previous: &AtomicBool,
    acked: &Mutex<Acked>,
) {
    let targets: Vec<u64> = {
        let a = acked.lock().unwrap_or_else(|e| e.into_inner());
        a.rows
            .iter()
            .filter(|(id, state)| **state == RowState::Label(id.to_string()))
            .map(|(id, _)| *id)
            .collect()
    };
    if targets.is_empty() {
        insert_row(coord, n, acked);
        return;
    }
    let id = targets[rng.below(targets.len())];
    let sql = format!("ALTER TABLE mvm_rows UPDATE label = concat(label, '_u') WHERE id = {id}");
    let sent_to_previous = coord_is_previous.load(Ordering::SeqCst);
    let result = exec(coord, &sql);
    record(acked, |a| {
        let state = match result {
            Ok(()) => {
                a.row_updates += 1;
                if sent_to_previous {
                    RowState::LabelAtLeastOnce(format!("{id}_u"), format!("{id}_u_u"))
                } else {
                    RowState::Label(format!("{id}_u"))
                }
            }
            Err(answer) => {
                a.refused(WriteKind::UpdateRow, answer);
                RowState::LabelUncertain
            }
        };
        a.rows.insert(id, state);
    });
}

/// `ALTER TABLE mvm_rows DELETE` of one acknowledged row whose label is known.
fn delete_row(coord: &str, rng: &mut SplitMix64, n: u64, acked: &Mutex<Acked>) {
    let targets: Vec<u64> = {
        let a = acked.lock().unwrap_or_else(|e| e.into_inner());
        a.rows
            .iter()
            .filter(|(_, state)| {
                matches!(state, RowState::Label(_) | RowState::LabelAtLeastOnce(_, _))
            })
            .map(|(id, _)| *id)
            .collect()
    };
    if targets.is_empty() {
        insert_row(coord, n, acked);
        return;
    }
    let id = targets[rng.below(targets.len())];
    let result = exec(coord, &format!("ALTER TABLE mvm_rows DELETE WHERE id = {id}"));
    record(acked, |a| {
        let state = match result {
            Ok(()) => {
                a.row_deletes += 1;
                RowState::Deleted
            }
            Err(answer) => {
                a.refused(WriteKind::DeleteRow, answer);
                RowState::Uncertain
            }
        };
        a.rows.insert(id, state);
    });
}

fn create_table(coord: &str, n: u64, acked: &Mutex<Acked>) {
    let sql = format!("CREATE TABLE mvm_ddl_{n} (k Int64) ENGINE = MergeTree ORDER BY k");
    let result = exec(coord, &sql);
    record(acked, |a| match result {
        Ok(()) => a.ddl.push(n),
        Err(answer) => a.refused(WriteKind::CreateTable, answer),
    });
}

/// `DROP TABLE` of one table that an acknowledged `CREATE TABLE` made and no drop was sent for.
fn drop_table(coord: &str, rng: &mut SplitMix64, n: u64, acked: &Mutex<Acked>) {
    let targets: Vec<u64> = {
        let a = acked.lock().unwrap_or_else(|e| e.into_inner());
        a.ddl
            .iter()
            .copied()
            .filter(|k| !a.drops.contains_key(k))
            .collect()
    };
    if targets.is_empty() {
        create_table(coord, n, acked);
        return;
    }
    let k = targets[rng.below(targets.len())];
    let result = exec(coord, &format!("DROP TABLE mvm_ddl_{k}"));
    record(acked, |a| {
        let dropped = match result {
            Ok(()) => true,
            Err(answer) => {
                a.refused(WriteKind::DropTable, answer);
                false
            }
        };
        a.drops.insert(k, dropped);
    });
}

/// An OTLP span through the coordinator. With `multipart`, its input message text is only in its
/// `parts`.
fn send_span(coord: &str, n: u64, multipart: bool, acked: &Mutex<Acked>) {
    let trace_id = format!("{:032x}", SPAN_TRACE_BASE + u128::from(n));
    let span_id = format!("{:016x}", SPAN_ID_BASE + n);
    let result = post(coord, "/v1/traces", &otlp_span_body(n, &trace_id, &span_id, multipart));
    record(acked, |a| match result {
        Ok(()) => {
            a.spans.push(span_id);
            if multipart {
                a.multipart_spans += 1;
            }
        }
        Err(answer) => a.refused(WriteKind::Span, answer),
    });
}

/// A migration that creates table `mvm_mig_<n>`, recorded through the coordinator.
fn record_migration(coord: &str, n: u64, acked: &Mutex<Acked>) {
    let body = format!(
        r#"{{"version":"20261215_{n:06}","name":"mixed_version_{n}","statements":["CREATE TABLE mvm_mig_{n} (k Int64) ENGINE = MergeTree ORDER BY k"]}}"#
    );
    let result = post(coord, "/api/v1/admin/migrations/record", &body);
    record(acked, |a| match result {
        Ok(()) => a.migrations.push(n),
        Err(answer) => a.refused(WriteKind::Migration, answer),
    });
}

/// Send write number `n` through the coordinator and record it when it is acknowledged.
///
/// Until every family of [`Acked::families`] has an acknowledged write, every odd-numbered
/// write is of the first family that has none (a span sent this way is multipart), so a plan
/// covers every family however few writes fit into its run. Every other write is drawn from
/// the seed with the workload's weights.
fn write_one(
    coord: &str,
    rng: &mut SplitMix64,
    n: u64,
    coord_is_previous: &AtomicBool,
    acked: &Mutex<Acked>,
) {
    let unacknowledged = acked
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .first_unacknowledged();
    let (kind, multipart) = match unacknowledged {
        Some((_, kind)) if !n.is_multiple_of(2) => (kind, true),
        _ => (WriteKind::draw(rng), n.is_multiple_of(2)),
    };
    match kind {
        WriteKind::Span => send_span(coord, n, multipart, acked),
        WriteKind::InsertRow => insert_row(coord, n, acked),
        WriteKind::UpsertScore => upsert_score(coord, n, acked),
        WriteKind::DeleteScore => delete_score(coord, rng, n, acked),
        WriteKind::Migration => record_migration(coord, n, acked),
        WriteKind::CreateTable => create_table(coord, n, acked),
        WriteKind::UpdateRow => update_row(coord, rng, n, coord_is_previous, acked),
        WriteKind::DeleteRow => delete_row(coord, rng, n, acked),
        WriteKind::DropTable => drop_table(coord, rng, n, acked),
    }
}

/// A background writer that sends one write at a time through the coordinator.
struct Workload {
    run: Arc<AtomicBool>,
    busy: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    acked: Arc<Mutex<Acked>>,
    thread: Option<JoinHandle<()>>,
}

impl Workload {
    fn start(coord: String, seed: u64, coord_is_previous: Arc<AtomicBool>) -> Self {
        let run = Arc::new(AtomicBool::new(true));
        let busy = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let acked = Arc::new(Mutex::new(Acked::default()));
        let thread = {
            let (run, busy, stop, acked) = (run.clone(), busy.clone(), stop.clone(), acked.clone());
            thread::spawn(move || {
                let mut rng = SplitMix64(seed ^ 0x776f_726b_6c6f_6164);
                let mut n = 0u64;
                while !stop.load(Ordering::SeqCst) {
                    // `busy` is set before `run` is read, so `pause` never returns while a
                    // write that saw `run` set is still in flight.
                    busy.store(true, Ordering::SeqCst);
                    if run.load(Ordering::SeqCst) {
                        n += 1;
                        write_one(&coord, &mut rng, n, &coord_is_previous, &acked);
                    }
                    busy.store(false, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(25));
                }
            })
        };
        Workload {
            run,
            busy,
            stop,
            acked,
            thread: Some(thread),
        }
    }

    /// Stop sending writes and wait for the write in flight, if any.
    fn pause(&self) {
        self.run.store(false, Ordering::SeqCst);
        while self.busy.load(Ordering::SeqCst) {
            thread::sleep(Duration::from_millis(5));
        }
    }

    fn resume(&self) {
        self.run.store(true, Ordering::SeqCst);
    }

    fn acknowledged(&self) -> Acked {
        self.acked.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Wait, with the workload running, until the coordinator has acknowledged at least one write
    /// of every family in [`Acked::families`], so that every plan exercises each family while
    /// every process still runs the previous build, whatever the throughput of the run. A family
    /// that gets no acknowledged write within the bound fails the plan with the last answer to a
    /// write of its kind.
    fn wait_for_every_family(&self, label: &str) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let acked = self.acknowledged();
            let Some((family, kind)) = acked.first_unacknowledged() else {
                return;
            };
            assert!(
                Instant::now() < deadline,
                "{label}: within 60 s the coordinator acknowledged no {family}; {}",
                acked.refusal_note(kind)
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn stop_thread(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }

    fn finish(mut self) -> Acked {
        self.stop_thread();
        self.acknowledged()
    }
}

impl Drop for Workload {
    fn drop(&mut self) {
        self.stop_thread();
    }
}

/// A running previous-build replica that has stopped below its leader's commit index (see the
/// top of this file).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Lagging {
    replica: usize,
    /// The replica's applied index.
    applied: u64,
    /// Whether it halted at a routed-replication barrier. Otherwise it lags silently, with its
    /// commit index equal to its applied index.
    halted: bool,
}

/// Message with which the previous build halts apply at a routed-replication barrier, in its
/// `last_apply_error` after `index=<index> term=<term>: `.
const BARRIER_HALT_ERROR: &str = "unknown MultiRaftCmd op 'routed_replication_barrier'";

/// One state of a shard in which every running replica is at the leader's commit index, except
/// replicas that may lag (see the top of this file).
#[derive(Clone, Debug, PartialEq, Eq)]
struct Converged {
    leader: usize,
    /// The leader's commit index.
    index: u64,
    /// Running replicas that have committed and applied exactly `index`.
    in_sync: Vec<usize>,
    lagging: Vec<Lagging>,
}

impl Converged {
    fn is_lagging(&self, r: usize) -> bool {
        self.lagging.iter().any(|l| l.replica == r)
    }

    /// Whether replica `r` lags halted at a routed-replication barrier.
    fn is_halted(&self, r: usize) -> bool {
        self.lagging.iter().any(|l| l.replica == r && l.halted)
    }
}

/// Shard replicas and a coordinator, each running the previous or the candidate build.
struct Cluster {
    dir: PathBuf,
    previous: PathBuf,
    candidate: PathBuf,
    shards: usize,
    keys: PathBuf,
    http: Vec<String>,
    raft: Vec<String>,
    procs: Vec<Option<Child>>,
    builds: Vec<Build>,
    /// Per replica, whether it was rolled back from the candidate and has not been in sync at a
    /// check or run the candidate since, so it may lag silently (see the top of this file): it
    /// may have applied the current term's routed-replication barrier on the candidate.
    rollback_lag: Vec<bool>,
    /// Per shard, whether every replica of the shard has ever been up on the candidate at the
    /// same time (the earliest point at which voter-gated adoption may advance `apply_level`).
    all_upgraded_seen: Vec<bool>,
    /// Highest apply level the previous build advertises, read while every replica still runs it.
    /// A shard of previous-build replicas reaches this level on its own, so no replica may report
    /// a higher one before every replica of its shard has run the candidate.
    previous_level_max: u64,
    coord_addr: String,
    coord: Option<Child>,
    /// `true` while the coordinator runs a previous build different from the candidate.
    coord_is_previous: Arc<AtomicBool>,
}

impl Cluster {
    fn start(previous: &Path, candidate: &Path, shards: usize, seed: u64) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_mixed_version_{}_{seed}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&dir).expect("create the plan directory");
        fs::create_dir_all(dir.join("coordinator_state"))
            .expect("create the coordinator state directory");
        let keys = dir.join("api_keys.txt");
        fs::write(&keys, format!("admin:{ADMIN_KEY}\n")).expect("write the API keys file");
        let n = shards * REPLICAS;
        let mut cluster = Cluster {
            dir,
            previous: previous.to_path_buf(),
            candidate: candidate.to_path_buf(),
            shards,
            keys,
            http: (0..n).map(|_| loopback_addr()).collect(),
            raft: (0..n).map(|_| loopback_addr()).collect(),
            procs: (0..n).map(|_| None).collect(),
            builds: vec![Build::Previous; n],
            rollback_lag: vec![false; n],
            all_upgraded_seen: vec![previous == candidate; shards],
            previous_level_max: 1,
            coord_addr: loopback_addr(),
            coord: None,
            coord_is_previous: Arc::new(AtomicBool::new(previous != candidate)),
        };
        for r in 0..n {
            cluster.spawn_replica(r, Build::Previous);
        }
        for r in 0..n {
            cluster.wait_replica_healthy(r);
        }
        cluster.spawn_coordinator(Build::Previous);
        cluster
    }

    fn bin(&self, build: Build) -> &Path {
        match build {
            Build::Previous => &self.previous,
            Build::Candidate => &self.candidate,
        }
    }

    fn log_path(&self, name: &str) -> PathBuf {
        self.dir.join(format!("{name}.log"))
    }

    fn live_in(&self, shard: usize) -> Vec<usize> {
        shard_replicas(shard)
            .filter(|&r| self.procs[r].is_some())
            .collect()
    }

    fn spawn_replica(&mut self, r: usize, build: Build) {
        let shard = r / REPLICAS;
        let peers = shard_replicas(shard)
            .map(|p| format!("{}={}", p % REPLICAS + 1, self.raft[p]))
            .collect::<Vec<_>>()
            .join(",");
        let name = replica_name(r);
        let mut cmd = Command::new(self.bin(build));
        cmd.arg("serve")
            .arg("--data")
            .arg(self.dir.join(&name))
            .arg("--api-keys-file")
            .arg(&self.keys)
            .args([
                "--bind",
                &self.http[r],
                "--workers",
                "4",
                "--drain-secs",
                "0",
                "--scrub-interval-secs",
                "0",
                "--wal-fsync-every",
                "1",
                "--multi-raft-shard-id",
                &shard.to_string(),
                "--multi-raft-node-id",
                &(r % REPLICAS + 1).to_string(),
                "--multi-raft-bind",
                &self.raft[r],
                "--multi-raft-peers",
                &peers,
                "--multi-raft-heartbeat-ms",
                "50",
                "--multi-raft-election-timeout-ms",
                "400",
            ]);
        let what = format!("replica {r} ({})", build.name());
        let child = launch(cmd, &self.log_path(&name), &what);
        self.procs[r] = Some(child);
        self.builds[r] = build;
    }

    fn wait_replica_healthy(&mut self, r: usize) {
        let log = self.log_path(&replica_name(r));
        let what = format!("replica {r} ({})", self.builds[r].name());
        let child = self.procs[r].as_mut().expect("the replica is running");
        wait_healthy(child, &self.http[r], &what, &log);
    }

    fn stop_replica(&mut self, r: usize) {
        if let Some(mut child) = self.procs[r].take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }

    fn spawn_coordinator(&mut self, build: Build) {
        let spec = (0..self.shards)
            .map(|shard| {
                let members = shard_replicas(shard)
                    .map(|r| {
                        format!(
                            "{}@http://{}|{}",
                            r % REPLICAS + 1,
                            self.http[r],
                            self.raft[r]
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("+");
                format!("{shard}={members}")
            })
            .collect::<Vec<_>>()
            .join(",");
        let mut cmd = Command::new(self.bin(build));
        // Both builds of the coordinator share one state directory inside the plan directory,
        // so it is removed with the plan and kept with the logs when the plan fails.
        cmd.arg("coordinator")
            .arg("--api-keys-file")
            .arg(&self.keys)
            .arg("--state-dir")
            .arg(self.dir.join("coordinator_state"))
            .args([
                "--bind",
                &self.coord_addr,
                "--multi-raft-shards",
                &spec,
                "--workers",
                "8",
                "--drain-secs",
                "0",
            ]);
        let log = self.log_path("coordinator");
        let what = format!("coordinator ({})", build.name());
        self.coord = Some(launch(cmd, &log, &what));
        let child = self.coord.as_mut().expect("the coordinator is running");
        wait_healthy(child, &self.coord_addr, &what, &log);
    }

    fn status(&self, r: usize) -> Option<JsonValue> {
        let shard = r / REPLICAS;
        let path = format!("/raft/group/{shard}/status");
        let (status, body) = http(&self.raft[r], "GET", &path, false, b"")?;
        if status != 200 {
            return None;
        }
        json::parse(&body).ok()
    }

    /// The running replica of `shard` that reports itself leader in the highest term.
    fn leader_of(&self, shard: usize) -> Option<usize> {
        self.live_in(shard)
            .into_iter()
            .filter_map(|r| {
                let st = self.status(r)?;
                let leader = st
                    .get("role")
                    .and_then(JsonValue::as_str)
                    .is_some_and(|role| role.eq_ignore_ascii_case("LEADER"));
                let term = st
                    .get("current_term")
                    .and_then(JsonValue::as_u64)
                    .unwrap_or(0);
                leader.then_some((term, r))
            })
            .max()
            .map(|(_, r)| r)
    }

    fn wait_for_leader(&self, shard: usize, label: &str) -> usize {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            if let Some(leader) = self.leader_of(shard) {
                return leader;
            }
            assert!(
                Instant::now() < deadline,
                "{label}: shard {shard} has no leader: {}",
                self.describe_shard(shard)
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn describe_shard(&self, shard: usize) -> String {
        shard_replicas(shard)
            .map(|r| {
                let state = if self.procs[r].is_some() {
                    "running"
                } else {
                    "stopped"
                };
                let status = self
                    .status(r)
                    .map_or_else(|| "no status".to_string(), |st| compact_status(&st));
                format!("replica {r} ({}, {state}): {status}", self.builds[r].name())
            })
            .collect::<Vec<_>>()
            .join("; ")
    }

    /// Whether running replica `r`, with status `st`, may lag silently behind `leader`, whose
    /// status is `leader_st`: it runs the previous build, the leader runs the candidate, the two
    /// builds are different binaries, and the leader's routed-replication barrier cannot have
    /// reached it. That is so only when it was rolled back and has not been in sync since
    /// (`rollback_lag`), or when it needs a snapshot, which a leader on Multi-Raft protocol
    /// version 3 never sends to an earlier protocol: its last log index (snapshot index plus log
    /// length) is below the leader's snapshot index (see the top of this file).
    fn silent_lag_allowed(
        &self,
        r: usize,
        st: &JsonValue,
        leader: usize,
        leader_st: &JsonValue,
    ) -> bool {
        let field = |v: &JsonValue, key: &str| v.get(key).and_then(JsonValue::as_u64);
        let last_log_index = field(st, "snapshot_index")
            .zip(field(st, "log_len"))
            .map(|(snapshot, len)| snapshot + len);
        let needs_snapshot = last_log_index
            .zip(field(leader_st, "snapshot_index"))
            .is_some_and(|(last, leader_snapshot)| last < leader_snapshot);
        self.previous != self.candidate
            && self.builds[r] == Build::Previous
            && self.builds[leader] == Build::Candidate
            && (self.rollback_lag[r] || needs_snapshot)
    }

    /// Whether running replica `r`, with status `st`, has halted at a routed-replication
    /// barrier: it runs the previous build, which is a different binary from the candidate, and
    /// its apply stopped at the entry after its applied index with [`BARRIER_HALT_ERROR`]. Under
    /// rules (a)–(c) of `log_entry_goes_on_legacy_action`, a candidate leader sends baseline
    /// legacy-op entries not stamped above level 1 (rule a), committed barriers (rule b), and
    /// entries proposed by a previous-build leader without post-1.12.0 envelope keys (rule c) on
    /// the legacy action; entries matching (a) or (c) after the barrier (as well as entries
    /// stored before a rollback or sent by a previous-build leader) can advance the halted
    /// replica's commit index past `applied + 1`, so any `committed > applied` (bounded by
    /// `committed <= leader_commit` in [`Self::converged_index`]) is accepted while apply remains
    /// halted at `applied + 1`.
    fn halted_at_barrier(&self, r: usize, st: &JsonValue, applied: u64, committed: u64) -> bool {
        if self.previous == self.candidate || self.builds[r] != Build::Previous {
            return false;
        }
        let last_error = st
            .get("last_apply_error")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let error_count = st
            .get("apply_error_count")
            .and_then(JsonValue::as_u64)
            .unwrap_or(0);
        committed > applied
            && error_count >= 1
            && last_error.starts_with(&format!("index={} ", applied + 1))
            && last_error.contains(BARRIER_HALT_ERROR)
    }

    /// The leader's commit index, once every running replica of `shard` has committed and
    /// applied exactly that index, except previous-build replicas that lag in one of the two
    /// forms at the top of this file. A replica halted at a routed-replication barrier
    /// ([`Self::halted_at_barrier`]) counts as lagging under a leader on either build, with its
    /// commit index at or below the leader's. A replica that [`Self::silent_lag_allowed`] lets
    /// lag silently counts as lagging only if its own commit index equals its applied index,
    /// both are at or below the leader's commit index, and it reports no current apply error and
    /// an `apply_error_count` of 0. Any other replica below the leader's index means no state
    /// yet.
    fn converged_index(&self, shard: usize) -> Option<Converged> {
        let leader = self.leader_of(shard)?;
        let leader_st = self.status(leader)?;
        let commit = leader_st.get("commit_index").and_then(JsonValue::as_u64)?;
        let mut in_sync = Vec::new();
        let mut lagging = Vec::new();
        for r in self.live_in(shard) {
            let st = self.status(r)?;
            let applied = st.get("last_applied").and_then(JsonValue::as_u64)?;
            let committed = st.get("commit_index").and_then(JsonValue::as_u64)?;
            if applied == commit && committed == commit {
                in_sync.push(r);
                continue;
            }
            if committed > commit {
                return None;
            }
            let halted = self.halted_at_barrier(r, &st, applied, committed);
            if !halted {
                if !self.silent_lag_allowed(r, &st, leader, &leader_st) || applied != committed {
                    return None;
                }
                let no_current_error = st
                    .get("last_apply_error")
                    .and_then(JsonValue::as_str)
                    .unwrap_or("")
                    .is_empty();
                let error_count = st.get("apply_error_count").and_then(JsonValue::as_u64)?;
                if !no_current_error || error_count != 0 {
                    return None;
                }
            }
            lagging.push(Lagging {
                replica: r,
                applied,
                halted,
            });
        }
        Some(Converged {
            leader,
            index: commit,
            in_sync,
            lagging,
        })
    }

    /// Wait until [`Self::converged_index`] gives a state. A state with a lagging replica is
    /// taken only once it has stayed the same for [`LAG_HOLD`], so a replica that is still
    /// catching up is waited for and gets every check.
    fn converge(&self, shard: usize, label: &str) -> Converged {
        let deadline = Instant::now() + Duration::from_secs(90);
        let mut held: Option<(Converged, Instant)> = None;
        loop {
            match self.converged_index(shard) {
                Some(state) if state.lagging.is_empty() => return state,
                Some(state) => {
                    let since = match &held {
                        Some((seen, since)) if *seen == state => *since,
                        _ => Instant::now(),
                    };
                    if since.elapsed() >= LAG_HOLD {
                        return state;
                    }
                    held = Some((state, since));
                }
                None => held = None,
            }
            assert!(
                Instant::now() < deadline,
                "{label}: the running replicas of shard {shard} did not reach one applied index \
                 (only a previous-build replica may stay below it, with no change for \
                 {LAG_HOLD:?}: halted at a routed-replication barrier with its commit index above \
                 its applied index, at most the leader's commit index, and `{BARRIER_HALT_ERROR}` \
                 at `applied + 1`, or, under a candidate leader and after a rollback or when it \
                 needs a snapshot, with its commit index equal to its applied index, no apply \
                 error and an apply_error_count of 0): {}",
                self.describe_shard(shard)
            );
            thread::sleep(Duration::from_millis(50));
        }
    }

    fn local_rows(&self, r: usize, sql: &str, label: &str) -> Rows {
        let mut last = String::new();
        for _ in 0..3 {
            match query_rows(&self.http[r], sql) {
                Ok(rows) => return rows,
                Err(e) => last = e,
            }
            thread::sleep(Duration::from_millis(200));
        }
        panic!(
            "{label}: replica {r} ({}) could not answer `{sql}`: {last}",
            self.builds[r].name()
        );
    }

    /// Health of every running replica of `shard`. A replica that `state` lists as halted at a
    /// routed-replication barrier must answer `/readyz` with 503, so coordinators stop reading
    /// from it, and is the only replica allowed a current apply error (the barrier halt, checked
    /// in `converged_index`). A replica that lags silently must answer `/readyz` but need not
    /// answer 200: its build may count itself not ready while it waits for entries it cannot
    /// receive. Every other check applies to both.
    fn check_shard_health(&self, shard: usize, state: &Converged, label: &str) {
        for r in self.live_in(shard) {
            let build = self.builds[r].name();
            let st = self
                .status(r)
                .unwrap_or_else(|| panic!("{label}: replica {r} ({build}) has no Raft status"));
            // `apply_error_count` also counts entries that failed the same way on every replica,
            // and restarts at 0 with the process, so only a current halt fails the check. A
            // replica that lags silently must also report a count of 0, and one halted at a
            // barrier a count of at least 1 (see `converged_index`).
            let last_error = st
                .get("last_apply_error")
                .and_then(JsonValue::as_str)
                .unwrap_or("");
            assert!(
                last_error.is_empty() || state.is_halted(r),
                "{label}: replica {r} ({build}) reports an apply error: {}",
                compact_status(&st)
            );
            let ready = http(&self.http[r], "GET", "/readyz", false, b"").map(|(st, _)| st);
            if state.is_halted(r) {
                assert_eq!(
                    ready,
                    Some(503),
                    "{label}: replica {r} ({build}) halted at a routed-replication barrier must \
                     answer /readyz with 503: {}",
                    compact_status(&st)
                );
                eprintln!(
                    "{label}: replica {r} ({build}) of shard {shard} halted at a \
                     routed-replication barrier and answers /readyz with 503: {last_error}"
                );
            } else if state.is_lagging(r) {
                let Some(ready) = ready else {
                    panic!("{label}: lagging replica {r} ({build}) does not answer /readyz");
                };
                eprintln!(
                    "{label}: lagging replica {r} ({build}) of shard {shard} answers /readyz with \
                     {ready}; a lagging replica need not be ready"
                );
            } else {
                assert_eq!(ready, Some(200), "{label}: replica {r} ({build}) is not ready");
            }
            let leader = st
                .get("role")
                .and_then(JsonValue::as_str)
                .is_some_and(|role| role.eq_ignore_ascii_case("LEADER"));
            if leader {
                let mismatched = st
                    .get("apply_results_mismatch_peers")
                    .and_then(JsonValue::as_array)
                    .map_or(0, |peers| peers.len());
                assert_eq!(
                    mismatched,
                    0,
                    "{label}: leader replica {r} ({build}) lists replicas whose apply results differ from its own: {}",
                    compact_status(&st)
                );
            }
            let adv = advertised_apply_level(&st);
            assert!(
                adv >= 1,
                "{label}: replica {r} ({build}) of shard {shard} advertises apply level 0 \
                 (skips unknown commands): {}",
                compact_status(&st)
            );
            if !self.all_upgraded_seen[shard] {
                let active = st.get("apply_level").and_then(JsonValue::as_u64).unwrap_or(0);
                assert!(
                    active <= self.previous_level_max,
                    "{label}: replica {r} ({build}) of shard {shard} adopted apply_level={active} \
                     before every voter ran the candidate: {}",
                    compact_status(&st)
                );
            }
        }
    }

    /// Versions of the migrations recorded on replica `r`, one per row.
    fn migration_versions(&self, r: usize, label: &str) -> Rows {
        let mut last = String::new();
        for _ in 0..3 {
            match http(&self.http[r], "GET", "/api/v1/admin/migrations", true, b"") {
                Some((200, body)) => match json::parse(&body) {
                    Ok(v) => {
                        return v
                            .get("migrations")
                            .and_then(JsonValue::as_array)
                            .unwrap_or_default()
                            .iter()
                            .filter_map(|m| m.get("version").map(cell))
                            .filter(|version| version.starts_with("20261215_"))
                            .map(|version| vec![version])
                            .collect();
                    }
                    Err(e) => last = format!("invalid JSON ({e}): {}", truncate(&body)),
                },
                Some((status, body)) => last = format!("HTTP {status}: {}", truncate(&body)),
                None => last = "no answer".to_string(),
            }
            thread::sleep(Duration::from_millis(200));
        }
        panic!(
            "{label}: replica {r} ({}) could not list its migrations: {last}",
            self.builds[r].name()
        );
    }

    /// The answers of replica `r` to every comparison, each sorted.
    fn replica_answers(&self, r: usize, label: &str) -> Vec<(&'static str, Rows)> {
        let mut answers: Vec<(&'static str, Rows)> = REPLICA_QUERIES
            .iter()
            .map(|&sql| (sql, self.local_rows(r, sql, label)))
            .collect();
        answers.push((MIGRATIONS_ANSWER, self.migration_versions(r, label)));
        for (sql, rows) in &mut answers {
            // Builds may differ in their built-in tables; compare only the tables of this plan.
            if *sql == "SHOW TABLES" {
                rows.retain(|row| row.iter().any(|c| c.starts_with("mvm_")));
            }
            rows.sort();
        }
        answers
    }

    /// Every running replica of `shard` holds the same rows at the same applied index, except a
    /// lagging replica (see the top of this file). A lagging replica is not compared row by
    /// row, because it is at a lower index; its span rows and recorded migrations must be among
    /// those of the first in-sync replica. Returns the state that was checked.
    fn check_shard(&self, shard: usize, label: &str) -> Converged {
        for _ in 0..5 {
            let state = self.converge(shard, label);
            let index = state.index;
            let in_sync = &state.in_sync;
            let answers: Vec<Vec<(&'static str, Rows)>> = in_sync
                .iter()
                .map(|&r| self.replica_answers(r, label))
                .collect();
            let lagging_answers: Vec<Vec<(&'static str, Rows)>> = state
                .lagging
                .iter()
                .map(|lag| self.replica_answers(lag.replica, label))
                .collect();
            if self.converged_index(shard).as_ref() != Some(&state) {
                // An entry, such as a new leader's no-op, applied while the queries ran.
                continue;
            }
            self.check_shard_health(shard, &state, label);
            for (i, answer) in answers.iter().enumerate().skip(1) {
                for ((sql, mine), (_, first)) in answer.iter().zip(&answers[0]) {
                    assert!(
                        mine == first,
                        "{label}: at applied index {index}, replicas {} ({}) and {} ({}) of shard {shard} answer `{sql}` differently: {}. Shard: {}",
                        in_sync[0],
                        self.builds[in_sync[0]].name(),
                        in_sync[i],
                        self.builds[in_sync[i]].name(),
                        describe_difference(first, mine),
                        self.describe_shard(shard)
                    );
                }
            }
            for (lag, answer) in state.lagging.iter().zip(&lagging_answers) {
                let r = lag.replica;
                let build = self.builds[r].name();
                for ((sql, mine), (_, first)) in answer.iter().zip(&answers[0]) {
                    if !APPEND_ONLY_ANSWERS.contains(sql) {
                        continue;
                    }
                    if let Some(row) = mine.iter().find(|row| first.binary_search(*row).is_err()) {
                        panic!(
                            "{label}: lagging replica {r} ({build}) of shard {shard}, at applied index {}, answers `{sql}` with a row that replica {} ({}) at applied index {index} does not hold, so it diverged: {row:?}. Shard: {}",
                            lag.applied,
                            in_sync[0],
                            self.builds[in_sync[0]].name(),
                            self.describe_shard(shard)
                        );
                    }
                }
                let form = if lag.halted {
                    "it halted at the routed-replication barrier after it, with that index in \
                     last_apply_error, an apply_error_count of at least 1 and /readyz 503"
                } else {
                    "it lags silently after a rollback or while it needs a snapshot, with no \
                     apply error and an apply_error_count of 0"
                };
                eprintln!(
                    "{label}: replica {r} ({build}) of shard {shard} lags leader replica {} ({}): \
                     it applied {}, the leader committed {index}, and {form}. A leader on \
                     Multi-Raft protocol version 3 sends a replica on an earlier protocol only \
                     baseline entries and committed barriers, so this replica catches up once it \
                     runs the candidate. Checked: state unchanged for {LAG_HOLD:?}, span rows and \
                     migrations held by replica {}, no apply-result mismatch listed by the \
                     leader. Skipped for this replica only: the row-by-row comparison and the \
                     dropped-table check.",
                    state.leader,
                    self.builds[state.leader].name(),
                    lag.applied,
                    in_sync[0]
                );
            }
            return state;
        }
        panic!(
            "{label}: shard {shard} kept applying entries while the workload was paused: {}",
            self.describe_shard(shard)
        );
    }

    /// The first acknowledged write that is not readable as acknowledged. The check that no
    /// replica lists a dropped table skips the replicas in `lagging`, which may not have applied
    /// the drop yet. When the coordinator is still running the previous build and a shard has a
    /// silently-lagging rolled-back replica (`rollback_lag`), the previous coordinator cannot tell
    /// that replica is behind (it still answers `/readyz` 200); in that case read checks query the
    /// in-sync shard leaders directly rather than letting the previous coordinator hit the
    /// rolled-back replica.
    fn unreadable_acknowledged(
        &self,
        acked: &Acked,
        states: &[Converged],
        lagging: &[usize],
    ) -> Result<(), String> {
        let prev_coord_with_rollback_lag = self.coord_is_previous.load(Ordering::Acquire)
            && lagging
                .iter()
                .any(|&r| self.rollback_lag.get(r).copied().unwrap_or(false));
        let read_addrs: Vec<&str> = if prev_coord_with_rollback_lag {
            states
                .iter()
                .map(|st| self.http[st.leader].as_str())
                .collect()
        } else {
            vec![self.coord_addr.as_str()]
        };
        let mut spans = HashSet::new();
        for addr in &read_addrs {
            spans.extend(column_set(addr, "SELECT span_id FROM spans LIMIT 1000000")?);
        }
        if let Some(missing) = acked.spans.iter().find(|s| !spans.contains(*s)) {
            return Err(format!(
                "acknowledged span {missing} is not readable through the coordinator"
            ));
        }
        let mut labels: BTreeMap<String, String> = BTreeMap::new();
        for addr in &read_addrs {
            let rows = query_rows(addr, "SELECT id, label FROM mvm_rows LIMIT 1000000")?;
            for row in rows {
                let mut cells = row.into_iter();
                if let Some(id) = cells.next() {
                    labels.insert(id, cells.next().unwrap_or_default());
                }
            }
        }
        for (id, state) in &acked.rows {
            match (state, labels.get(&id.to_string())) {
                (
                    RowState::Label(_)
                    | RowState::LabelAtLeastOnce(_, _)
                    | RowState::LabelUncertain,
                    None,
                ) => {
                    return Err(format!(
                        "acknowledged mvm_rows id {id} is not readable through the coordinator"
                    ));
                }
                (RowState::Label(want), Some(got)) if got != want => {
                    return Err(format!(
                        "mvm_rows id {id} has label `{got}` through the coordinator, but its acknowledged insert and update give `{want}`"
                    ));
                }
                (RowState::LabelAtLeastOnce(once, doubled), Some(got))
                    if got != once && got != doubled =>
                {
                    return Err(format!(
                        "mvm_rows id {id} has label `{got}` through the coordinator, but its acknowledged insert and update on the previous coordinator give `{once}` or `{doubled}`"
                    ));
                }
                (RowState::Deleted, Some(_)) => {
                    return Err(format!(
                        "mvm_rows id {id} is readable through the coordinator after its delete was acknowledged"
                    ));
                }
                _ => {}
            }
        }
        // A table for which a DROP TABLE was sent may be gone even without an acknowledgement.
        let tables = acked
            .migrations
            .iter()
            .map(|n| format!("mvm_mig_{n}"))
            .chain(
                acked
                    .ddl
                    .iter()
                    .filter(|n| !acked.drops.contains_key(*n))
                    .map(|n| format!("mvm_ddl_{n}")),
            );
        for table in tables {
            for addr in &read_addrs {
                exec(addr, &format!("SELECT count() FROM {table}")).map_err(|e| {
                    format!(
                        "table {table}, created by an acknowledged migration or CREATE TABLE, cannot be read through {addr}: {e}"
                    )
                })?;
            }
        }
        // Each replica lists its own tables, so every running replica must have dropped them,
        // except a lagging one.
        let dropped: Vec<String> = acked
            .drops
            .iter()
            .filter(|(_, acknowledged)| **acknowledged)
            .map(|(k, _)| format!("mvm_ddl_{k}"))
            .collect();
        if !dropped.is_empty() {
            for r in (0..self.procs.len())
                .filter(|&r| self.procs[r].is_some() && !lagging.contains(&r))
            {
                let listed = query_rows(&self.http[r], "SHOW TABLES")?;
                if let Some(table) = dropped
                    .iter()
                    .find(|t| listed.iter().any(|row| row.contains(*t)))
                {
                    return Err(format!(
                        "replica {r} ({}) still lists table {table} after its DROP TABLE was acknowledged",
                        self.builds[r].name()
                    ));
                }
            }
        }
        let mut scores = HashSet::new();
        for addr in &read_addrs {
            scores.extend(column_set(addr, "SELECT score_id FROM scores LIMIT 1000000")?);
        }
        for (id, (_, state)) in &acked.scores {
            match state {
                ScoreState::Live if !scores.contains(id) => {
                    return Err(format!(
                        "acknowledged score {id} is not readable through the coordinator"
                    ));
                }
                ScoreState::Deleted if scores.contains(id) => {
                    return Err(format!(
                        "score {id} is readable through the coordinator after its delete was acknowledged. \
                         A previous coordinator build that does not replicate the score delete flag fails \
                         here; see the limits at the top of this file"
                    ));
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn check_acknowledged(
        &self,
        acked: &Acked,
        states: &[Converged],
        lagging: &[usize],
        label: &str,
    ) {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let problem = match self.unreadable_acknowledged(acked, states, lagging) {
                Ok(()) => return,
                Err(problem) => problem,
            };
            assert!(Instant::now() < deadline, "{label}: {problem}");
            thread::sleep(Duration::from_millis(250));
        }
    }

    /// Check every shard, then every write in `acked`. Returns the checked state of each shard,
    /// in shard order. Writes must not run meanwhile.
    fn check_all(&self, acked: &Acked, label: &str) -> Vec<Converged> {
        let states: Vec<Converged> = (0..self.shards)
            .map(|shard| self.check_shard(shard, label))
            .collect();
        let lagging: Vec<usize> = states
            .iter()
            .flat_map(|state| state.lagging.iter().map(|lag| lag.replica))
            .collect();
        self.check_acknowledged(acked, &states, &lagging, label);
        states
    }

    /// Check every shard and every acknowledged write with the workload paused. Returns the
    /// replicas that were excused as lagging. A rolled-back replica in sync at this check may
    /// no longer lag silently for its rollback (`rollback_lag`): any entry it misses from now on
    /// comes after a barrier.
    fn check(&mut self, workload: &Workload, label: &str) -> Vec<usize> {
        workload.pause();
        let states = self.check_all(&workload.acknowledged(), label);
        workload.resume();
        for state in &states {
            for &r in &state.in_sync {
                self.rollback_lag[r] = false;
            }
        }
        states
            .iter()
            .flat_map(|state| state.lagging.iter().map(|lag| lag.replica))
            .collect()
    }

    /// The final check, after the last step and with the workload stopped. Every process must
    /// run the candidate, no replica may lag, and every replica in `lagged` (each with the step
    /// after which it first lagged) must have caught up to its shard's applied index. Every
    /// other check of [`Self::check_all`] applies to all replicas, so a replica that halted at a
    /// routed-replication barrier must now have applied it as a no-op and report no current
    /// apply error and `/readyz` 200. Its `apply_error_count` is not checked: the count lives in
    /// memory only, restarts at 0 with the candidate process, and also counts entries that
    /// failed the same way on every replica, so it does not single out the barrier. The unit
    /// tests of `src/cluster/multi_raft.rs` check that applying barriers records no apply error.
    fn check_final(&self, acked: &Acked, lagged: &BTreeMap<usize, String>, label: &str) {
        for (r, process) in self.procs.iter().enumerate() {
            assert!(
                process.is_some() && self.builds[r] == Build::Candidate,
                "{label}: replica {r} ({}) is not running the candidate after the last step",
                self.builds[r].name()
            );
        }
        let expected_level = u64::from(trajectdb::cluster::apply_level::APPLY_LEVEL_MAX);
        let adopt_deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let adopted = (0..self.procs.len()).all(|r| {
                self.status(r)
                    .and_then(|st| st.get("apply_level").and_then(JsonValue::as_u64))
                    == Some(expected_level)
            });
            if adopted {
                break;
            }
            assert!(
                Instant::now() < adopt_deadline,
                "{label}: shards did not adopt apply_level={expected_level} after every replica \
                 reached the candidate: {}",
                (0..self.shards)
                    .map(|s| self.describe_shard(s))
                    .collect::<Vec<_>>()
                    .join(" | ")
            );
            thread::sleep(Duration::from_millis(50));
        }
        let states = self.check_all(acked, label);
        for (shard, state) in states.iter().enumerate() {
            assert!(
                state.lagging.is_empty(),
                "{label}: with every replica on the candidate, shard {shard} still has lagging \
                 replicas {:?}: {}",
                state.lagging,
                self.describe_shard(shard)
            );
        }
        for (&r, since) in lagged {
            let shard = r / REPLICAS;
            let state = &states[shard];
            assert!(
                state.in_sync.contains(&r),
                "{label}: replica {r} lagged after {since} and did not catch up on the \
                 candidate to shard {shard}'s applied index {}: {}",
                state.index,
                self.describe_shard(shard)
            );
            eprintln!(
                "{label}: replica {r}, which lagged after {since}, caught up on the candidate to \
                 shard {shard}'s applied index {} and passed every check",
                state.index
            );
        }
    }

    fn create_schema(&self, label: &str) {
        for sql in SETUP_STATEMENTS {
            let deadline = Instant::now() + Duration::from_secs(60);
            loop {
                match exec(&self.coord_addr, sql) {
                    Ok(()) => break,
                    // A retry after an unacknowledged success.
                    Err(e) if e.contains("already exists") => break,
                    Err(e) => assert!(
                        Instant::now() < deadline,
                        "{label}: `{sql}` failed through the coordinator: {e}"
                    ),
                }
                thread::sleep(Duration::from_millis(200));
            }
        }
    }

    fn apply(&mut self, step: Step, label: &str) {
        match step {
            Step::Restart { replica, build } => {
                // A rollback: the replica may have applied the current term's barrier on the
                // candidate.
                let was_candidate = self.builds[replica] == Build::Candidate;
                if build == Build::Previous && was_candidate {
                    self.rollback_lag[replica] = true;
                } else if build == Build::Candidate {
                    self.rollback_lag[replica] = false;
                }
                self.stop_replica(replica);
                self.spawn_replica(replica, build);
                self.wait_replica_healthy(replica);
                let shard = replica / REPLICAS;
                if shard_replicas(shard)
                    .all(|r| self.procs[r].is_some() && self.builds[r] == Build::Candidate)
                {
                    self.all_upgraded_seen[shard] = true;
                }
            }
            // A stale stop gives no silent lag of its own: entries that previous-build leaders
            // write while the replica is down reach it when it rejoins, and so does the
            // barrier of each later candidate term (see the top of this file).
            Step::Stop { replica } => self.stop_replica(replica),
            Step::Rejoin { replica, build } => {
                if build == Build::Candidate {
                    self.rollback_lag[replica] = false;
                }
                self.spawn_replica(replica, build);
                self.wait_replica_healthy(replica);
                let shard = replica / REPLICAS;
                if shard_replicas(shard)
                    .all(|r| self.procs[r].is_some() && self.builds[r] == Build::Candidate)
                {
                    self.all_upgraded_seen[shard] = true;
                }
            }
            Step::KillLeader { shard } => {
                let leader = self.wait_for_leader(shard, label);
                let build = self.builds[leader];
                self.stop_replica(leader);
                if self.live_in(shard).len() >= 2 {
                    self.wait_for_leader(shard, label);
                }
                self.spawn_replica(leader, build);
                self.wait_replica_healthy(leader);
            }
            Step::RestartCoordinator { build } => {
                if let Some(mut child) = self.coord.take() {
                    let _ = child.kill();
                    let _ = child.wait();
                }
                self.coord_is_previous.store(
                    build == Build::Previous && self.previous != self.candidate,
                    Ordering::SeqCst,
                );
                self.spawn_coordinator(build);
            }
        }
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for child in self
            .procs
            .iter_mut()
            .chain(std::iter::once(&mut self.coord))
            .flatten()
        {
            let _ = child.kill();
            let _ = child.wait();
        }
        if thread::panicking() {
            eprintln!(
                "mixed-version plan: logs and data directories kept in {}",
                self.dir.display()
            );
        } else {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }
}

fn run_plan(previous: &Path, candidate: &Path, seed: u64, shards: usize) {
    let steps = plan_steps(seed, shards);
    eprintln!(
        "mixed-version plan seed={seed} shards={shards} previous={} candidate={} steps={steps:?}",
        previous.display(),
        candidate.display()
    );
    let mut cluster = Cluster::start(previous, candidate, shards, seed);
    let label = format!("seed {seed}, start");
    for shard in 0..shards {
        cluster.wait_for_leader(shard, &label);
    }
    cluster.previous_level_max = (0..shards * REPLICAS)
        .filter_map(|r| cluster.status(r))
        .map(|st| advertised_apply_level(&st))
        .max()
        .unwrap_or(1);
    cluster.create_schema(&label);
    let workload = Workload::start(
        cluster.coord_addr.clone(),
        seed,
        cluster.coord_is_previous.clone(),
    );
    thread::sleep(SETTLE);
    // Every family is exercised on the previous build before the first step, however many
    // writes fit into the settle time.
    workload.wait_for_every_family(&label);
    let before_steps = workload.acknowledged();
    let lagging = cluster.check(&workload, &label);
    assert!(
        lagging.is_empty(),
        "{label}: replicas {lagging:?} lag before any replica runs the candidate"
    );
    // Each replica excused as lagging, with the step after which it first lagged.
    let mut lagged: BTreeMap<usize, String> = BTreeMap::new();
    for (i, step) in steps.iter().enumerate() {
        let label = format!("seed {seed}, step {} of {}: {step:?}", i + 1, steps.len());
        cluster.apply(*step, &label);
        thread::sleep(SETTLE);
        for r in cluster.check(&workload, &label) {
            lagged.entry(r).or_insert_with(|| label.clone());
        }
    }
    let acked = workload.finish();
    // The last steps put every process on the candidate. Every replica, including each one that
    // lagged on the previous build, must now be at its shard's applied index and pass every
    // check, with every write the coordinator acknowledged.
    cluster.check_final(&acked, &lagged, &format!("seed {seed}, end"));
    let families = acked.families();
    for (family, kind, count) in families {
        assert!(
            count > 0,
            "seed {seed}: the coordinator acknowledged no {family}, so the plan did not exercise them; {}",
            acked.refusal_note(kind)
        );
    }
    // Every family had an acknowledged write before the first step, so a pass alone does not
    // show that the coordinator kept acknowledging writes during the steps. The counts at the
    // end and before the first step, and the writes it did not acknowledge, show what the steps
    // added. Score writes can fall: a refused delete leaves its score uncertain.
    eprintln!(
        "mixed-version plan seed={seed} passed; acknowledged writes at the end: {:?}, before the \
         first step: {:?}; unacknowledged writes per kind at the end: {:?}, before the first \
         step: {:?}; last unacknowledged answer per kind: {:?}",
        acked.family_counts(),
        before_steps.family_counts(),
        acked.refusal_counts,
        before_steps.refusal_counts,
        acked.last_refusals
    );
}

fn previous_bin() -> Option<PathBuf> {
    let path = PathBuf::from(std::env::var_os(PREVIOUS_BIN_ENV).filter(|v| !v.is_empty())?);
    assert!(
        path.is_file(),
        "{PREVIOUS_BIN_ENV} names {}, which is not a file",
        path.display()
    );
    Some(path)
}

fn env_u64(key: &str) -> Option<u64> {
    let text = std::env::var(key).ok()?;
    Some(
        text.trim()
            .parse()
            .unwrap_or_else(|_| panic!("{key} must be an unsigned integer, got `{text}`")),
    )
}

fn clock_seed() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(1, |d| d.as_nanos() as u64)
}

#[test]
fn mixed_version_plans_are_reproducible_and_end_with_every_process_on_the_candidate() {
    let (mut stale, mut rollback, mut kill) = (false, false, false);
    for seed in 0..512u64 {
        for shards in [1, MATRIX_SHARDS] {
            let steps = plan_steps(seed, shards);
            assert_eq!(steps, plan_steps(seed, shards), "seed {seed} gave two plans");
            if let Err(problem) = check_plan(&steps, shards) {
                panic!("seed {seed}, {shards} shard(s): {problem}: {steps:?}");
            }
            stale |= has_stale_rejoin(&steps);
            rollback |= has_rollback(&steps);
            kill |= has_leader_kill(&steps);
        }
    }
    assert!(
        stale && rollback && kill,
        "512 seeds never gave a stale rejoin ({stale}), a rollback ({rollback}) or a leader kill ({kill})"
    );

    // The model refuses plans that break the matrix's rules.
    let coordinator_first = [
        Step::RestartCoordinator {
            build: Build::Candidate,
        },
        Step::Restart {
            replica: 0,
            build: Build::Candidate,
        },
    ];
    assert!(check_plan(&coordinator_first, 1).is_err());
    let two_down = [Step::Stop { replica: 0 }, Step::Stop { replica: 1 }];
    assert!(check_plan(&two_down, 1).is_err());
    let restart_stopped = [
        Step::Stop { replica: 0 },
        Step::Restart {
            replica: 0,
            build: Build::Candidate,
        },
    ];
    assert!(check_plan(&restart_stopped, 1).is_err());
    let post_adoption_rollback = [
        Step::Restart {
            replica: 0,
            build: Build::Candidate,
        },
        Step::Restart {
            replica: 1,
            build: Build::Candidate,
        },
        Step::Restart {
            replica: 2,
            build: Build::Candidate,
        },
        Step::Restart {
            replica: 2,
            build: Build::Previous,
        },
        Step::Restart {
            replica: 2,
            build: Build::Candidate,
        },
        Step::RestartCoordinator {
            build: Build::Candidate,
        },
    ];
    assert!(check_plan(&post_adoption_rollback, 1).is_err());

    let smoke = plan_steps(smoke_seed(), 1);
    assert!(
        has_stale_rejoin(&smoke) && has_rollback(&smoke) && has_leader_kill(&smoke),
        "{smoke:?}"
    );
}

/// One short plan with the candidate on both sides. It cannot find a difference between two
/// builds, but it runs the driver, the workload and every kind of step on every test run.
#[test]
fn mixed_version_matrix_runs_one_plan_with_the_candidate_on_both_sides() {
    let _serial = MATRIX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let candidate = Path::new(env!("CARGO_BIN_EXE_trajectdb"));
    run_plan(candidate, candidate, smoke_seed(), 1);
}

/// Real multi-process leader-kill regression test: drives concat `ALTER TABLE ... UPDATE` writes
/// through the candidate coordinator while repeatedly terminating the live Raft leader process
/// (`Child::kill`) and verifying real follower elections. Every acknowledged update must apply
/// exactly once (`{id}_u`), every non-200 update must apply zero or one time (never `{id}_u_u`),
/// and every replica must converge identically.
#[test]
fn candidate_coordinator_never_double_applies_concat_update_across_leader_kill() {
    let _serial = MATRIX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let candidate = Path::new(env!("CARGO_BIN_EXE_trajectdb"));
    let mut cluster = Cluster::start(candidate, candidate, 1, 0x516b_1111);
    let label = "leader-kill concat UPDATE";
    cluster.wait_for_leader(0, label);
    cluster.create_schema(label);

    const ROW_COUNT: u64 = 24;
    for id in 1..=ROW_COUNT {
        exec(
            &cluster.coord_addr,
            &format!(
                "INSERT INTO mvm_rows (id, shifted, label) VALUES ({id}, '2026-01-31 13:45:10', '{id}')"
            ),
        )
        .unwrap_or_else(|e| panic!("{label}: initial insert {id} failed: {e}"));
    }

    let coord_addr = cluster.coord_addr.clone();
    let results: Arc<Mutex<BTreeMap<u64, Result<(), String>>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let results_bg = results.clone();
    let writer = thread::spawn(move || {
        for id in 1..=ROW_COUNT {
            let sql = format!(
                "ALTER TABLE mvm_rows UPDATE label = concat(label, '_u') WHERE id = {id}"
            );
            let res = exec(&coord_addr, &sql);
            results_bg
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id, res);
            thread::sleep(Duration::from_millis(35));
        }
    });

    // Repeatedly SIGKILL/terminate the live leader while concat UPDATEs are in flight, verifying
    // a surviving follower wins election in a strictly higher Raft term each time.
    let mut kills_done = 0usize;
    while !writer.is_finished() && kills_done < 4 {
        let leader = cluster.wait_for_leader(0, label);
        let old_term = cluster
            .status(leader)
            .and_then(|st| st.get("current_term").and_then(JsonValue::as_u64))
            .unwrap_or(0);
        cluster.stop_replica(leader);
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(new_leader) = cluster.leader_of(0)
                && new_leader != leader
                && cluster
                    .status(new_leader)
                    .and_then(|st| st.get("current_term").and_then(JsonValue::as_u64))
                    .is_some_and(|t| t > old_term)
            {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "{label}: surviving followers did not elect a new leader after killing replica {leader}: {}",
                cluster.describe_shard(0)
            );
            thread::sleep(Duration::from_millis(30));
        }
        cluster.spawn_replica(leader, Build::Candidate);
        cluster.wait_replica_healthy(leader);
        kills_done += 1;
        thread::sleep(Duration::from_millis(120));
    }
    writer.join().expect("concat UPDATE writer thread panicked");
    assert!(kills_done >= 1, "{label}: expected at least one real leader kill");

    let state = cluster.check_shard(0, label);
    assert!(
        state.lagging.is_empty(),
        "{label}: all candidate replicas must converge after leader kills"
    );

    let rows = query_rows(&cluster.coord_addr, "SELECT id, label FROM mvm_rows LIMIT 1000")
        .unwrap_or_else(|e| panic!("{label}: final SELECT failed: {e}"));
    let labels: BTreeMap<String, String> = rows
        .into_iter()
        .filter_map(|row| {
            let mut cells = row.into_iter();
            Some((cells.next()?, cells.next().unwrap_or_default()))
        })
        .collect();

    let recorded = results.lock().unwrap_or_else(|e| e.into_inner());
    for id in 1..=ROW_COUNT {
        let got = labels
            .get(&id.to_string())
            .unwrap_or_else(|| panic!("{label}: row {id} missing after leader kills"));
        let once = format!("{id}_u");
        match recorded.get(&id) {
            Some(Ok(())) => assert_eq!(
                got, &once,
                "{label}: acknowledged UPDATE for row {id} must apply once (`{once}`), got `{got}`"
            ),
            Some(Err(err)) => {
                assert!(
                    got == &id.to_string() || got == &once,
                    "{label}: unacknowledged UPDATE for row {id} ({err}) must never double-apply; got `{got}`"
                );
            }
            None => panic!("{label}: row {id} was never updated"),
        }
    }
}

#[test]
#[ignore = "needs TRAJECTDB_MIXED_VERSION_PREVIOUS_BIN (the previous release's trajectdb binary)"]
fn mixed_version_matrix_against_the_previous_release() {
    let Some(previous) = previous_bin() else {
        crate::require::require_or_skip(
            crate::require::Capability::MixedVersionPreviousBin,
            "TRAJECTDB_MIXED_VERSION_PREVIOUS_BIN does not name the previous release's \
             trajectdb binary",
        );
        return;
    };
    let _serial = MATRIX_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let candidate = Path::new(env!("CARGO_BIN_EXE_trajectdb"));
    let seed = env_u64(SEED_ENV).unwrap_or_else(clock_seed);
    let plans = env_u64(PLANS_ENV).unwrap_or(1);
    // Zero plans would pass without running anything, also when the run is required.
    assert!(plans > 0, "{PLANS_ENV} must be at least 1");
    eprintln!(
        "mixed-version matrix: first seed {seed}, {plans} plan(s); repeat one plan with {SEED_ENV}=<seed> {PLANS_ENV}=1"
    );
    for k in 0..plans {
        run_plan(&previous, candidate, seed.wrapping_add(k), MATRIX_SHARDS);
    }
}
