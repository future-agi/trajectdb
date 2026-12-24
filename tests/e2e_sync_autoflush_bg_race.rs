//! `Standalone child-process `SIGKILL` crash-recovery tests proving:
//! 1. `span_memtable_flush_rows = 256` is genuinely honored by an opened `TrajectDb` (neither
//!    clamped nor ignored): 255 ingested spans produce 0 `.tseg` segments; the 256th span triggers
//!    the auto-flush to 1 `.tseg` segment.
//! 2. With `span_memtable_flush_rows = 256` and `wal_sync_mode = SyncMode::Always`:
//!    - Thread A ingests a large batch (`>= 1,024` spans, default 2,048; override via
//!      `TRA75_BATCH_A_OVERRIDE=200000` for `--release` stress) launching a background flush.
//!    - Immediately after Thread A returns, Thread B ingests 300 spans whose auto-flush takes the
//!      synchronous `else`-branch (`256 <= active_len < 1_024`).
//!    - Parent polls `<data>/segments/MANIFEST`, explicitly checks the bug race window
//!      (`flushed_lsn > a_max_lsn && seg_count == 1`), logs which trigger fired (`race_window` vs
//!      `race_window_at_b_acked` vs `b_acked`), sends hard `SIGKILL`, reopens, and asserts
//!      `SELECT COUNT(*) FROM spans == batch_a + batch_b` — NEVER losing Thread A's drained spans!
//! 3. Spans MV variant exercising the `has_spans_mvs == true` deferred WAL-prune path
//!    in `TrajectDb::maybe_auto_flush_memtable`.
//! 4. Kill-during-wait variant sending `SIGKILL` strictly between `a_acked` and `b_acked` while
//!    `seg_count == 0` (Thread B waiting on Thread A's in-flight background flush).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::wal::SyncMode;
use trajectdb::{DbConfig, TrajectDb};

struct DirGuard(PathBuf);
impl DirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "tdb_{prefix}_{}_{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}
impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_small_spans(n: usize, base_ts: u64, prefix: &str) -> Vec<Span> {
    let tid = TraceId::new_random();
    (0..n)
        .map(|i| {
            let mut sp = Span {
                trace_id: tid,
                span_id: SpanId::new_random(),
                name: format!("{prefix}_{i}"),
                kind: SpanKind::Llm,
                start_ns: base_ts + i as u64,
                end_ns: base_ts + i as u64 + 10,
                status: SpanStatus::Ok,
                ..Default::default()
            };
            sp.attributes
                .insert("project_id".into(), JsonValue::String("proj_tra75".into()));
            sp
        })
        .collect()
}

fn parse_manifest_flushed_lsn_and_segs(manifest_path: &Path) -> Option<(u64, usize)> {
    let text = fs::read_to_string(manifest_path).ok()?;
    let mut flushed_lsn = 0u64;
    let mut seg_count = 0usize;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("flushed_lsn=") {
            flushed_lsn = rest.trim().parse().unwrap_or(0);
        } else if line.starts_with("seg=") {
            seg_count += 1;
        }
    }
    Some((flushed_lsn, seg_count))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KillTrigger {
    /// Caught the exact race window BEFORE `b_acked`:
    /// `MANIFEST.flushed_lsn > A_max_lsn && seg_count == 1`.
    RaceWindow { flushed_lsn: u64, seg_count: usize },
    /// Caught the exact race window at `b_acked`:
    /// `MANIFEST.flushed_lsn > A_max_lsn && seg_count == 1`.
    RaceWindowAtBAcked { flushed_lsn: u64, seg_count: usize },
    /// `b_acked` observed without entering the `seg_count == 1 && flushed_lsn > A_max_lsn` race window
    /// (expected on the fixed commit where Thread B waits for Thread A's bg flush to commit seg #1).
    BAckedSafe { flushed_lsn: u64, seg_count: usize },
    /// Killed strictly between `a_acked` and `b_acked` while Thread B had committed its WAL batch
    /// and waited on Thread A's in-flight background flush (`seg_count == 0`).
    DuringBgWait { flushed_lsn: u64, seg_count: usize },
}

impl KillTrigger {
    fn is_race_window(self) -> bool {
        matches!(
            self,
            Self::RaceWindow { .. } | Self::RaceWindowAtBAcked { .. }
        )
    }
}

fn run_child_workload(
    dir: &Path,
    batch_a: usize,
    batch_b: usize,
    with_mv: bool,
    kill_during_wait: bool,
) {
    let mut cfg = DbConfig::new(dir);
    cfg.span_memtable_flush_rows = 256;
    cfg.wal_sync_mode = SyncMode::Always;

    let db = TrajectDb::open(cfg).expect("child open db");
    if with_mv {
        db.query(
            "CREATE MATERIALIZED VIEW mv_tra75_counts \
             ENGINE = AggregatingMergeTree() \
             AS SELECT project_id, countState() AS cnt FROM spans GROUP BY project_id",
        )
        .expect("create spans MV");
    }

    let spans_a = make_small_spans(batch_a, 1_700_000_000_000_000_000, "a");
    let spans_b = make_small_spans(batch_b, 1_700_000_001_000_000_000, "b");

    let a_done = Arc::new(AtomicBool::new(false));
    let db_a = db.clone();
    let a_done_c = a_done.clone();
    let t_a = std::thread::spawn(move || {
        db_a.ingest_spans(spans_a).expect("thread A ingest");
        a_done_c.store(true, Ordering::Release);
    });
    t_a.join().expect("join thread A");
    assert!(a_done.load(Ordering::Acquire));

    // Signal parent that Thread A's batch is acknowledged and bg flush has been launched.
    let _ = fs::write(dir.join("a_acked"), batch_a.to_string());

    let b_done = Arc::new(AtomicBool::new(false));
    let db_b = db.clone();
    let b_done_c = b_done.clone();
    let t_b = std::thread::spawn(move || {
        db_b.ingest_spans(spans_b).expect("thread B ingest");
        b_done_c.store(true, Ordering::Release);
    });

    if kill_during_wait {
        // Wait until Thread B's WAL commit + memtable insert are visible (`batch_a + batch_b`)
        // while Thread B is still waiting for Thread A's in-flight background flush.
        let expected = batch_a + batch_b;
        let deadline = Instant::now() + Duration::from_secs(30);
        while !b_done.load(Ordering::Acquire) && Instant::now() < deadline {
            if let Ok(qr) = db.query("SELECT COUNT(*) FROM spans")
                && let Some(cnt) = qr.rows.first().and_then(|r| r.first()).and_then(|v| v.as_i64())
                && cnt as usize == expected
            {
                std::thread::sleep(Duration::from_millis(5));
                if !b_done.load(Ordering::Acquire) {
                    let _ = fs::write(dir.join("b_waiting"), expected.to_string());
                }
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    t_b.join().expect("join thread B");

    let _ = fs::write(dir.join("b_acked"), b"1");
    // Stay briefly alive so parent can SIGKILL us right in the flush/post-B window.
    std::thread::sleep(Duration::from_secs(10));
}

fn run_one_kill_trial(
    child_test_name: &str,
    batch_a: usize,
    batch_b: usize,
    trial_idx: usize,
    with_mv: bool,
    kill_during_wait: bool,
) -> KillTrigger {
    let tmp = DirGuard::new(&format!(
        "tra75_{}_trial_{trial_idx}",
        if kill_during_wait {
            "wait"
        } else if with_mv {
            "mv"
        } else {
            "plain"
        }
    ));
    let exe = std::env::current_exe().expect("current_exe");
    let exact = match module_path!().split_once("::") {
        Some((_, mod_path)) => format!("{mod_path}::{child_test_name}"),
        None => child_test_name.to_string(),
    };
    let mut child = Command::new(exe)
        .args(["--exact", &exact, "--nocapture"])
        .env("TRA75_CHILD_DIR", tmp.0.to_str().unwrap())
        .env("TRA75_BATCH_A", batch_a.to_string())
        .env("TRA75_BATCH_B", batch_b.to_string())
        .env("TRA75_WITH_MV", if with_mv { "1" } else { "0" })
        .env("TRA75_KILL_WAIT", if kill_during_wait { "1" } else { "0" })
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn child");

    let manifest_path = tmp.0.join("segments").join("MANIFEST");
    let b_waiting_path = tmp.0.join("b_waiting");
    let b_acked_path = tmp.0.join("b_acked");
    let a_max_lsn = batch_a as u64;
    let deadline = Instant::now() + Duration::from_secs(180);

    // Poll MANIFEST tightly (200us) so we catch the exact race window
    // (`flushed_lsn > A_max_lsn && seg_count == 1`) immediately on the buggy commit,
    // and otherwise kill promptly at `b_waiting` (in wait mode) or `b_acked`.
    let trigger;
    loop {
        if let Ok(Some(st)) = child.try_wait() {
            let mut err = String::new();
            if let Some(ref mut se) = child.stderr {
                let _ = std::io::Read::read_to_string(se, &mut err);
            }
            panic!("trial {trial_idx}: child exited unexpectedly ({st}): {err}");
        }

        let manifest_state = parse_manifest_flushed_lsn_and_segs(&manifest_path);
        if let Some((flushed_lsn, seg_count)) = manifest_state
            && flushed_lsn > a_max_lsn
            && seg_count == 1
        {
            trigger = KillTrigger::RaceWindow {
                flushed_lsn,
                seg_count,
            };
            break;
        }
        if kill_during_wait && b_waiting_path.exists() && !b_acked_path.exists() {
            let (flushed_lsn, seg_count) = manifest_state.unwrap_or((0, 0));
            trigger = KillTrigger::DuringBgWait {
                flushed_lsn,
                seg_count,
            };
            break;
        }
        if b_acked_path.exists() {
            let (flushed_lsn, seg_count) = manifest_state.unwrap_or((0, 0));
            trigger = if flushed_lsn > a_max_lsn && seg_count == 1 {
                KillTrigger::RaceWindowAtBAcked {
                    flushed_lsn,
                    seg_count,
                }
            } else {
                KillTrigger::BAckedSafe {
                    flushed_lsn,
                    seg_count,
                }
            };
            break;
        }
        assert!(
            Instant::now() < deadline,
            "trial {trial_idx}: timed out waiting for child ingest/MANIFEST"
        );
        std::thread::sleep(Duration::from_micros(200));
    }

    // Hard SIGKILL (never runs Drop!).
    let _ = child.kill();
    let _ = child.wait();

    // Reopen and verify ZERO acknowledged spans were lost!
    let mut rcfg = DbConfig::new(&tmp.0);
    rcfg.span_memtable_flush_rows = 256;
    rcfg.wal_sync_mode = SyncMode::Always;
    let recovered = TrajectDb::open(rcfg).expect("reopen after SIGKILL");
    let qr = recovered
        .query("SELECT COUNT(*) FROM spans")
        .expect("count spans");
    let count = qr.rows[0][0].as_i64().unwrap() as usize;
    let expected = batch_a + batch_b;
    eprintln!(
        "[TRA-75 {}] trial={trial_idx} trigger={trigger:?} recovered={count} expected={expected}",
        if with_mv { "mv" } else { "plain" }
    );
    assert_eq!(
        count, expected,
        "trial {trial_idx} ({trigger:?}): LOST SPANS after SIGKILL during sync auto-flush + in-flight bg flush! got {count}, expected {expected}"
    );

    if with_mv {
        // Also verify the spans MV survived SIGKILL without losing rows!
        let mv_qr = recovered
            .query("SELECT project_id, countMerge(cnt) FROM mv_tra75_counts GROUP BY project_id")
            .expect("query spans MV after SIGKILL");
        assert_eq!(
            mv_qr.rows.len(),
            1,
            "trial {trial_idx}: expected 1 MV group after SIGKILL"
        );
        let mv_cnt = mv_qr.rows[0][1].as_i64().unwrap() as usize;
        assert_eq!(
            mv_cnt, expected,
            "trial {trial_idx}: spans MV lost counts after SIGKILL! got {mv_cnt}, expected {expected}"
        );
    }

    trigger
}

fn maybe_run_child_mode() -> bool {
    let Ok(dir_str) = std::env::var("TRA75_CHILD_DIR") else {
        return false;
    };
    let batch_a: usize = std::env::var("TRA75_BATCH_A")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5_000);
    let batch_b: usize = std::env::var("TRA75_BATCH_B")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(300);
    let with_mv = std::env::var("TRA75_WITH_MV").ok().as_deref() == Some("1");
    let kill_during_wait = std::env::var("TRA75_KILL_WAIT").ok().as_deref() == Some("1");
    run_child_workload(
        Path::new(&dir_str),
        batch_a,
        batch_b,
        with_mv,
        kill_during_wait,
    );
    true
}

#[test]
fn auto_flush_threshold_256_honored_unchanged_after_open() {
    // Verdict 1c: prove the opened DB genuinely honors `span_memtable_flush_rows = 256`
    // without clamping (255 spans -> 0 segments; 256th span -> 1 segment).
    let tmp = DirGuard::new("tra75_threshold_256");
    let mut cfg = DbConfig::new(&tmp.0);
    cfg.span_memtable_flush_rows = 256;
    cfg.wal_sync_mode = SyncMode::Always;
    let db = TrajectDb::open(cfg).expect("open db for threshold check");

    let manifest_path = tmp.0.join("segments").join("MANIFEST");
    db.ingest_spans(make_small_spans(255, 1_700_000_000_000_000_000, "t255"))
        .expect("ingest 255 spans");
    let (_, segs_at_255) = parse_manifest_flushed_lsn_and_segs(&manifest_path).unwrap_or((0, 0));
    assert_eq!(
        segs_at_255, 0,
        "opened DB must NOT auto-flush below span_memtable_flush_rows=256 (got {segs_at_255} segments at 255 spans)"
    );

    db.ingest_spans(make_small_spans(1, 1_700_000_000_000_000_500, "t256"))
        .expect("ingest 256th span");
    let (flushed_at_256, segs_at_256) =
        parse_manifest_flushed_lsn_and_segs(&manifest_path).expect("MANIFEST must exist at 256 spans");
    assert_eq!(
        segs_at_256, 1,
        "opened DB MUST auto-flush at exact span_memtable_flush_rows=256 (got {segs_at_256} segments, flushed_lsn={flushed_at_256})"
    );
    assert!(
        flushed_at_256 >= 256,
        "flushed_lsn at 256-span sync flush must be >= 256, got {flushed_at_256}"
    );
}

#[test]
fn sync_autoflush_never_passes_inflight_bg_flush_on_sigkill() {
    if maybe_run_child_mode() {
        return;
    }
    let iters: usize = std::env::var("TRA75_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(5);
    let batch_a: usize = std::env::var("TRA75_BATCH_A_OVERRIDE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_048);
    let window_hits = AtomicUsize::new(0);
    for i in 0..iters {
        let trig = run_one_kill_trial(
            "sync_autoflush_never_passes_inflight_bg_flush_on_sigkill",
            batch_a,
            300,
            i,
            false,
            false,
        );
        if trig.is_race_window() {
            window_hits.fetch_add(1, Ordering::Relaxed);
        }
    }
    eprintln!(
        "[TRA-75 plain summary] iters={iters} batch_a={batch_a} batch_b=300 race_window_hits={}",
        window_hits.load(Ordering::Relaxed)
    );
}

#[test]
fn sync_autoflush_with_spans_mv_never_loses_spans_on_sigkill() {
    if maybe_run_child_mode() {
        return;
    }
    let iters: usize = std::env::var("TRA75_MV_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2);
    let batch_a: usize = std::env::var("TRA75_BATCH_A_OVERRIDE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(2_048);
    let window_hits = AtomicUsize::new(0);
    for i in 0..iters {
        let trig = run_one_kill_trial(
            "sync_autoflush_with_spans_mv_never_loses_spans_on_sigkill",
            batch_a,
            300,
            i,
            true,
            false,
        );
        if trig.is_race_window() {
            window_hits.fetch_add(1, Ordering::Relaxed);
        }
    }
    eprintln!(
        "[TRA-75 mv summary] iters={iters} batch_a={batch_a} batch_b=300 race_window_hits={}",
        window_hits.load(Ordering::Relaxed)
    );
}

#[test]
fn sigkill_during_inflight_bg_wait_recovers_all_acked_spans() {
    if maybe_run_child_mode() {
        return;
    }
    let iters: usize = std::env::var("TRA75_WAIT_ITERS")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(3);
    let batch_a: usize = std::env::var("TRA75_WAIT_BATCH_A_OVERRIDE")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or(10_000);
    let mut during_wait_zero_seg_hits = 0usize;
    for i in 0..iters {
        let trig = run_one_kill_trial(
            "sigkill_during_inflight_bg_wait_recovers_all_acked_spans",
            batch_a,
            300,
            i,
            false,
            true,
        );
        assert!(
            !trig.is_race_window(),
            "trial {i}: unexpected race window trigger {trig:?}"
        );
        if matches!(trig, KillTrigger::DuringBgWait { seg_count: 0, .. }) {
            during_wait_zero_seg_hits += 1;
        }
    }
    eprintln!(
        "[TRA-75 wait summary] iters={iters} batch_a={batch_a} batch_b=300 during_wait_zero_seg_hits={during_wait_zero_seg_hits}"
    );
    assert!(
        during_wait_zero_seg_hits > 0,
        "expected at least one SIGKILL while Thread B waited on in-flight bg flush with seg_count==0"
    );
}
