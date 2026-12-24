//! compactor daemon health under per-prefix object-store faults and stuck store calls.
//!
//! These tests drive `StatelessCompactor::spawn_daemon_with_health` against a store whose
//! `list`/`get`/`head`/`exists` return `DbError::Storage` for one prefix only, and against a
//! store call that blocks. They check `compactor_readiness`, the function that both the
//! compactor's `/readyz` (503 on `Err`) and its `trajectdb_component_ready` gauge (0 on `Err`)
//! use. The HTTP wiring is covered by `e2e_compactor_daemon_health.rs`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::error::{DbError, Result};
use trajectdb::storage::compactor::{
    compactor_now_unix_secs, compactor_readiness, default_compactor_stall_secs,
    CompactorDaemonHandle, CompactorPrefixHealth, StatelessCompactor,
    COMPACTOR_MAX_CONSECUTIVE_FAILURES, COMPACTOR_MIN_STALL_SECS, COMPACTOR_STALL_INTERVALS,
};
use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "tra374_lib_{tag}_{}_{nanos}",
            std::process::id()
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Local store that fails every call under `fail_prefix` while `failing` is set, and blocks
/// every call under `hang_prefix` while `hanging` is set.
struct FaultStore {
    inner: LocalFsObjectStore,
    fail_prefix: Option<String>,
    failing: AtomicBool,
    hang_prefix: Option<String>,
    hanging: AtomicBool,
    hang_entered: AtomicU64,
}

impl FaultStore {
    fn new(root: &Path, fail_prefix: Option<&str>, hang_prefix: Option<&str>) -> Self {
        Self {
            inner: LocalFsObjectStore::new(root).unwrap(),
            fail_prefix: fail_prefix.map(str::to_owned),
            failing: AtomicBool::new(false),
            hang_prefix: hang_prefix.map(str::to_owned),
            hanging: AtomicBool::new(false),
            hang_entered: AtomicU64::new(0),
        }
    }

    fn check(&self, key: &str) -> Result<()> {
        let key = key.trim_start_matches('/');
        if let Some(p) = self.hang_prefix.as_deref()
            && key.starts_with(p)
            && self.hanging.load(Ordering::Acquire)
        {
            self.hang_entered.fetch_add(1, Ordering::AcqRel);
            while self.hanging.load(Ordering::Acquire) {
                thread::sleep(Duration::from_millis(10));
            }
        }
        if let Some(p) = self.fail_prefix.as_deref()
            && key.starts_with(p)
            && self.failing.load(Ordering::Acquire)
        {
            return Err(DbError::Storage(format!(
                "injected object-store failure for '{key}'"
            )));
        }
        Ok(())
    }
}

impl ObjectStore for FaultStore {
    fn put(&self, key: &str, data: &[u8]) -> Result<()> {
        self.check(key)?;
        self.inner.put(key, data)
    }

    fn put_if_none_match(&self, key: &str, data: &[u8]) -> Result<bool> {
        self.check(key)?;
        self.inner.put_if_none_match(key, data)
    }

    fn get(&self, key: &str) -> Result<Vec<u8>> {
        self.check(key)?;
        self.inner.get(key)
    }

    fn head_size(&self, key: &str) -> Result<Option<u64>> {
        self.check(key)?;
        self.inner.head_size(key)
    }

    fn last_modified_secs(&self, key: &str) -> Result<Option<u64>> {
        self.check(key)?;
        self.inner.last_modified_secs(key)
    }

    fn get_bounded(&self, key: &str, max_bytes: u64) -> Result<Vec<u8>> {
        self.check(key)?;
        self.inner.get_bounded(key, max_bytes)
    }

    fn get_range(&self, key: &str, start: u64, end_inclusive: u64) -> Result<Vec<u8>> {
        self.check(key)?;
        self.inner.get_range(key, start, end_inclusive)
    }

    fn exists(&self, key: &str) -> Result<bool> {
        self.check(key)?;
        self.inner.exists(key)
    }

    fn delete(&self, key: &str) -> Result<()> {
        self.check(key)?;
        self.inner.delete(key)
    }

    fn list(&self, prefix: &str) -> Result<Vec<String>> {
        self.check(prefix)?;
        self.inner.list(prefix)
    }
}

/// Clears `hanging` on drop so a failed assertion never leaves a daemon thread blocked
/// while its handle joins it.
struct Unhang(Arc<FaultStore>);

impl Drop for Unhang {
    fn drop(&mut self) {
        self.0.hanging.store(false, Ordering::Release);
    }
}

fn spawn_daemons(
    store: &Arc<dyn ObjectStore>,
    prefixes: &[&str],
    scratch: &Path,
) -> (Vec<CompactorDaemonHandle>, Vec<Arc<CompactorPrefixHealth>>) {
    let mut handles = Vec::with_capacity(prefixes.len());
    let mut healths = Vec::with_capacity(prefixes.len());
    for (idx, prefix) in prefixes.iter().enumerate() {
        let compactor = StatelessCompactor::new(
            format!("tra374-{idx}"),
            Arc::clone(store),
            *prefix,
            scratch.join(format!("p_{idx}")),
            None,
        )
        .unwrap();
        let (handle, health) = Arc::new(compactor).spawn_daemon_with_health(
            Duration::from_secs(1),
            3_600_000_000_000,
            32,
            16,
            250_000,
        );
        handles.push(handle);
        healths.push(health);
    }
    (handles, healths)
}

fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    loop {
        if cond() {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        thread::sleep(Duration::from_millis(50));
    }
}

#[test]
fn readiness_verdict_covers_failures_stalls_exits_and_defaults() {
    let now = 1_000_000u64;
    let a = Arc::new(CompactorPrefixHealth::new("a"));
    let b = Arc::new(CompactorPrefixHealth::new("b"));
    for h in [&a, &b] {
        h.started_unix_secs.store(now - 50, Ordering::Release);
        h.last_success_unix_secs.store(now - 5, Ordering::Release);
    }
    let both = [Arc::clone(&a), Arc::clone(&b)];

    // Healthy control.
    let info = compactor_readiness(&both, 30, now).expect("both prefixes healthy");
    assert!(info.contains(r#""prefix":"a","healthy":true"#), "{info}");
    assert!(info.contains(r#""prefix":"b","healthy":true"#), "{info}");
    assert!(info.contains(r#""stall_after_secs":30"#), "{info}");

    // Failure threshold: one below stays ready, at the threshold only `b` is named failing.
    b.consecutive_failures
        .store(COMPACTOR_MAX_CONSECUTIVE_FAILURES - 1, Ordering::Release);
    assert!(compactor_readiness(&both, 30, now).is_ok());
    b.consecutive_failures
        .store(COMPACTOR_MAX_CONSECUTIVE_FAILURES, Ordering::Release);
    *b.last_error.lock().unwrap() = Some("compact: injected \"quoted\"\nerror".into());
    let err = compactor_readiness(&both, 30, now).unwrap_err();
    assert!(err.contains("a: healthy"), "{err}");
    assert!(err.contains("b: compact: injected"), "{err}");
    // The message is embedded in the /readyz JSON body, so it must arrive escaped.
    assert!(!err.contains('\n'), "{err}");
    assert!(err.contains("\\\"quoted\\\"") && err.contains("\\n"), "{err}");
    b.consecutive_failures.store(0, Ordering::Release);
    *b.last_error.lock().unwrap() = None;

    // Stall: last success older than the window while no failure is recorded.
    b.last_success_unix_secs.store(now - 31, Ordering::Release);
    let err = compactor_readiness(&both, 30, now).unwrap_err();
    assert!(
        err.contains("b: stalled: no error-free cycle for 31s (limit 30s)"),
        "{err}"
    );
    assert!(err.contains("a: healthy"), "{err}");
    assert!(b.is_stalled(30, now) && !a.is_stalled(30, now));
    // Exactly at the window boundary is still ready.
    b.last_success_unix_secs.store(now - 30, Ordering::Release);
    assert!(compactor_readiness(&both, 30, now).is_ok());

    // A worker that has never succeeded is measured from its start.
    let fresh = Arc::new(CompactorPrefixHealth::new("c"));
    fresh.started_unix_secs.store(now - 10, Ordering::Release);
    assert_eq!(fresh.last_success_unix_secs.load(Ordering::Acquire), 0);
    assert!(
        compactor_readiness(&[Arc::clone(&fresh)], 30, now).is_ok(),
        "a worker that just started is not stalled"
    );
    fresh.started_unix_secs.store(now - 31, Ordering::Release);
    let err = compactor_readiness(&[Arc::clone(&fresh)], 30, now).unwrap_err();
    assert!(err.contains("c: stalled"), "{err}");

    // An exited worker is not ready even right after a success.
    a.worker_exited.store(true, Ordering::Release);
    let err = compactor_readiness(&both, 30, now).unwrap_err();
    assert!(err.contains("a: worker exited"), "{err}");

    // No running prefix fails closed.
    assert!(compactor_readiness(&[], 30, now).is_err());

    // Default window: K intervals, never below the floor.
    assert_eq!(default_compactor_stall_secs(0), COMPACTOR_MIN_STALL_SECS);
    assert_eq!(default_compactor_stall_secs(1), COMPACTOR_MIN_STALL_SECS);
    assert_eq!(
        default_compactor_stall_secs(30),
        (30 * COMPACTOR_STALL_INTERVALS).max(COMPACTOR_MIN_STALL_SECS)
    );
    assert_eq!(
        default_compactor_stall_secs(600),
        600 * COMPACTOR_STALL_INTERVALS
    );
}

#[test]
fn daemon_names_failing_prefix_b_only_and_recovers_within_two_cycles() {
    let tmp = TempDir::new("faults");
    let store = Arc::new(FaultStore::new(&tmp.path().join("os"), Some("b/"), None));
    store.failing.store(true, Ordering::Release);
    let dyn_store: Arc<dyn ObjectStore> = store.clone();
    let (handles, healths) = spawn_daemons(&dyn_store, &["a", "b"], &tmp.path().join("scratch"));
    let (a, b) = (Arc::clone(&healths[0]), Arc::clone(&healths[1]));
    // Keep the stall window out of the way: this test is about failing calls.
    let stall_after = 3_600;

    assert!(
        wait_until(Duration::from_secs(30), || {
            b.consecutive_failures.load(Ordering::Acquire) >= COMPACTOR_MAX_CONSECUTIVE_FAILURES
        }),
        "prefix b never reached {COMPACTOR_MAX_CONSECUTIVE_FAILURES} consecutive failed cycles"
    );
    let err = compactor_readiness(&healths, stall_after, compactor_now_unix_secs())
        .expect_err("a prefix with failing list/get must make the daemon not ready");
    assert!(err.contains("a: healthy"), "{err}");
    assert!(err.contains("b: ") && !err.contains("b: healthy"), "{err}");
    assert!(err.contains("injected object-store failure"), "{err}");

    // Every failed cycle counts an error on `b`'s manifest steps; `a` stays clean.
    for (step, n) in [
        ("compact", b.compact_errors_total.load(Ordering::Acquire)),
        ("gc", b.gc_errors_total.load(Ordering::Acquire)),
        ("prune", b.prune_errors_total.load(Ordering::Acquire)),
    ] {
        assert!(
            n >= COMPACTOR_MAX_CONSECUTIVE_FAILURES,
            "prefix b {step} errors = {n}, expected one per failed cycle"
        );
    }
    for (step, n) in [
        ("compact", a.compact_errors_total.load(Ordering::Acquire)),
        ("gc", a.gc_errors_total.load(Ordering::Acquire)),
        ("prune", a.prune_errors_total.load(Ordering::Acquire)),
        (
            "stateless_maintain",
            a.stateless_maintain_errors_total.load(Ordering::Acquire),
        ),
    ] {
        assert_eq!(n, 0, "prefix a {step} errors must stay 0");
    }
    assert_eq!(a.consecutive_failures.load(Ordering::Acquire), 0);
    assert!(a.last_success_unix_secs.load(Ordering::Acquire) > 0);
    assert!(a.cycles_total.load(Ordering::Acquire) >= 1);

    // Recovery: count cycles from a point observed after the store works again. The cycle in
    // flight at that point may still fail; the next one must succeed.
    store.failing.store(false, Ordering::Release);
    let fixed_at = b.cycles_total.load(Ordering::Acquire);
    assert!(
        wait_until(Duration::from_secs(30), || {
            b.cycles_total.load(Ordering::Acquire) >= fixed_at + 2
        }),
        "prefix b finished no cycles after the store recovered"
    );
    let info = compactor_readiness(&healths, stall_after, compactor_now_unix_secs())
        .expect("daemon must be ready again within 2 cycles of the store recovering");
    assert!(info.contains(r#""prefix":"a","healthy":true"#), "{info}");
    assert!(info.contains(r#""prefix":"b","healthy":true"#), "{info}");
    assert_eq!(b.consecutive_failures.load(Ordering::Acquire), 0);
    assert!(b.last_error_string().is_none());

    drop(handles);
}

#[test]
fn daemon_stuck_inside_store_call_reports_stall_then_recovers() {
    let tmp = TempDir::new("stall");
    let store = Arc::new(FaultStore::new(&tmp.path().join("os"), None, Some("h/")));
    store.hanging.store(true, Ordering::Release);
    let dyn_store: Arc<dyn ObjectStore> = store.clone();
    let (handles, healths) = spawn_daemons(&dyn_store, &["h"], &tmp.path().join("scratch"));
    // Declared after the handles so it drops first and releases a blocked worker before join.
    let _unhang = Unhang(Arc::clone(&store));
    let h = Arc::clone(&healths[0]);
    let stall_after = 2;

    assert!(
        wait_until(Duration::from_secs(15), || {
            store.hang_entered.load(Ordering::Acquire) > 0
        }),
        "worker never entered the blocked store call"
    );
    assert!(
        wait_until(Duration::from_secs(15), || {
            compactor_readiness(&healths, stall_after, compactor_now_unix_secs()).is_err()
        }),
        "a worker stuck inside a store call must turn not ready after the stall window"
    );
    let err = compactor_readiness(&healths, stall_after, compactor_now_unix_secs()).unwrap_err();
    assert!(err.contains("h: stalled: no error-free cycle"), "{err}");
    // The stuck call records nothing, which is why the failure count alone cannot see it.
    assert_eq!(h.consecutive_failures.load(Ordering::Acquire), 0);
    assert_eq!(h.cycles_total.load(Ordering::Acquire), 0);
    assert_eq!(h.last_success_unix_secs.load(Ordering::Acquire), 0);

    store.hanging.store(false, Ordering::Release);
    assert!(
        wait_until(Duration::from_secs(15), || {
            h.cycles_total.load(Ordering::Acquire) >= 1
        }),
        "worker finished no cycle after the store call was released"
    );
    let info = compactor_readiness(&healths, stall_after, compactor_now_unix_secs())
        .expect("a finished error-free cycle clears the stall");
    assert!(info.contains(r#""prefix":"h","healthy":true"#), "{info}");
    assert!(h.last_success_unix_secs.load(Ordering::Acquire) > 0);

    drop(handles);
}
