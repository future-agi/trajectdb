//! Timing checks for OIDC first sign-ins, through `authenticate_http_bearer` with signed
//! HS256 tokens (tenant claim and RLS column `project_id`).
//!
//! 1. Growth: the second block of first sign-ins takes at most 2x the first block (confirmed across
//!    up to 3 independent trials on a retry if a shared CI VM pauses one block).
//! 2. Lock hold: the median-of-5-rounds worst, p99, and p95 `SELECT 1` latency while new tenants
//!    sign in does not grow from 1,000 to 10,000 known tenants by more than 4x (2 ms floor), so
//!    up to two transient shared-VM preemptions out of five rounds do not flake while real lock-hold
//!    regressions still fail deterministically; on Linux the database lies in /dev/shm when a folder
//!    can be created there.
//!
//! The bounds hold only in optimized builds. Rust Gate runs this file in release
//! (`.github/workflows/rust-gate.yml`); debug runs use small blocks and check only the structure.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Barrier;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::security::{sign_jwt_hs256, OidcConfig};
use trajectdb::{DbConfig, SpanId, SyncMode, TrajectDb};

const ISSUER: &str = "https://idp.tdb-timing.example";
const AUDIENCE: &str = "trajectdb-timing";
const SECRET: &str = "tdb-timing-hs256-secret-of-at-least-32-bytes";

struct Directory(PathBuf);

impl Directory {
    fn new() -> Self {
        let name = format!("tdb-timing-{}", SpanId::new_random().to_hex());
        Self(std::env::temp_dir().join(name))
    }

    /// Create the database directory under `/dev/shm` on Linux when writable, falling back to the
    /// default temp directory otherwise.
    fn new_in_memory() -> Self {
        let name = format!("tdb-timing-{}", SpanId::new_random().to_hex());
        #[cfg(target_os = "linux")]
        {
            let shm_path = PathBuf::from("/dev/shm").join(&name);
            if std::fs::create_dir(&shm_path).is_ok() {
                return Self(shm_path);
            }
        }
        Self(std::env::temp_dir().join(name))
    }

    /// A writer with HS256 OIDC configured. Windows cannot write the OIDC settings file
    /// owner-only, so saving a symmetric secret there needs an encryption key ring.
    fn open_with_oidc(&self) -> TrajectDb {
        let mut config = DbConfig::new(&self.0);
        config.wal_sync_mode = SyncMode::Buffered;
        if cfg!(windows) {
            config.key_ring = Some(trajectdb::crypto::aead::KeyRing::new(1, [0x69; 32]));
        }
        let db = TrajectDb::open(config).unwrap();
        let mut oidc = OidcConfig::new(ISSUER, AUDIENCE);
        oidc.allowed_algs = vec!["HS256".into()];
        oidc.hs256_secret = Some(SECRET.into());
        oidc.tenant_claim = "project_id".into();
        oidc.tenant_rls_column = "project_id".into();
        db.configure_oidc(oidc).unwrap();
        db
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn signed_token(tenant: usize) -> String {
    let exp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let mut claims = BTreeMap::new();
    claims.insert("iss".to_string(), JsonValue::String(ISSUER.into()));
    claims.insert("aud".to_string(), JsonValue::String(AUDIENCE.into()));
    claims.insert("sub".to_string(), JsonValue::String(format!("user-{tenant}")));
    claims.insert("exp".to_string(), JsonValue::Int(exp as i64));
    claims.insert("role".to_string(), JsonValue::String("viewer".into()));
    claims.insert(
        "project_id".to_string(),
        JsonValue::String(format!("org-{tenant}")),
    );
    sign_jwt_hs256(None, &claims, SECRET.as_bytes())
}

fn sign_in(db: &TrajectDb, tenant: usize, token: &str) {
    let principal = db
        .authenticate_http_bearer(Some(token))
        .unwrap_or_else(|e| panic!("signed token for tenant {tenant} rejected: {e:?}"));
    assert_eq!(
        principal.tenant_scopes,
        [format!("rls:project_id=org-{tenant}")]
    );
    assert!(principal.resolved_role.is_some());
}

#[test]
fn signed_token_onboarding_growth() {
    let n = if cfg!(debug_assertions) { 50 } else { 5000 };
    // Sign every token before timing, so only authentication is measured.
    let tokens: Vec<String> = (0..2 * n).map(signed_token).collect();
    let measure_trial = |trial: usize| -> (Duration, Duration) {
        let dir = Directory::new();
        let db = dir.open_with_oidc();
        let run = |range: std::ops::Range<usize>| {
            let start = Instant::now();
            for tenant in range {
                sign_in(&db, tenant, &tokens[tenant]);
            }
            start.elapsed()
        };
        let first = run(0..n);
        let second = run(n..2 * n);
        eprintln!(
            "signed first sign-ins (trial {trial}), two blocks of {n}: {first:?} / {second:?}; ratio {:.2}",
            second.as_secs_f64() / first.as_secs_f64()
        );
        assert_eq!(db.list_roles().unwrap().len(), 2 * n);
        (first, second)
    };
    let (first, second) = measure_trial(1);
    if !cfg!(debug_assertions) && second > first * 2 {
        // Shared CI VMs can briefly preempt one block; require both fresh confirmation
        // trials to pass (2-of-3) so single-trial noise does not flake while any real
        // O(N) scaling regression still fails reliably.
        let mut trials = vec![(first, second)];
        let mut retry_passes = 0usize;
        for trial in 2..=3 {
            let pair = measure_trial(trial);
            if pair.1 <= pair.0 * 2 {
                retry_passes += 1;
            }
            trials.push(pair);
        }
        assert!(
            retry_passes == 2,
            "the second block of {n} first sign-ins exceeded 2x the first block across trials: {trials:?}"
        );
    }
}

#[test]
fn signed_onboarding_query_latency() {
    let (thresholds, count, rounds) = if cfg!(debug_assertions) {
        ([20, 100], 20, 1)
    } else {
        ([1000, 10000], 200, 5)
    };
    assert!(thresholds[0] + rounds * count <= thresholds[1]);
    let dir = Directory::new_in_memory();
    eprintln!("signed_onboarding_query_latency db dir: {}", dir.0.display());
    let db = dir.open_with_oidc();
    let total = thresholds[1] + rounds * count;
    let tokens: Vec<String> = (0..total).map(signed_token).collect();
    let mut next = 0;
    let mut median_max = Vec::new();
    let mut median_p99 = Vec::new();
    let mut median_p95 = Vec::new();
    for threshold in thresholds {
        while next < threshold {
            sign_in(&db, next, &tokens[next]);
            next += 1;
        }
        let mut round_max = Vec::with_capacity(rounds);
        let mut round_p99 = Vec::with_capacity(rounds);
        let mut round_p95 = Vec::with_capacity(rounds);
        for round in 1..=rounds {
            let gate = Barrier::new(2);
            let done = AtomicBool::new(false);
            let queries = AtomicUsize::new(0);
            let mut samples = thread::scope(|scope| {
                let worker = scope.spawn(|| {
                    db.query("SELECT 1").unwrap();
                    gate.wait();
                    let mut elapsed = Vec::new();
                    loop {
                        let start = Instant::now();
                        db.query("SELECT 1").unwrap();
                        elapsed.push(start.elapsed().as_micros());
                        queries.fetch_add(1, Ordering::Release);
                        if done.load(Ordering::Acquire) {
                            break;
                        }
                    }
                    elapsed
                });
                gate.wait();
                // Wait for a new query before each sign-in and after the last one, so every
                // sign-in is bracketed by queries. A finished (panicked) worker ends the wait, and
                // join below reports its panic.
                let wait_for_query = |seen: usize| {
                    while queries.load(Ordering::Acquire) == seen && !worker.is_finished() {
                        thread::yield_now();
                    }
                    queries.load(Ordering::Acquire)
                };
                let mut seen = wait_for_query(0);
                for _ in 0..count {
                    sign_in(&db, next, &tokens[next]);
                    next += 1;
                    seen = wait_for_query(seen);
                }
                done.store(true, Ordering::Release);
                worker.join().unwrap()
            });
            samples.sort_unstable();
            assert!(
                samples.len() >= count,
                "only {} queries ran during {count} sign-ins at {threshold} tenants (round {round})",
                samples.len()
            );
            let max = *samples.last().unwrap();
            let p99 = samples[(samples.len() * 99 / 100).min(samples.len() - 1)];
            let p95 = samples[(samples.len() * 95 / 100).min(samples.len() - 1)];
            eprintln!(
                "signed, at {threshold} (round {round}/{rounds}), {count} new tenants: {} queries; p95={p95}us p99={p99}us max={max}us",
                samples.len()
            );
            round_max.push(max);
            round_p99.push(p99);
            round_p95.push(p95);
            if round < rounds {
                thread::sleep(Duration::from_millis(25));
            }
        }
        round_max.sort_unstable();
        round_p99.sort_unstable();
        round_p95.sort_unstable();
        median_max.push(round_max[rounds / 2]);
        median_p99.push(round_p99[rounds / 2]);
        median_p95.push(round_p95[rounds / 2]);
    }
    assert_eq!(db.list_roles().unwrap().len(), next);
    if !cfg!(debug_assertions) {
        let floor = Duration::from_millis(2).as_micros();
        let base_max = median_max[0].max(floor);
        assert!(
            median_max[1] <= base_max * 4,
            "median-of-{rounds} worst query latency grew from {}us to {}us",
            median_max[0],
            median_max[1]
        );
        let base_p99 = median_p99[0].max(floor);
        assert!(
            median_p99[1] <= base_p99 * 4,
            "median-of-{rounds} p99 query latency grew from {}us to {}us",
            median_p99[0],
            median_p99[1]
        );
        let base_p95 = median_p95[0].max(floor);
        assert!(
            median_p95[1] <= base_p95 * 4,
            "median-of-{rounds} p95 query latency grew from {}us to {}us",
            median_p95[0],
            median_p95[1]
        );
    }
}
