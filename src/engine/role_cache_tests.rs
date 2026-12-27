//! Most tests pass synthetic, already verified claims to the metadata resolver. The `signed_`
//! test signs HS256 tokens and goes through `authenticate_http_bearer` with OIDC configured.
use super::*;
use std::cell::Cell;
use std::sync::Barrier;
use std::thread;

thread_local! {
    pub(super) static BUILDS: Cell<usize> = const { Cell::new(0) };
    pub(super) static POLICY_VISITS: Cell<usize> = const { Cell::new(0) };
}
fn reset_counts() {
    BUILDS.set(0);
    POLICY_VISITS.set(0);
}
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("tra369-{}", SpanId::new_random().to_hex())))
    }
    fn open(&self) -> TrajectDb {
        TrajectDb::open(self.config()).unwrap()
    }
    fn config(&self) -> DbConfig {
        let mut config = DbConfig::new(&self.0);
        config.wal_sync_mode = SyncMode::Buffered;
        config
    }
    /// Config that can save and load an HS256 secret in OIDC settings. Unix writes the settings
    /// file owner-only (`0600`), so no key ring is needed there. Windows cannot create the file
    /// owner-only, so saving or loading a symmetric secret needs an encryption key ring
    /// (`oidc_settings.rs`, `Settings::save`).
    fn config_for_symmetric_oidc(&self) -> DbConfig {
        let mut config = self.config();
        if cfg!(windows) {
            config.key_ring = Some(crate::crypto::aead::KeyRing::new(1, [0x69; 32]));
        }
        config
    }
    fn open_for_symmetric_oidc(&self) -> TrajectDb {
        TrajectDb::open(self.config_for_symmetric_oidc()).unwrap()
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn claims(tenant: usize) -> VerifiedJwtClaims {
    VerifiedJwtClaims {
        sub: "test".into(),
        alg: "synthetic".into(),
        kid: None,
        iss: "fixture".into(),
        aud: vec![],
        exp: 0,
        nbf: None,
        iat: None,
        role: "viewer".into(),
        roles: vec![],
        tenant_id: Some(format!("org-{tenant}")),
        tenant_rls_column: "project_id".into(),
        is_admin: false,
        can_write: false,
        raw_claims: BTreeMap::new(),
    }
}
fn resolve(db: &TrajectDb, i: usize) -> String {
    db.resolve_oidc_principal(&claims(i))
        .unwrap()
        .resolved_role
        .unwrap()
}
fn role(i: usize) -> RoleDef {
    RoleDef {
        role_name: format!("viewer-{i}"),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: 1,
    }
}
fn policy(i: usize) -> RlsPolicy {
    RlsPolicy {
        policy_name: format!("policy-{i}"),
        role_name: format!("Viewer-{i}"),
        table_name: "*".into(),
        filter_column: "project_id".into(),
        filter_value: format!("org-{i}"),
        created_ns: 2,
    }
}

#[test]
fn indexed_build_visits_each_policy_once() {
    let roles: Vec<(GrantedRole, RoleOrigin)> = (0..2000).map(|i| (GrantedRole::from(role(i)), RoleOrigin::OidcScoped)).collect();
    let policies: Vec<_> = (0..2000).map(policy).collect();
    reset_counts();
    let cache = AuthLookupCache::build(&[], &roles, &policies, true, false);
    assert_eq!(
        cache.roles_by_name["viewer-100"].tenant_scopes,
        ["rls:project_id=org-100"]
    );
    assert_eq!(POLICY_VISITS.get(), policies.len());
}

#[test]
fn onboarding_growth_and_rebuild_count() {
    let dir = Directory::new();
    let db = dir.open();
    let n = std::env::var("TRA369_TEST_BLOCK")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(5000);
    reset_counts();
    let run = |offset| {
        let start = Instant::now();
        for i in 0..n {
            resolve(&db, offset + i);
        }
        start.elapsed()
    };
    let first = run(0);
    let second = run(n);
    eprintln!(
        "two blocks of {n}: {first:?} / {second:?}; ratio {:.2}; builds {}",
        second.as_secs_f64() / first.as_secs_f64(),
        BUILDS.get()
    );
    assert_eq!(db.list_roles().unwrap().len(), 2 * n);
    assert_eq!(BUILDS.get(), 0);
    // On shared debug builders timing is diagnostic. Always enforce the
    // structural invariant above. Optimized runs also enforce the growth bound.
    if !cfg!(debug_assertions) {
        assert!(second <= first * 2);
    }
}

#[test]
fn concurrent_first_use_publishes_one_pair() {
    let dir = Directory::new();
    let db = dir.open();
    let gate = Barrier::new(17);
    let before = db.wal_last_lsn();
    thread::scope(|scope| {
        let lock = db.inner.write().unwrap();
        let mut callers = Vec::new();
        for _ in 0..16 {
            callers.push(scope.spawn(|| {
                gate.wait();
                resolve(&db, 17)
            }));
        }
        gate.wait();
        // Queue all misses behind the writer lock.
        thread::sleep(std::time::Duration::from_millis(75));
        drop(lock);
        let expected = callers.pop().unwrap().join().unwrap();
        for caller in callers {
            assert_eq!(caller.join().unwrap(), expected);
        }
    });
    let records = db.wal_entries_since(before, 128).unwrap();
    let count = |kind| records.iter().filter(|e| e.record_type == kind).count();
    let pairs = (
        count(WalRecordType::RolePut),
        count(WalRecordType::PolicyPut),
    );
    eprintln!("role and policy WAL records: {pairs:?}");
    assert_eq!(pairs, (1, 1));
}

#[test]
fn replay_builds_once_including_removals_and_ignores_duplicate_lsns() {
    let dir = Directory::new();
    let db = dir.open();
    let n = std::env::var("TRA369_TEST_REPLAY")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .unwrap_or(2000);
    let mut entries = Vec::new();
    for i in 0..n {
        entries.push(WalEntry {
            lsn: 2 * i as u64 + 1,
            record_type: WalRecordType::RolePut,
            payload: GrantedRole::from(role(i)).encode_bin_with_origin(RoleOrigin::OidcScoped),
        });
        entries.push(WalEntry {
            lsn: 2 * i as u64 + 2,
            record_type: WalRecordType::PolicyPut,
            payload: policy(i).encode_bin(),
        });
    }
    reset_counts();
    let start = Instant::now();
    assert_eq!(
        db.apply_replicated_wal_entries(entries.clone()).unwrap(),
        2 * n
    );
    eprintln!(
        "{n} role/policy pairs in {:?}; builds {}",
        start.elapsed(),
        BUILDS.get()
    );
    assert_eq!(db.apply_replicated_wal_entries(entries).unwrap(), 0);
    assert_eq!(BUILDS.get(), 1);
    let reader = db.lookup_cached_role_by_name("VIEWER-1").unwrap().unwrap();
    assert_eq!(reader.tenant_scopes, ["rls:project_id=org-1"]);
    let drop_record = |lsn, record_type, name: &str| {
        let mut payload = 3u64.to_le_bytes().to_vec();
        payload.extend_from_slice(name.as_bytes());
        WalEntry {
            lsn,
            record_type,
            payload,
        }
    };
    let last = 2 * n as u64;
    let changes = vec![
        drop_record(last + 1, WalRecordType::RoleDrop, "viewer-0"),
        drop_record(last + 2, WalRecordType::PolicyDrop, "policy-1"),
    ];
    reset_counts();
    assert_eq!(db.apply_replicated_wal_entries(changes).unwrap(), 2);
    assert_eq!(BUILDS.get(), 1);
    assert!(!db.role_exists("viewer-0"));
    assert_eq!(
        db.lookup_cached_role_by_name("viewer-1")
            .unwrap()
            .unwrap()
            .tenant_scopes,
        ["role:viewer-1"]
    );
}

#[test]
fn writer_reopen_scope_transition_and_row_visibility() {
    let dir = Directory::new();
    let db = dir.open();
    db.create_role(role(1)).unwrap();
    let existing = || db.lookup_cached_role_by_name("viewer-1").unwrap().unwrap();
    assert!(existing().unscoped_single_tenant);
    let a = resolve(&db, 101);
    assert_eq!(existing().tenant_scopes, ["role:viewer-1"]);
    assert!(!existing().unscoped_single_tenant);
    let b = resolve(&db, 102);
    let before = db.wal_last_lsn();
    assert_eq!(a, resolve(&db, 101));
    assert_eq!(db.wal_last_lsn(), before);
    db.query(
        "CREATE TABLE project_events (project_id String, id Int64) ENGINE = MergeTree ORDER BY id",
    )
    .unwrap();
    db.query("INSERT INTO project_events VALUES ('org-101',1),('org-102',2)")
        .unwrap();
    for (role, id) in [(&a, 1), (&b, 2)] {
        let result = db
            .query_as_role("SELECT id FROM project_events", Some(role))
            .unwrap();
        assert_eq!(result.rows, vec![vec![JsonValue::Int(id)]]);
    }
    let mut admin = claims(0);
    admin.tenant_id = None;
    admin.is_admin = true;
    let principal = db.resolve_oidc_principal(&admin).unwrap();
    assert!(principal.is_admin && principal.resolved_role.is_none());
    db.flush().unwrap();
    drop(db);
    let reopened = dir.open();
    let before = reopened.wal_last_lsn();
    assert!(reopened.role_exists(&a));
    assert_eq!(a, resolve(&reopened, 101));
    assert_eq!(reopened.wal_last_lsn(), before);
}

#[test]
fn reader_keeps_ephemeral_pairs_out_of_durable_state() {
    let dir = Directory::new();
    let writer = dir.open();
    let stored = resolve(&writer, 42);
    writer.flush().unwrap();
    drop(writer);
    let reader = TrajectDb::open(DbConfig::new(&dir.0).with_read_only(true)).unwrap();
    let before = reader.wal_last_lsn();
    assert_eq!(stored, resolve(&reader, 42));
    let mut request = claims(43);
    request.can_write = true;
    let principal = reader.resolve_oidc_principal(&request).unwrap();
    assert!(!principal.can_write);
    let transient = principal.resolved_role.unwrap();
    assert!(reader.role_exists(&transient));
    assert_eq!(transient, resolve(&reader, 43));
    assert_eq!(before, reader.wal_last_lsn());
    drop(reader);
    let writer = dir.open();
    assert!(writer.role_exists(&stored));
    assert!(!writer.role_exists(&transient));
}

#[test]
fn invalidated_cache_recovers_every_role_and_policy() {
    let dir = Directory::new();
    let db = dir.open();
    let existing = resolve(&db, 11);
    *db.auth_cache.write().unwrap() = AuthLookupCache::invalidated();
    let added = resolve(&db, 12);
    for (name, id) in [(existing, 11), (added, 12)] {
        let info = db.lookup_cached_role_by_name(&name).unwrap().unwrap();
        assert_eq!(info.tenant_scopes, [format!("rls:project_id=org-{id}")]);
        assert_eq!(info.rls_policies.len(), 1);
    }
}

#[test]
fn query_latency_during_onboarding() {
    let dir = Directory::new();
    let db = dir.open();
    let small = std::env::var_os("TRA369_TEST_BLOCK").is_some();
    let thresholds = if small { [20, 100] } else { [1000, 10000] };
    let count = if small { 20 } else { 200 };
    let mut next = 0;
    let mut total_builds = 0;
    let mut worst = Vec::new();
    let mut worst_p99 = Vec::new();
    for threshold in thresholds {
        while next < threshold {
            resolve(&db, next);
            next += 1;
        }
        let gate = Barrier::new(2);
        let done = std::sync::atomic::AtomicBool::new(false);
        let queries = std::sync::atomic::AtomicUsize::new(0);
        reset_counts();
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
            // Wait for a new query before each sign-in and after the last one, so every sign-in
            // is bracketed by queries. A finished (panicked) worker ends the wait, and join below
            // reports its panic.
            let wait_for_query = |seen: usize| {
                while queries.load(Ordering::Acquire) == seen && !worker.is_finished() {
                    thread::yield_now();
                }
                queries.load(Ordering::Acquire)
            };
            let mut seen = wait_for_query(0);
            for _ in 0..count {
                resolve(&db, next);
                next += 1;
                seen = wait_for_query(seen);
            }
            done.store(true, Ordering::Release);
            worker.join().unwrap()
        });
        samples.sort();
        assert!(
            samples.len() >= count,
            "only {} queries ran during {count} sign-ins at {threshold} tenants",
            samples.len()
        );
        let max = *samples.last().unwrap();
        let p99 = samples[(samples.len() * 99 / 100).min(samples.len() - 1)];
        eprintln!(
            "at {threshold}, {count} new tenants: {} queries; p95={}us max={max}us; builds={}",
            samples.len(),
            samples[samples.len() * 95 / 100],
            BUILDS.get()
        );
        eprintln!("at {threshold}: p99={p99}us");
        worst.push(max);
        worst_p99.push(p99);
        total_builds += BUILDS.get();
    }
    assert_eq!(total_builds, 0);
    // Check 2: the worst query latency while new tenants sign in must not grow with the tenants
    // already known (no first sign-in holds a lock for work proportional to them). Timing is
    // diagnostic on shared debug builders; optimized runs enforce the bound. The 2 ms floor
    // absorbs scheduler noise in microsecond-scale maxima. The p99 bound sits beside the max
    // bound; it does not replace it.
    if !cfg!(debug_assertions) {
        let base = worst[0].max(2_000);
        assert!(
            worst[1] <= base * 4,
            "worst query latency grew from {}us to {}us",
            worst[0],
            worst[1]
        );
        let base_p99 = worst_p99[0].max(2_000);
        assert!(
            worst_p99[1] <= base_p99 * 4,
            "p99 query latency grew from {}us to {}us",
            worst_p99[0],
            worst_p99[1]
        );
    }
}

#[test]
fn pitr_replays_pairs_and_reopens_with_the_same_scopes() {
    let source = Directory::new();
    let target = Directory::new();
    let db = source.open();
    let names: Vec<_> = (1..=8).map(|id| resolve(&db, id)).collect();
    let lsn = db.wal_last_lsn();
    db.inner.write().unwrap().wal.sync().unwrap();
    reset_counts();
    let replayed = TrajectDb::restore_pitr(&source.0, &target.0, lsn).unwrap();
    assert_eq!(replayed, 16);
    // Opening the empty staging database builds the initial cache too.
    assert_eq!(BUILDS.get(), 2);
    let restored = target.open();
    let before = restored.wal_last_lsn();
    for (offset, name) in names.iter().enumerate() {
        assert_eq!(&resolve(&restored, offset + 1), name);
    }
    assert_eq!(restored.wal_last_lsn(), before);
}

#[test]
fn policies_loaded_before_the_role_join_the_new_scope() {
    let reference = Directory::new();
    let name = resolve(&reference.open(), 77);
    let dir = Directory::new();
    let db = dir.open();
    let mut prior = policy(77);
    prior.role_name = name.to_ascii_uppercase();
    prior.filter_column = "Region".into();
    prior.filter_value = "west".into();
    db.create_policy(prior).unwrap();
    reset_counts();
    assert_eq!(resolve(&db, 77), name);
    let info = db.lookup_cached_role_by_name(&name).unwrap().unwrap();
    assert_eq!(info.tenant_scopes, ["rls:project_id=org-77&region=west"]);
    assert_eq!(info.rls_policies.len(), 2);
    assert_eq!(BUILDS.get(), 0);
}

const OIDC_ISSUER: &str = "https://idp.tra369.example";
const OIDC_AUDIENCE: &str = "trajectdb-tra369";
const OIDC_SECRET: &str = "tra369-hs256-test-secret-of-at-least-32-bytes";

/// HS256 OIDC whose tenant claim and RLS column are both `project_id`, like `claims` above.
fn signed_oidc_config() -> OidcConfig {
    let mut cfg = OidcConfig::new(OIDC_ISSUER, OIDC_AUDIENCE);
    cfg.allowed_algs = vec!["HS256".into()];
    cfg.hs256_secret = Some(OIDC_SECRET.into());
    cfg.tenant_claim = "project_id".into();
    cfg.tenant_rls_column = "project_id".into();
    cfg
}

fn configure_signed_oidc(db: &TrajectDb) {
    db.configure_oidc(signed_oidc_config()).unwrap();
}

/// Windows cannot make the local OIDC settings file owner-only, so without a key ring an HS256
/// secret is refused instead of being saved in plaintext, and the previous settings stay.
#[cfg(windows)]
#[test]
fn windows_refuses_plaintext_symmetric_oidc_settings_without_a_key_ring() {
    let dir = Directory::new();
    let db = dir.open();
    let err = db
        .configure_oidc(signed_oidc_config())
        .expect_err("an HS256 secret must not be saved in plaintext on Windows");
    assert!(
        matches!(&err, DbError::InvalidArgument(m) if m.contains("encryption key ring")),
        "{err:?}"
    );
    assert!(!dir.0.join("oidc_settings.bin").exists());
    assert!(!db.has_oidc_configured());
}

fn signed_token(tenant: usize) -> String {
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let mut claims = BTreeMap::new();
    claims.insert("iss".to_string(), JsonValue::String(OIDC_ISSUER.into()));
    claims.insert("aud".to_string(), JsonValue::String(OIDC_AUDIENCE.into()));
    claims.insert("sub".to_string(), JsonValue::String(format!("user-{tenant}")));
    claims.insert("exp".to_string(), JsonValue::Int(exp as i64));
    claims.insert("role".to_string(), JsonValue::String("viewer".into()));
    claims.insert(
        "project_id".to_string(),
        JsonValue::String(format!("org-{tenant}")),
    );
    crate::security::sign_jwt_hs256(None, &claims, OIDC_SECRET.as_bytes())
}

fn authenticate_signed(db: &TrajectDb, tenant: usize) -> String {
    let principal = db
        .authenticate_http_bearer(Some(&signed_token(tenant)))
        .unwrap_or_else(|e| panic!("signed token for tenant {tenant} rejected: {e:?}"));
    assert_eq!(principal.auth_method, "oidc_jwt");
    assert_eq!(
        principal.tenant_scopes,
        [format!("rls:project_id=org-{tenant}")]
    );
    principal.resolved_role.unwrap()
}

/// Checks 1 and 3 with real HS256 tokens through `authenticate_http_bearer`: sixteen concurrent
/// first sign-ins of one tenant write one role/policy pair, and an onboarding block adds pairs
/// to the cache without a rebuild.
#[test]
fn signed_tokens_first_use_and_onboarding_through_bearer_auth() {
    let dir = Directory::new();
    let db = dir.open_for_symmetric_oidc();
    configure_signed_oidc(&db);
    let before = db.wal_last_lsn();
    let gate = Barrier::new(17);
    thread::scope(|scope| {
        let lock = db.inner.write().unwrap();
        let mut callers = Vec::new();
        for _ in 0..16 {
            callers.push(scope.spawn(|| {
                gate.wait();
                authenticate_signed(&db, 17)
            }));
        }
        gate.wait();
        // Queue all misses behind the writer lock.
        thread::sleep(std::time::Duration::from_millis(75));
        drop(lock);
        let expected = callers.pop().unwrap().join().unwrap();
        for caller in callers {
            assert_eq!(caller.join().unwrap(), expected);
        }
    });
    let records = db.wal_entries_since(before, 128).unwrap();
    let count = |kind| records.iter().filter(|e| e.record_type == kind).count();
    let pairs = (
        count(WalRecordType::RolePut),
        count(WalRecordType::PolicyPut),
    );
    assert_eq!(pairs, (1, 1));

    // `configure_oidc` rebuilt the cache above; signed first sign-ins must not rebuild it.
    reset_counts();
    let block = 64;
    for tenant in 1000..1000 + block {
        let name = authenticate_signed(&db, tenant);
        let info = db.lookup_cached_role_by_name(&name).unwrap().unwrap();
        assert_eq!(info.tenant_scopes, [format!("rls:project_id=org-{tenant}")]);
    }
    assert_eq!(BUILDS.get(), 0);
    assert_eq!(db.list_roles().unwrap().len(), block + 1);
    // A repeat sign-in, signed or with the same synthetic claims, binds to the stored role and
    // writes nothing.
    let lsn = db.wal_last_lsn();
    let again = authenticate_signed(&db, 1000);
    assert_eq!(again, resolve(&db, 1000));
    assert_eq!(db.wal_last_lsn(), lsn);
    assert_eq!(BUILDS.get(), 0);
}

#[test]
fn tenant_query_policy_lookup_scales_independently_of_tenant_count() {
    let dir = Directory::new();
    let mut cfg = dir.config();
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    // Seed a few spans for tenant_0 and tenant_1.
    for t in 0..2usize {
        for s in 0..5u64 {
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("op_{t}_{s}");
            sp.start_ns = 1_700_000_000_000_000_000 + s * 1_000_000;
            sp.end_ns = sp.start_ns + 500_000;
            sp.attributes
                .insert("project_id".into(), JsonValue::String(format!("org-{t}")));
            db.ingest_span(sp).unwrap();
        }
    }

    // Create 10 initial roles + policies via public API so auth_cache knows tenant_role_0.
    for i in 0..10usize {
        let r = RoleDef {
            role_name: format!("tenant_role_{i}"),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: None,
            created_ns: 1,
        };
        let p = RlsPolicy {
            policy_name: format!("pol_{i}"),
            role_name: format!("tenant_role_{i}"),
            table_name: "spans".into(),
            filter_column: "project_id".into(),
            filter_value: format!("org-{i}"),
            created_ns: 1,
        };
        db.create_role(r).unwrap();
        db.create_policy(p).unwrap();
    }
    db.set_role(Some("tenant_role_0".into())).unwrap();

    // Positive control: tenant_role_0 sees only its 5 spans (not tenant_1's).
    let res = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(res.rows[0][0].as_i64(), Some(5));
    let pt = db
        .query("SELECT name FROM spans WHERE name = 'op_0_0'")
        .unwrap();
    assert_eq!(pt.rows.len(), 1);
    let cross = db
        .query("SELECT name FROM spans WHERE name = 'op_1_0'")
        .unwrap();
    assert_eq!(cross.rows.len(), 0);

    // Measure median uncached query latency at 10 policies.
    let measure_median_us = || -> u128 {
        let mut times = Vec::with_capacity(30);
        for _ in 0..30 {
            let t0 = Instant::now();
            let r = db.query("SELECT COUNT(*) FROM spans").unwrap();
            assert_eq!(r.rows[0][0].as_i64(), Some(5));
            times.push(t0.elapsed().as_micros());
        }
        times.sort_unstable();
        times[times.len() / 2]
    };
    let med_10 = measure_median_us().max(1);

    // Bulk load 5,000 additional tenant policies directly into eval_lsm.
    {
        let mut inner = db.inner.write().unwrap();
        for i in 10..5010usize {
            let p = RlsPolicy {
                policy_name: format!("pol_{i}"),
                role_name: format!("tenant_role_{i}"),
                table_name: "spans".into(),
                filter_column: "project_id".into(),
                filter_value: format!("org-{i}"),
                created_ns: 1,
            };
            inner.eval_lsm.put_policy(&p).unwrap();
        }
    }

    let med_5010 = measure_median_us();
    assert_eq!(db.stats().unwrap().query_cache_hits, 0);

    // Verify dropping a policy takes effect immediately on the next query.
    db.set_role(None).unwrap();
    db.drop_policy("pol_0").unwrap();
    db.set_role(Some("tenant_role_0".into())).unwrap();
    // With pol_0 dropped, tenant_role_0 no longer has an RLS filter on spans (sees all 10 spans).
    let after_drop = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(after_drop.rows[0][0].as_i64(), Some(10));
    db.set_role(None).unwrap();

    // With an O(1) per-role policy index, 5,010 policies must not cause a linear slowdown.
    assert!(
        med_5010 <= med_10.saturating_mul(2).saturating_add(150),
        "tenant query latency grew linearly with policy count: med_10={med_10}us, med_5010={med_5010}us"
    );
}

#[test]
fn policy_index_performs_zero_policy_decodes_per_tenant_query() {
    let dir = Directory::new();
    let mut cfg = dir.config();
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    db.create_role(RoleDef {
        role_name: "tenant_a".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_a".into(),
        role_name: "tenant_a".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "org-a".into(),
        created_ns: 1,
    })
    .unwrap();
    {
        let mut inner = db.inner.write().unwrap();
        for i in 0..2000usize {
            inner
                .eval_lsm
                .put_policy(&RlsPolicy {
                    policy_name: format!("extra_pol_{i}"),
                    role_name: format!("other_role_{i}"),
                    table_name: "spans".into(),
                    filter_column: "project_id".into(),
                    filter_value: format!("org-{i}"),
                    created_ns: 1,
                })
                .unwrap();
        }
    }
    db.set_role(Some("tenant_a".into())).unwrap();
    // Warm the lazy per-role policy index once.
    let _ = db.query("SELECT COUNT(*) FROM spans").unwrap();
    let before = crate::storage::eval_lsm::eval_lsm_policy_decode_count();
    for _ in 0..25 {
        let _ = db.query("SELECT COUNT(*) FROM spans").unwrap();
    }
    let after = crate::storage::eval_lsm::eval_lsm_policy_decode_count();
    db.set_role(None).unwrap();
    assert_eq!(
        after - before,
        0,
        "warm per-role policy index must perform zero policy decodes across repeated queries"
    );
}

#[test]
fn policy_index_tombstone_blocks_older_version_write() {
    let dir = Directory::new();
    let db = dir.open();
    let make_pol = |ver: u64| RlsPolicy {
        policy_name: "pol_lww".into(),
        role_name: "role_lww".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "org-lww".into(),
        created_ns: ver,
    };

    // 1. In-memory warm index: write v=100, delete v=200, then apply an older v=150 write.
    {
        let mut inner = db.inner.write().unwrap();
        inner.eval_lsm.put_policy(&make_pol(100)).unwrap();
        // Warm the lazy per-role policy index.
        assert_eq!(inner.eval_lsm.policies_for_role("role_lww").unwrap().len(), 1);
        assert!(inner.eval_lsm.has_any_policy().unwrap());

        inner.eval_lsm.delete_policy("pol_lww", 200).unwrap();
        assert!(inner.eval_lsm.policies_for_role("role_lww").unwrap().is_empty());
        assert!(!inner.eval_lsm.has_policy_for_role("role_lww").unwrap());
        assert!(!inner.eval_lsm.has_any_policy().unwrap());

        // Older out-of-order write after tombstone must not resurrect the policy.
        inner.eval_lsm.put_policy(&make_pol(150)).unwrap();
        assert!(
            inner.eval_lsm.policies_for_role("role_lww").unwrap().is_empty(),
            "older write after tombstone must not resurrect policy in memtable"
        );
        assert!(!inner.eval_lsm.has_any_policy().unwrap());

        // 2. Flush tombstone to SST, reload lazy index, and send another older write v=175.
        inner.eval_lsm.flush().unwrap();
        inner.eval_lsm.invalidate_inventory_cache();
        assert!(inner.eval_lsm.policies_for_role("role_lww").unwrap().is_empty());
        assert!(!inner.eval_lsm.has_any_policy().unwrap());

        inner.eval_lsm.put_policy(&make_pol(175)).unwrap();
        assert!(
            inner.eval_lsm.policies_for_role("role_lww").unwrap().is_empty(),
            "older write after flushed SST tombstone must not resurrect policy"
        );
        assert!(!inner.eval_lsm.has_any_policy().unwrap());

        // Positive control: a strictly newer write v=300 restores the policy cleanly.
        inner.eval_lsm.put_policy(&make_pol(300)).unwrap();
        assert_eq!(inner.eval_lsm.policies_for_role("role_lww").unwrap().len(), 1);
        assert!(inner.eval_lsm.has_policy_for_role("role_lww").unwrap());
        assert!(inner.eval_lsm.has_any_policy().unwrap());
    }
}

#[test]
fn role_index_performs_zero_sst_block_reads_after_eval_lsm_flush() {
    let dir = Directory::new();
    let mut cfg = dir.config();
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    for t in 0..2usize {
        for s in 0..5u64 {
            let mut sp = Span::default();
            sp.trace_id = TraceId::new_random();
            sp.span_id = SpanId::new_random();
            sp.name = format!("blk_op_{t}_{s}");
            sp.start_ns = 1_700_000_000_000_000_000 + s * 1_000_000;
            sp.end_ns = sp.start_ns + 500_000;
            sp.attributes
                .insert("project_id".into(), JsonValue::String(format!("org-{t}")));
            db.ingest_span(sp).unwrap();
        }
    }

    db.create_role(RoleDef {
        role_name: "tenant_role_0".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_0".into(),
        role_name: "tenant_role_0".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "org-0".into(),
        created_ns: 1,
    })
    .unwrap();

    // Cross the default 512 KB eval_lsm_flush_bytes threshold so roles flush to disk `.tsst` files,
    // then drain any remaining memtable entries so durable roles reside strictly in SSTables.
    {
        let mut inner = db.inner.write().unwrap();
        for i in 1..5_010usize {
            inner
                .eval_lsm
                .put_policy(&RlsPolicy {
                    policy_name: format!("pol_{i}"),
                    role_name: format!("tenant_role_{i}"),
                    table_name: "spans".into(),
                    filter_column: "project_id".into(),
                    filter_value: format!("org-{i}"),
                    created_ns: 1,
                })
                .unwrap();
        }
        assert!(
            inner.eval_lsm.sst_count() >= 1,
            "bulk policy load must exceed eval_lsm_flush_bytes and produce at least one .tsst"
        );
        let _ = inner.eval_lsm.flush().unwrap();
        assert_eq!(inner.eval_lsm.memtable_len(), 0);
    }

    db.set_role(Some("tenant_role_0".into())).unwrap();
    let first = db.query("SELECT COUNT(*) FROM spans").unwrap();
    assert_eq!(first.rows[0][0].as_i64(), Some(5));

    let blocks_before = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
    let decodes_before = crate::storage::eval_lsm::eval_lsm_role_decode_count();
    for _ in 0..25 {
        let res = db.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(res.rows[0][0].as_i64(), Some(5));
    }
    let blocks_after = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
    let decodes_after = crate::storage::eval_lsm::eval_lsm_role_decode_count();
    assert_eq!(
        blocks_after - blocks_before,
        0,
        "warm role index must perform zero SST block reads after eval_lsm flush"
    );
    assert_eq!(
        decodes_after - decodes_before,
        0,
        "warm role index must perform zero role decodes after eval_lsm flush"
    );
    assert_eq!(db.stats().unwrap().query_cache_hits, 0);
    db.set_role(None).unwrap();
    db.flush().unwrap();
    drop(db);

    // Reopen read-write from disk and confirm repeated queries perform zero SST block reads.
    {
        let mut rw_cfg = dir.config();
        rw_cfg.enable_query_cache = false;
        let rw = TrajectDb::open(rw_cfg).unwrap();
        assert!(rw.inner.read().unwrap().eval_lsm.sst_count() >= 1);
        rw.set_role(Some("tenant_role_0".into())).unwrap();
        let first = rw.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(first.rows[0][0].as_i64(), Some(5));

        let b0 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
        let d0 = crate::storage::eval_lsm::eval_lsm_role_decode_count();
        for _ in 0..10 {
            let res = rw.query("SELECT COUNT(*) FROM spans").unwrap();
            assert_eq!(res.rows[0][0].as_i64(), Some(5));
        }
        assert_eq!(
            crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b0,
            0,
            "reopened read-write DB must perform zero SST block reads on repeated role queries"
        );
        assert_eq!(
            crate::storage::eval_lsm::eval_lsm_role_decode_count() - d0,
            0
        );
    }

    // Reopen read-only from disk: durable roles stay zero-I/O and ephemeral overrides work immediately.
    {
        let mut ro_cfg = dir.config();
        ro_cfg.enable_query_cache = false;
        ro_cfg.read_only = true;
        let ro = TrajectDb::open(ro_cfg).unwrap();
        ro.set_role(Some("tenant_role_0".into())).unwrap();
        let first = ro.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(first.rows[0][0].as_i64(), Some(5));

        let b0 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
        let d0 = crate::storage::eval_lsm::eval_lsm_role_decode_count();
        for _ in 0..10 {
            let res = ro.query("SELECT COUNT(*) FROM spans").unwrap();
            assert_eq!(res.rows[0][0].as_i64(), Some(5));
        }
        assert_eq!(
            crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b0,
            0,
            "read-only DB must perform zero SST block reads on repeated role queries"
        );
        assert_eq!(
            crate::storage::eval_lsm::eval_lsm_role_decode_count() - d0,
            0
        );

        ro.register_ephemeral_role(RoleDef {
            role_name: "ephemeral_reader".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: None,
            created_ns: 10,
        })
        .unwrap();
        ro.set_role(Some("ephemeral_reader".into())).unwrap();
        let eph_res = ro.query("SELECT COUNT(*) FROM spans").unwrap();
        assert_eq!(eph_res.rows[0][0].as_i64(), Some(10));
        ro.revoke_ephemeral_role("ephemeral_reader").unwrap();
        assert!(
            ro.query("SELECT COUNT(*) FROM spans").is_err(),
            "revoked ephemeral role must be rejected on the very next query"
        );
        ro.revoke_ephemeral_role("tenant_role_0").unwrap();
        ro.set_role(Some("tenant_role_0".into())).unwrap();
        assert!(
            ro.query("SELECT COUNT(*) FROM spans").is_err(),
            "ephemeral revocation must mask durable role on the very next query"
        );
    }

    // Stateless-S3 open and reader refresh keep role lookups zero-I/O and reflect updates immediately.
    {
        let store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let writer_dir = Directory::new();
        let reader_dir = Directory::new();
        let mut w_cfg = writer_dir.config();
        w_cfg.enable_query_cache = false;
        w_cfg.stateless_s3 = Some((
            Arc::clone(&store),
            crate::storage::stateless_ingest::StatelessS3Config::new("role-idx", &writer_dir.0)
                .with_manifest_poll_ttl_ms(0),
        ));
        let writer = TrajectDb::open(w_cfg).unwrap();
        let mut sp = Span::default();
        sp.trace_id = TraceId::new_random();
        sp.span_id = SpanId::new_random();
        sp.name = "s3_span".into();
        sp.start_ns = 1_700_000_000_000_000_000;
        sp.end_ns = sp.start_ns + 1_000;
        writer.ingest_span(sp).unwrap();
        writer
            .create_role(RoleDef {
                role_name: "s3_reader".into(),
                is_superuser: false,
                can_write: false,
                can_admin: false,
                allowed_tables: HashSet::from(["spans".into()]),
                api_key: None,
                created_ns: 1,
            })
            .unwrap();
        writer.flush().unwrap();

        let mut r_cfg = reader_dir.config();
        r_cfg.enable_query_cache = false;
        r_cfg.read_only = true;
        r_cfg.stateless_s3 = Some((
            Arc::clone(&store),
            crate::storage::stateless_ingest::StatelessS3Config::new("role-idx", &reader_dir.0)
                .with_manifest_poll_ttl_ms(0),
        ));
        let reader = TrajectDb::open(r_cfg).unwrap();
        reader.set_role(Some("s3_reader".into())).unwrap();
        assert_eq!(
            reader.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(1)
        );
        let b0 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
        assert_eq!(
            reader.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
            Some(1)
        );
        assert_eq!(
            crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b0,
            0
        );

        writer.revoke_role_table("s3_reader", "spans", false).unwrap();
        reader.refresh_object_store_manifest_nonblocking().unwrap();
        assert!(
            reader.query("SELECT COUNT(*) FROM spans").is_err(),
            "stateless-S3 reader refresh must pick up revoked role privileges immediately"
        );
    }
}

#[test]
fn role_index_reflects_privilege_changes_drop_and_keyed_snapshot_immediately() {
    let dir = Directory::new();
    let mut cfg = dir.config();
    cfg.enable_query_cache = false;
    let db = TrajectDb::open(cfg).unwrap();

    for t in 0..2usize {
        let mut sp = Span::default();
        sp.trace_id = TraceId::new_random();
        sp.span_id = SpanId::new_random();
        sp.name = format!("mut_op_{t}");
        sp.start_ns = 1_700_000_000_000_000_000 + t as u64 * 1_000_000;
        sp.end_ns = sp.start_ns + 500_000;
        sp.attributes
            .insert("project_id".into(), JsonValue::String(format!("org-{t}")));
        db.ingest_span(sp).unwrap();
    }

    db.create_role(RoleDef {
        role_name: "analyst".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: "pol_analyst".into(),
        role_name: "analyst".into(),
        table_name: "spans".into(),
        filter_column: "project_id".into(),
        filter_value: "org-0".into(),
        created_ns: 1,
    })
    .unwrap();
    {
        let mut inner = db.inner.write().unwrap();
        let _ = inner.eval_lsm.flush().unwrap();
        assert!(inner.eval_lsm.sst_count() >= 1);
    }

    // Warm the role index and verify repeated queries do zero SST block reads.
    let initial = db
        .query_as_role("SELECT COUNT(*) FROM spans", Some("analyst"))
        .unwrap();
    assert_eq!(initial.rows[0][0].as_i64(), Some(1));
    let b0 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
    let second = db
        .query_as_role("SELECT COUNT(*) FROM spans", Some("analyst"))
        .unwrap();
    assert_eq!(second.rows[0][0].as_i64(), Some(1));
    assert_eq!(
        crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b0,
        0
    );

    // Revoking SELECT takes effect immediately on the very next query.
    db.revoke_role_table("analyst", "spans", false).unwrap();
    assert!(
        db.query_as_role("SELECT COUNT(*) FROM spans", Some("analyst"))
            .is_err(),
        "revoking SELECT on spans must take effect on the very next query"
    );

    // Re-granting SELECT takes effect immediately on the very next query with zero SST block reads.
    db.grant_role_table("analyst", "spans", false).unwrap();
    let b1 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
    let regranted = db
        .query_as_role("SELECT COUNT(*) FROM spans", Some("analyst"))
        .unwrap();
    assert_eq!(regranted.rows[0][0].as_i64(), Some(1));
    assert_eq!(
        crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b1,
        0
    );

    // Dropping the role takes effect immediately on the very next query.
    db.drop_role("analyst").unwrap();
    assert!(
        db.query_as_role("SELECT COUNT(*) FROM spans", Some("analyst"))
            .is_err(),
        "dropping a role must reject the very next query by that role"
    );

    // Keyed snapshot import updates existing roles, deletes dropped roles, and adds new roles immediately.
    let src_dir = Directory::new();
    let src_db = src_dir.open();
    src_db.inner.write().unwrap().eval_lsm.retain_raft_tombstones = true;
    src_db
        .create_role(RoleDef {
            role_name: "snap_keep".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: None,
            created_ns: 100,
        })
        .unwrap();
    src_db
        .create_role(RoleDef {
            role_name: "snap_drop".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: None,
            created_ns: 100,
        })
        .unwrap();
    src_db.drop_role("snap_drop").unwrap();

    db.create_role(RoleDef {
        role_name: "snap_drop".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: 1,
    })
    .unwrap();
    assert_eq!(
        db.query_as_role("SELECT COUNT(*) FROM spans", Some("snap_drop"))
            .unwrap()
            .rows[0][0]
            .as_i64(),
        Some(2)
    );

    let mut snap_chunks = Vec::new();
    src_db
        .stream_keyed_tables_chunks(1024 * 1024, |chunk| {
            snap_chunks.push(chunk);
            Ok(())
        })
        .unwrap();
    assert!(!snap_chunks.is_empty());
    for chunk in &snap_chunks {
        db.import_keyed_tables_json(chunk).unwrap();
    }
    assert!(
        db.query_as_role("SELECT COUNT(*) FROM spans", Some("snap_drop"))
            .is_err(),
        "role deleted in keyed snapshot must be rejected on the very next query"
    );
    let b2 = crate::storage::eval_lsm::eval_lsm_sst_block_read_count();
    let kept = db
        .query_as_role("SELECT COUNT(*) FROM spans", Some("snap_keep"))
        .unwrap();
    assert_eq!(kept.rows[0][0].as_i64(), Some(2));
    assert_eq!(
        crate::storage::eval_lsm::eval_lsm_sst_block_read_count() - b2,
        0
    );
}

#[test]
fn role_index_tombstone_blocks_older_version_write() {
    let dir = Directory::new();
    let db = dir.open();
    let make_role = |ver: u64| RoleDef {
        role_name: "role_lww".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        api_key: None,
        created_ns: ver,
    };

    // 1. In-memory warm index: write v=100, delete v=200, then apply an older v=150 write.
    {
        let mut inner = db.inner.write().unwrap();
        inner.eval_lsm.put_role(&make_role(100)).unwrap();
        assert!(inner.eval_lsm.get_role("role_lww").unwrap().is_some());

        inner.eval_lsm.delete_role("role_lww", 200).unwrap();
        assert!(inner.eval_lsm.get_role("role_lww").unwrap().is_none());

        inner.eval_lsm.put_role(&make_role(150)).unwrap();
        assert!(
            inner.eval_lsm.get_role("role_lww").unwrap().is_none(),
            "older write after tombstone must not resurrect role in warm index"
        );

        // 2. Flush tombstone to SST, reload lazy index, and send another older write v=175.
        inner.eval_lsm.flush().unwrap();
        inner.eval_lsm.invalidate_inventory_cache();
        assert!(inner.eval_lsm.get_role("role_lww").unwrap().is_none());

        inner.eval_lsm.put_role(&make_role(175)).unwrap();
        assert!(
            inner.eval_lsm.get_role("role_lww").unwrap().is_none(),
            "older write after flushed SST tombstone must not resurrect role"
        );

        // Positive control: a strictly newer write v=300 restores the role cleanly.
        inner.eval_lsm.put_role(&make_role(300)).unwrap();
        assert!(inner.eval_lsm.get_role("role_lww").unwrap().is_some());

        // 3. CLI role install/drop updates the warm index in-place and respects masking.
        let cli_role = GrantedRole::from(RoleDef {
            role_name: "cli_ops".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: None,
            created_ns: 400,
        });
        inner.eval_lsm.install_cli_roles(&[], &[cli_role], 400);
        let (_, origin) = inner
            .eval_lsm
            .get_role_with_origin("cli_ops")
            .unwrap()
            .expect("CLI role must appear in warm role index");
        assert_eq!(origin, RoleOrigin::CliManaged);

        inner.ephemeral_cli_roles_masked = true;
        assert!(inner.get_role_effective("cli_ops").unwrap().is_none());
        assert!(inner.get_role_effective("role_lww").unwrap().is_some());
        inner.ephemeral_cli_roles_masked = false;

        inner
            .eval_lsm
            .install_cli_roles(&["cli_ops".to_string()], &[], 500);
        assert!(inner.eval_lsm.get_role("cli_ops").unwrap().is_none());
    }
}

fn oidc_writer_config() -> OidcConfig {
    let mut cfg = signed_oidc_config();
    cfg.write_roles = vec!["writer".into()];
    cfg
}

fn signed_role_token(role: &str, tenant: &str) -> String {
    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let mut claims = BTreeMap::new();
    claims.insert("iss".to_string(), JsonValue::String(OIDC_ISSUER.into()));
    claims.insert("aud".to_string(), JsonValue::String(OIDC_AUDIENCE.into()));
    claims.insert(
        "sub".to_string(),
        JsonValue::String(format!("user-{role}-{tenant}")),
    );
    claims.insert("exp".to_string(), JsonValue::Int(exp as i64));
    claims.insert("role".to_string(), JsonValue::String(role.into()));
    claims.insert("project_id".to_string(), JsonValue::String(tenant.into()));
    crate::security::sign_jwt_hs256(None, &claims, OIDC_SECRET.as_bytes())
}

fn expected_oidc_names(role: &str, effective_can_write: bool, tenant: &str) -> (String, String) {
    let col_norm = "project_id";
    let role_ident = super::sanitize_oidc_role_ident(role);
    let mut h = crate::crypto::blake3::Blake3Hasher::new();
    h.update(b"trajectdb-oidc-role-v1:");
    h.update(role_ident.as_bytes());
    h.update(b":");
    h.update(if effective_can_write { b"rw" } else { b"ro" });
    h.update(b":");
    h.update(col_norm.as_bytes());
    h.update(b":");
    h.update(tenant.as_bytes());
    let short = crate::codec::base64::hex_encode(&h.finalize())[..12].to_string();
    (format!("oidc_{role_ident}_{short}"), format!("oidc_rls_{short}"))
}

fn bearer_req(
    method: &str,
    path: &str,
    token: &str,
    body: &str,
) -> crate::server::http::HttpRequest {
    let mut headers = HashMap::new();
    headers.insert("authorization".to_string(), format!("Bearer {token}"));
    headers.insert("content-type".to_string(), "application/json".to_string());
    crate::server::http::HttpRequest {
        method: method.to_string(),
        path: path.to_string(),
        query: String::new(),
        headers,
        body: body.as_bytes().to_vec(),
    }
}

fn sql_query_body(sql: &str) -> String {
    let mut obj = BTreeMap::new();
    obj.insert("query".to_string(), JsonValue::String(sql.to_string()));
    JsonValue::Object(obj).to_canonical_string()
}

fn mcp_sql_body(id: i64, sql: &str) -> String {
    let mut args = BTreeMap::new();
    args.insert("query".to_string(), JsonValue::String(sql.to_string()));
    let mut params = BTreeMap::new();
    params.insert(
        "name".to_string(),
        JsonValue::String("trajectdb_query_sql".to_string()),
    );
    params.insert("arguments".to_string(), JsonValue::Object(args));
    let mut root = BTreeMap::new();
    root.insert("jsonrpc".to_string(), JsonValue::String("2.0".to_string()));
    root.insert("id".to_string(), JsonValue::Int(id));
    root.insert("method".to_string(), JsonValue::String("tools/call".to_string()));
    root.insert("params".to_string(), JsonValue::Object(params));
    JsonValue::Object(root).to_canonical_string()
}

#[test]
fn oidc_signin_preserves_revoke_all_and_narrow_table_grants() {
    let dir = Directory::new();
    let db = dir.open_for_symmetric_oidc();
    db.configure_oidc(oidc_writer_config()).unwrap();

    let writer_tok = signed_role_token("writer", "acme");
    let first = db.authenticate_http_bearer(Some(&writer_tok)).unwrap();
    assert!(first.can_write);
    let writer_role = first.resolved_role.clone().unwrap();

    // Seed a span for acme via REST while initial grants are active.
    let span_body = r#"{"name":"initial_ok","attributes":{"project_id":"acme"}}"#;
    let r = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/api/v1/spans", &writer_tok, span_body),
    );
    assert!(
        (200..300).contains(&r.status),
        "initial span ingest should succeed, got {}: {}",
        r.status,
        String::from_utf8_lossy(&r.body)
    );

    // 1. REVOKE ALL ON * persists across subsequent sign-ins: no write or table read rights.
    db.query(&format!("REVOKE ALL ON * FROM {writer_role}"))
        .unwrap();
    let lsn_after_revoke = db.wal_last_lsn();
    let after_revoke = db.authenticate_http_bearer(Some(&writer_tok)).unwrap();
    assert!(!after_revoke.can_write);
    assert_eq!(after_revoke.resolved_role.as_deref(), Some(writer_role.as_str()));
    assert_eq!(db.wal_last_lsn(), lsn_after_revoke);

    let revoked_span = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/api/v1/spans", &writer_tok, span_body),
    );
    assert_eq!(revoked_span.status, 403);

    let insert_span_sql = "INSERT INTO spans (trace_id, span_id, name, project_id) VALUES (\x2700000000000000000000000000000001\x27, \x270000000000000001\x27, \x27blocked\x27, \x27acme\x27)";
    let revoked_sql_ins = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/api/v1/query", &writer_tok, &sql_query_body(insert_span_sql)),
    );
    assert_eq!(
        revoked_sql_ins.status,
        403,
        "revoked SQL INSERT must return 403: {}",
        String::from_utf8_lossy(&revoked_sql_ins.body)
    );

    let revoked_sql_sel = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/api/v1/query",
            &writer_tok,
            &sql_query_body("SELECT COUNT(*) FROM spans"),
        ),
    );
    assert_eq!(revoked_sql_sel.status, 403);

    let revoked_mcp = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/mcp",
            &writer_tok,
            &mcp_sql_body(1, "SELECT COUNT(*) FROM spans"),
        ),
    );
    let mcp_json = crate::codec::json::parse(&String::from_utf8_lossy(&revoked_mcp.body)).unwrap();
    assert_eq!(
        mcp_json
            .get("result")
            .and_then(|v| v.get("isError"))
            .and_then(|v| v.as_bool()),
        Some(true)
    );

    // 2. GRANT INSERT ON spans allows writes ONLY on spans; other tables and DDL stay refused.
    db.query(&format!("GRANT INSERT ON spans TO {writer_role}"))
        .unwrap();
    let lsn_after_grant = db.wal_last_lsn();
    let after_grant = db.authenticate_http_bearer(Some(&writer_tok)).unwrap();
    assert!(after_grant.can_write);
    assert_eq!(db.wal_last_lsn(), lsn_after_grant);

    let stored = db
        .list_roles()
        .unwrap()
        .into_iter()
        .find(|r| r.role_name == writer_role)
        .unwrap();
    assert!(!stored.definition.can_write);
    assert!(stored.write_tables.contains("spans"));
    assert_eq!(stored.write_tables.len(), 1);
    assert!(!stored.allowed_tables.contains("*"));

    let spans_ok = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/api/v1/spans",
            &writer_tok,
            r#"{"name":"narrow_ok","attributes":{"project_id":"acme"}}"#,
        ),
    );
    assert!(
        (200..300).contains(&spans_ok.status),
        "span ingest after GRANT INSERT ON spans should succeed, got {}: {}",
        spans_ok.status,
        String::from_utf8_lossy(&spans_ok.body)
    );

    let narrow_sql = "INSERT INTO spans (trace_id, span_id, name, project_id) VALUES (\x2700000000000000000000000000000002\x27, \x270000000000000002\x27, \x27narrow_sql_ok\x27, \x27acme\x27)";
    let sql_spans_ok = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/api/v1/query", &writer_tok, &sql_query_body(narrow_sql)),
    );
    assert_eq!(
        sql_spans_ok.status,
        200,
        "SQL INSERT into spans should succeed, got {}: {}",
        sql_spans_ok.status,
        String::from_utf8_lossy(&sql_spans_ok.body)
    );

    let scores_denied = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/api/v1/scores",
            &writer_tok,
            r#"{"span_id":"0000000000000001","trace_id":"00000000000000000000000000000001","name":"s","value":1.0}"#,
        ),
    );
    assert_eq!(scores_denied.status, 403);

    let memories_denied = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/api/v1/memories",
            &writer_tok,
            r#"{"user_id":"u1","content":"hello","attributes":{"project_id":"acme"}}"#,
        ),
    );
    assert_eq!(memories_denied.status, 403);

    let scores_sql_denied = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/api/v1/query",
            &writer_tok,
            &sql_query_body("SELECT COUNT(*) FROM scores"),
        ),
    );
    assert_eq!(scores_sql_denied.status, 403);

    let ddl_denied = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/api/v1/query",
            &writer_tok,
            &sql_query_body("CREATE TABLE not_allowed (id Int64) ENGINE = MergeTree ORDER BY id"),
        ),
    );
    assert_eq!(ddl_denied.status, 403);

    // 3. DROP ROLE removes the record so the next sign-in provisions default initial rights again.
    db.drop_role(&writer_role).unwrap();
    let after_drop = db.authenticate_http_bearer(Some(&writer_tok)).unwrap();
    assert!(after_drop.can_write);
    let restored = db
        .list_roles()
        .unwrap()
        .into_iter()
        .find(|r| r.role_name == writer_role)
        .unwrap();
    assert!(restored.definition.can_write);
    assert!(restored.allowed_tables.contains("*"));
}

#[test]
fn oidc_reader_token_stays_read_only_across_rest_sql_and_mcp_after_grant() {
    let dir = Directory::new();
    let db = dir.open_for_symmetric_oidc();
    db.configure_oidc(oidc_writer_config()).unwrap();

    let reader_tok = signed_role_token("viewer", "acme");
    let first = db.authenticate_http_bearer(Some(&reader_tok)).unwrap();
    assert!(!first.can_write);
    let reader_role = first.resolved_role.clone().unwrap();

    // Grant INSERT ON spans on the stored role.
    db.query(&format!("GRANT INSERT ON spans TO {reader_role}"))
        .unwrap();
    let lsn_after_grant = db.wal_last_lsn();

    // Subsequent reader sign-in preserves the stored grant but keeps principal.can_write == false.
    let second = db.authenticate_http_bearer(Some(&reader_tok)).unwrap();
    assert!(!second.can_write);
    assert_eq!(db.wal_last_lsn(), lsn_after_grant);

    // REST POST /api/v1/spans -> 403
    let rest_resp = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/api/v1/spans",
            &reader_tok,
            r#"{"name":"reader_rest_denied","attributes":{"project_id":"acme"}}"#,
        ),
    );
    assert_eq!(
        rest_resp.status,
        403,
        "REST span ingest must return 403 for reader token: {}",
        String::from_utf8_lossy(&rest_resp.body)
    );

    // SQL POST /api/v1/query INSERT -> 403
    let insert_sql = "INSERT INTO spans (trace_id, span_id, name, project_id) VALUES (\x2700000000000000000000000000000003\x27, \x270000000000000003\x27, \x27reader_sql_denied\x27, \x27acme\x27)";
    let sql_resp = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/api/v1/query", &reader_tok, &sql_query_body(insert_sql)),
    );
    assert_eq!(
        sql_resp.status,
        403,
        "SQL INSERT must return 403 for reader token: {}",
        String::from_utf8_lossy(&sql_resp.body)
    );

    // ClickHouse HTTP POST / INSERT -> 403
    let ch_resp = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/", &reader_tok, insert_sql),
    );
    assert_eq!(
        ch_resp.status,
        403,
        "ClickHouse HTTP INSERT must return 403 for reader token: {}",
        String::from_utf8_lossy(&ch_resp.body)
    );

    // ClickHouse Native TCP SQL INSERT -> PermissionDenied
    {
        use crate::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};
        let handler = LocalDbClickHouseHandler::new(db.clone());
        let ch_tcp_err = handler
            .execute_query(insert_sql, &second)
            .expect_err("ClickHouse TCP SQL INSERT must be refused for reader token");
        assert!(
            matches!(ch_tcp_err, DbError::PermissionDenied(_)),
            "expected PermissionDenied from ClickHouse TCP, got {ch_tcp_err:?}"
        );
    }

    // MCP POST /mcp trajectdb_query_sql INSERT -> refused with permission denied (read-only request)
    let mcp_ins = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/mcp", &reader_tok, &mcp_sql_body(7, insert_sql)),
    );
    let mcp_ins_body = String::from_utf8_lossy(&mcp_ins.body);
    let mcp_ins_json = crate::codec::json::parse(&mcp_ins_body).unwrap();
    assert_eq!(
        mcp_ins_json
            .get("result")
            .and_then(|v| v.get("isError"))
            .and_then(|v| v.as_bool()),
        Some(true),
        "MCP trajectdb_query_sql INSERT must be refused for reader token: {mcp_ins_body}"
    );
    assert!(
        mcp_ins_body.to_ascii_lowercase().contains("read-only request")
            || mcp_ins_body.to_ascii_lowercase().contains("permission denied"),
        "expected read-only/permission refusal from MCP: {mcp_ins_body}"
    );

    // Positive control: reader SELECT via /api/v1/query and MCP still succeeds, and 0 rows were written.
    let sql_sel = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/api/v1/query",
            &reader_tok,
            &sql_query_body("SELECT COUNT(*) FROM spans"),
        ),
    );
    assert_eq!(sql_sel.status, 200);
    let mcp_sel = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/mcp",
            &reader_tok,
            &mcp_sql_body(8, "SELECT COUNT(*) FROM spans"),
        ),
    );
    let mcp_sel_json = crate::codec::json::parse(&String::from_utf8_lossy(&mcp_sel.body)).unwrap();
    assert_eq!(
        mcp_sel_json
            .get("result")
            .and_then(|v| v.get("isError"))
            .and_then(|v| v.as_bool()),
        Some(false)
    );
    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(0)
    );

    // Grant on the stored role remains unchanged.
    let stored = db
        .list_roles()
        .unwrap()
        .into_iter()
        .find(|r| r.role_name == reader_role)
        .unwrap();
    assert!(stored.write_tables.contains("spans"));
    assert!(stored.allows_write("spans"));
}

#[test]
fn oidc_signin_replaces_preexisting_superuser_and_admin_roles() {
    let dir = Directory::new();
    let db = dir.open_for_symmetric_oidc();
    db.configure_oidc(oidc_writer_config()).unwrap();

    // 1. Pre-existing SUPERUSER role with the exact oidc_* name is replaced.
    let (writer_role, _) = expected_oidc_names("writer", true, "acme");
    db.create_role(RoleDef {
        role_name: writer_role.clone(),
        is_superuser: true,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    let writer_tok = signed_role_token("writer", "acme");
    let p = db.authenticate_http_bearer(Some(&writer_tok)).unwrap();
    assert!(!p.is_superuser);
    assert!(!p.is_admin);
    assert!(p.can_write);
    let stored = db
        .list_roles_with_origin()
        .unwrap()
        .into_iter()
        .find(|(r, _)| r.role_name == writer_role)
        .unwrap();
    assert!(!stored.0.is_superuser);
    assert!(!stored.0.can_admin);
    assert_eq!(stored.1, RoleOrigin::OidcScoped);

    // 2. Pre-existing non-superuser can_admin role is also replaced.
    let (viewer_role, _) = expected_oidc_names("viewer", false, "acme");
    db.create_role(RoleDef {
        role_name: viewer_role.clone(),
        is_superuser: false,
        can_write: false,
        can_admin: true,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    let viewer_tok = signed_role_token("viewer", "acme");
    let pv = db.authenticate_http_bearer(Some(&viewer_tok)).unwrap();
    assert!(!pv.is_superuser);
    assert!(!pv.is_admin);
    assert!(!pv.can_write);
    let stored_v = db
        .list_roles()
        .unwrap()
        .into_iter()
        .find(|r| r.role_name == viewer_role)
        .unwrap();
    assert!(!stored_v.is_superuser);
    assert!(!stored_v.can_admin);
}

#[test]
fn oidc_signin_replaces_mismatched_policy_even_with_future_version_or_delete_mark() {
    let dir = Directory::new();
    let db = dir.open_for_symmetric_oidc();
    db.configure_oidc(oidc_writer_config()).unwrap();

    let (writer_role, pol_name) = expected_oidc_names("writer", true, "acme");
    let writer_tok = signed_role_token("writer", "acme");
    let one_hour_ns: u64 = 3_600 * 1_000_000_000;

    // 1. Pre-existing policy of the same name scoped to beta with a version 1 hour ahead.
    db.create_policy(RlsPolicy {
        policy_name: pol_name.clone(),
        role_name: writer_role.clone(),
        table_name: "*".into(),
        filter_column: "project_id".into(),
        filter_value: "beta".into(),
        created_ns: now_unix_nanos().saturating_add(one_hour_ns),
    })
    .unwrap();

    let p = db.authenticate_http_bearer(Some(&writer_tok)).unwrap();
    assert_eq!(p.resolved_role.as_deref(), Some(writer_role.as_str()));
    let pol = db
        .list_policies()
        .unwrap()
        .into_iter()
        .find(|p| p.policy_name == pol_name)
        .unwrap();
    assert_eq!(pol.filter_value, "acme");
    assert_eq!(pol.role_name, writer_role);

    // 2. Revoke the role and drop the policy with a delete mark 1 hour ahead:
    //    next sign-in restores the acme policy WITHOUT overwriting the revoked role.
    db.query(&format!("REVOKE ALL ON * FROM {writer_role}"))
        .unwrap();
    {
        let mut inner = db.inner.write().unwrap();
        let future_del = pol.created_ns.saturating_add(one_hour_ns);
        inner.eval_lsm.delete_policy(&pol_name, future_del).unwrap();
        db.rebuild_auth_cache_locked(&inner);
    }
    let after = db.authenticate_http_bearer(Some(&writer_tok)).unwrap();
    assert!(!after.can_write, "revoked role must stay revoked when policy is restored");
    let restored_pol = db
        .list_policies()
        .unwrap()
        .into_iter()
        .find(|p| p.policy_name == pol_name)
        .unwrap();
    assert_eq!(restored_pol.filter_value, "acme");
    let stored_role = db
        .list_roles()
        .unwrap()
        .into_iter()
        .find(|r| r.role_name == writer_role)
        .unwrap();
    assert!(stored_role.allowed_tables.is_empty());
    assert!(!stored_role.definition.can_write);

    // 3. Read-only reopen: a durable revoked viewer role + beta policy restores acme in memory
    //    while keeping the revoked role intact.
    let (viewer_role, viewer_pol_name) = expected_oidc_names("viewer", false, "acme");
    let viewer_tok = signed_role_token("viewer", "acme");
    db.authenticate_http_bearer(Some(&viewer_tok)).unwrap();
    db.query(&format!("REVOKE ALL ON * FROM {viewer_role}"))
        .unwrap();
    db.create_policy(RlsPolicy {
        policy_name: viewer_pol_name.clone(),
        role_name: viewer_role.clone(),
        table_name: "*".into(),
        filter_column: "project_id".into(),
        filter_value: "beta".into(),
        created_ns: now_unix_nanos().saturating_add(one_hour_ns),
    })
    .unwrap();
    db.flush().unwrap();
    drop(db);

    let mut ro_cfg = dir.config_for_symmetric_oidc().with_read_only(true);
    ro_cfg.oidc_config = Some(oidc_writer_config());
    let ro_db = TrajectDb::open(ro_cfg).unwrap();
    let ro_p = ro_db.authenticate_http_bearer(Some(&viewer_tok)).unwrap();
    assert!(!ro_p.can_write);
    let ro_pol = ro_db
        .list_policies()
        .unwrap()
        .into_iter()
        .find(|p| p.policy_name == viewer_pol_name)
        .unwrap();
    assert_eq!(ro_pol.filter_value, "acme");
    let ro_role = ro_db
        .list_roles()
        .unwrap()
        .into_iter()
        .find(|r| r.role_name == viewer_role)
        .unwrap();
    assert!(ro_role.allowed_tables.is_empty());
}

#[test]
fn oidc_signin_refused_when_role_has_future_delete_mark() {
    let dir = Directory::new();
    let db = dir.open_for_symmetric_oidc();
    db.configure_oidc(oidc_writer_config()).unwrap();

    let (writer_role, pol_name) = expected_oidc_names("writer", true, "acme");
    let writer_tok = signed_role_token("writer", "acme");
    let one_hour_ns: u64 = 3_600 * 1_000_000_000;
    let future_ver = now_unix_nanos().saturating_add(one_hour_ns);

    // 1. Delete mark 1 hour ahead in memtable: sign-in is refused and writes no orphan policy.
    {
        let mut inner = db.inner.write().unwrap();
        inner.eval_lsm.delete_role(&writer_role, future_ver).unwrap();
        db.rebuild_auth_cache_locked(&inner);
    }
    let err = db
        .authenticate_http_bearer(Some(&writer_tok))
        .expect_err("sign-in must be refused when role delete mark is 1 hour ahead");
    assert!(
        matches!(err, HttpAuthFailure::Forbidden(_)),
        "expected Forbidden, got {err:?}"
    );
    assert!(!db.role_exists(&writer_role));
    assert!(
        db.list_policies()
            .unwrap()
            .iter()
            .all(|p| p.policy_name != pol_name),
        "refused sign-in must not leave an orphan policy"
    );
    let http_resp = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/api/v1/query", &writer_tok, &sql_query_body("SELECT 1")),
    );
    assert_eq!(http_resp.status, 403);

    // 2. Delete mark 1 hour ahead flushed to SST: sign-in stays refused.
    {
        let mut inner = db.inner.write().unwrap();
        inner.eval_lsm.flush().unwrap();
        db.rebuild_auth_cache_locked(&inner);
    }
    let err_sst = db
        .authenticate_http_bearer(Some(&writer_tok))
        .expect_err("sign-in must stay refused after delete mark flushes to SST");
    assert!(matches!(err_sst, HttpAuthFailure::Forbidden(_)));
    assert!(!db.role_exists(&writer_role));

    // 3. Read-only reopen with the flushed 1-hour-ahead delete mark on a viewer role: refused too.
    let (viewer_role, _) = expected_oidc_names("viewer", false, "acme");
    let viewer_tok = signed_role_token("viewer", "acme");
    {
        let mut inner = db.inner.write().unwrap();
        inner.eval_lsm.delete_role(&viewer_role, future_ver).unwrap();
        inner.eval_lsm.flush().unwrap();
        db.rebuild_auth_cache_locked(&inner);
    }
    drop(db);

    let mut ro_cfg = dir.config_for_symmetric_oidc().with_read_only(true);
    ro_cfg.oidc_config = Some(oidc_writer_config());
    let ro_db = TrajectDb::open(ro_cfg).unwrap();
    let err_ro = ro_db
        .authenticate_http_bearer(Some(&viewer_tok))
        .expect_err("read-only sign-in must be refused when durable delete mark is 1 hour ahead");
    assert!(matches!(err_ro, HttpAuthFailure::Forbidden(_)));
    assert!(!ro_db.role_exists(&viewer_role));
}

#[test]
fn token_narrows_role_allows_reader_prepare_rehydrate_and_blocks_narrowed_prepare() {
    use crate::server::clickhouse_tcp::{ClickHouseTcpHandler, LocalDbClickHouseHandler};

    let dir = Directory::new();
    let db = dir.open_for_symmetric_oidc();
    db.configure_oidc(oidc_writer_config()).unwrap();

    // Seed one trace with a recorded compaction head per tenant so REHYDRATE TRAJECTORY returns 200.
    let seed_rehydrate_trace = |tenant_id: &str| -> String {
        let trace_id = TraceId::new_random();
        let mut attrs = BTreeMap::new();
        attrs.insert("tenant_id".into(), JsonValue::String(tenant_id.into()));
        attrs.insert("project_id".into(), JsonValue::String(tenant_id.into()));
        let now = now_unix_nanos();
        let sp = Span {
            trace_id,
            span_id: SpanId::new_random(),
            name: format!("seed_{tenant_id}"),
            kind: SpanKind::Llm,
            status: SpanStatus::Ok,
            step_index: 0,
            start_ns: now,
            end_ns: now + 1_000_000,
            attributes: attrs,
            input_messages: vec![crate::model::span::ChatMessage {
                role: "user".into(),
                content: format!("hello {tenant_id}"),
                name: None,
                tool_call_id: None,
                parts: None,
                tool_calls: Vec::new(),
            }],
            ..Span::default()
        };
        db.ingest_spans(vec![sp]).unwrap();
        let head = db
            .get_trace_spans(&trace_id)
            .unwrap()
            .into_iter()
            .find_map(|s| s.context_dag_head)
            .expect("ingested span must carry context_dag_head")
            .0;
        let tid_hex = trace_id.to_hex();
        db.record_compaction_trace_head(&tid_hex, tenant_id, head)
            .unwrap();
        tid_hex
    };
    let tid_default = seed_rehydrate_trace("default");
    let tid_acme = seed_rehydrate_trace("acme");

    // 1. Reader API key (no write grant).
    let reader_api_key = "k-reader-api-only-key";
    db.create_role(RoleDef {
        role_name: "reader_api_role".into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["*".into()]),
        api_key: Some(reader_api_key.into()),
        created_ns: now_unix_nanos(),
    })
    .unwrap();

    // 2. OIDC reader token without extra write grant.
    let (oidc_reader_role, _) = expected_oidc_names("viewer", false, "acme");
    let oidc_reader_tok = signed_role_token("viewer", "acme");

    let ch_tcp = LocalDbClickHouseHandler::new(db.clone());

    let assert_mcp_ok = |label: &str, token: &str, id: i64, sql: &str| {
        let resp = crate::server::routes::handle_request(
            &db,
            &bearer_req("POST", "/mcp", token, &mcp_sql_body(id, sql)),
        );
        let body = String::from_utf8_lossy(&resp.body);
        assert_eq!(resp.status, 200, "{label} MCP status for `{sql}`: {body}");
        let parsed = crate::codec::json::parse(&body).unwrap();
        assert_eq!(
            parsed
                .get("result")
                .and_then(|v| v.get("isError"))
                .and_then(|v| v.as_bool()),
            Some(false),
            "{label} MCP isError for `{sql}`: {body}"
        );
    };

    for (label, token, tid) in [
        ("reader_api_key", reader_api_key, tid_default.as_str()),
        ("oidc_reader_plain", oidc_reader_tok.as_str(), tid_acme.as_str()),
    ] {
        let rehydrate_sql = format!("REHYDRATE TRAJECTORY '{tid}' FULL_LOSSLESS");
        let principal = db.authenticate_http_bearer(Some(token)).unwrap();
        assert!(!principal.can_write, "{label} must be read-only");
        assert!(
            !db.token_narrows_role(&principal),
            "{label} must not trigger token_narrows_role"
        );

        // POST /api/v1/query
        for sql in [
            "PREPARE q_http AS SELECT COUNT(*) FROM spans",
            "EXECUTE q_http",
            "DEALLOCATE q_http",
            rehydrate_sql.as_str(),
        ] {
            let r = crate::server::routes::handle_request(
                &db,
                &bearer_req("POST", "/api/v1/query", token, &sql_query_body(sql)),
            );
            assert_eq!(
                r.status,
                200,
                "{label} POST /api/v1/query `{sql}` must return 200: {}",
                String::from_utf8_lossy(&r.body)
            );
        }

        // POST / (ClickHouse HTTP)
        for sql in [
            "PREPARE q_ch AS SELECT COUNT(*) FROM spans",
            "EXECUTE q_ch",
            "DEALLOCATE q_ch",
            rehydrate_sql.as_str(),
        ] {
            let r = crate::server::routes::handle_request(
                &db,
                &bearer_req("POST", "/", token, sql),
            );
            assert_eq!(
                r.status,
                200,
                "{label} POST / `{sql}` must return 200: {}",
                String::from_utf8_lossy(&r.body)
            );
        }

        // ClickHouse Native TCP (both execute_query and execute_query_in_database_cancellable)
        for sql in [
            "PREPARE q_tcp AS SELECT COUNT(*) FROM spans",
            "EXECUTE q_tcp",
            "DEALLOCATE q_tcp",
            rehydrate_sql.as_str(),
        ] {
            ch_tcp
                .execute_query(sql, &principal)
                .unwrap_or_else(|e| panic!("{label} CH TCP `{sql}` failed: {e:?}"));
        }
        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        for sql in [
            "PREPARE q_tcp_c AS SELECT COUNT(*) FROM spans",
            "EXECUTE q_tcp_c",
            "DEALLOCATE q_tcp_c",
            rehydrate_sql.as_str(),
        ] {
            ch_tcp
                .execute_query_in_database_cancellable(
                    sql,
                    &principal,
                    "sess-tcp-c",
                    "default",
                    cancel.clone(),
                )
                .unwrap_or_else(|e| panic!("{label} CH TCP cancellable `{sql}` failed: {e:?}"));
        }

        // POST /mcp
        assert_mcp_ok(label, token, 1, "PREPARE q_mcp AS SELECT COUNT(*) FROM spans");
        assert_mcp_ok(label, token, 2, "EXECUTE q_mcp");
        assert_mcp_ok(label, token, 3, "DEALLOCATE q_mcp");
        assert_mcp_ok(label, token, 4, &rehydrate_sql);
    }

    // 3. Grant INSERT ON spans to the OIDC reader role: token now narrows stored role.
    // PREPARE of an INSERT and EXECUTE of an already-prepared INSERT must stay refused everywhere.
    db.query(&format!("GRANT INSERT ON spans TO {oidc_reader_role}"))
        .unwrap();
    let narrowed = db
        .authenticate_http_bearer(Some(&oidc_reader_tok))
        .unwrap();
    assert!(!narrowed.can_write);
    assert!(
        db.token_narrows_role(&narrowed),
        "reader token whose stored role holds GRANT INSERT ON spans must trigger token_narrows_role"
    );

    let insert_sql = "INSERT INTO spans (trace_id, span_id, name, project_id) VALUES ('00000000000000000000000000000099', '0000000000000099', 'blocked_prep', 'acme')";
    let prepare_write_sql = format!("PREPARE w_ins AS {insert_sql}");
    // Pre-prepare an INSERT for the role directly so we also verify EXECUTE stays refused.
    db.query_as_role(
        &format!("PREPARE w_pre AS {insert_sql}"),
        Some(&oidc_reader_role),
    )
    .unwrap();

    for sql in [prepare_write_sql.as_str(), "EXECUTE w_pre"] {
        let http_r = crate::server::routes::handle_request(
            &db,
            &bearer_req(
                "POST",
                "/api/v1/query",
                &oidc_reader_tok,
                &sql_query_body(sql),
            ),
        );
        assert_eq!(
            http_r.status,
            403,
            "narrowed reader POST /api/v1/query `{sql}` must return 403: {}",
            String::from_utf8_lossy(&http_r.body)
        );

        let ch_r = crate::server::routes::handle_request(
            &db,
            &bearer_req("POST", "/", &oidc_reader_tok, sql),
        );
        assert_eq!(
            ch_r.status,
            403,
            "narrowed reader POST / `{sql}` must return 403: {}",
            String::from_utf8_lossy(&ch_r.body)
        );

        let tcp_err = ch_tcp
            .execute_query(sql, &narrowed)
            .expect_err("narrowed reader CH TCP must refuse write PREPARE/EXECUTE");
        assert!(
            matches!(tcp_err, DbError::PermissionDenied(_)),
            "expected PermissionDenied from CH TCP for `{sql}`, got {tcp_err:?}"
        );

        let cancel = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let tcp_c_err = ch_tcp
            .execute_query_in_database_cancellable(
                sql,
                &narrowed,
                "sess-narrowed",
                "default",
                cancel,
            )
            .expect_err("narrowed reader CH TCP cancellable must refuse write PREPARE/EXECUTE");
        assert!(
            matches!(tcp_c_err, DbError::PermissionDenied(_)),
            "expected PermissionDenied from CH TCP cancellable for `{sql}`, got {tcp_c_err:?}"
        );

        let mcp_r = crate::server::routes::handle_request(
            &db,
            &bearer_req("POST", "/mcp", &oidc_reader_tok, &mcp_sql_body(99, sql)),
        );
        let mcp_body = String::from_utf8_lossy(&mcp_r.body);
        let mcp_json = crate::codec::json::parse(&mcp_body).unwrap();
        assert_eq!(
            mcp_json
                .get("result")
                .and_then(|v| v.get("isError"))
                .and_then(|v| v.as_bool()),
            Some(true),
            "narrowed reader MCP `{sql}` must be refused: {mcp_body}"
        );
    }

    assert_eq!(
        db.query("SELECT COUNT(*) FROM spans").unwrap().rows[0][0].as_i64(),
        Some(2),
        "no extra span rows may be written by narrowed reader"
    );
}

#[test]
fn oidc_signin_trims_tenant_column_whitespace_without_rewriting_policy() {
    let dir = Directory::new();
    let db = dir.open_for_symmetric_oidc();
    let mut cfg = oidc_writer_config();
    cfg.tenant_rls_column = "project_id ".into();
    db.configure_oidc(cfg).unwrap();

    let (reader_role, pol_name) = expected_oidc_names("viewer", false, "acme");
    let tok = signed_role_token("viewer", "acme");

    let first = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/api/v1/query", &tok, &sql_query_body("SELECT 1")),
    );
    assert_eq!(
        first.status,
        200,
        "first sign-in with trailing-space tenant column must return 200: {}",
        String::from_utf8_lossy(&first.body)
    );
    let lsn_after_first = db.wal_last_lsn();

    let second = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/api/v1/query", &tok, &sql_query_body("SELECT 1")),
    );
    assert_eq!(
        second.status,
        200,
        "second sign-in with trailing-space tenant column must return 200: {}",
        String::from_utf8_lossy(&second.body)
    );
    assert_eq!(
        db.wal_last_lsn(),
        lsn_after_first,
        "second sign-in must not write another policy record"
    );

    let matching: Vec<_> = db
        .list_policies()
        .unwrap()
        .into_iter()
        .filter(|p| p.role_name == reader_role)
        .collect();
    assert_eq!(
        matching.len(),
        1,
        "expected exactly one policy record for {reader_role}, found {matching:?}"
    );
    assert_eq!(matching[0].policy_name, pol_name);
    assert_eq!(matching[0].filter_column, "project_id ");
    assert_eq!(matching[0].filter_value, "acme");
}

#[derive(Clone, Copy, Debug)]
enum ReaderRefreshMode {
    ObjectStore,
    StatelessS3,
}

impl ReaderRefreshMode {
    const ALL: [Self; 2] = [Self::ObjectStore, Self::StatelessS3];
}

fn tenant_span(name: &str, tenant: &str, start_ns: u64) -> Span {
    Span {
        trace_id: TraceId::new_random(),
        span_id: SpanId::new_random(),
        name: name.into(),
        start_ns,
        end_ns: start_ns + 1_000,
        attributes: BTreeMap::from([("project_id".into(), JsonValue::String(tenant.into()))]),
        ..Span::default()
    }
}

fn open_oidc_reader_pair(
    mode: ReaderRefreshMode,
    sync_empty_cli: bool,
) -> (Directory, Directory, TrajectDb, TrajectDb) {
    let store: Arc<dyn ObjectStore> =
        Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
    let writer_dir = Directory::new();
    let reader_dir = Directory::new();
    let prefix = format!("oidc-ro-refresh-{}", SpanId::new_random().to_hex());
    let oidc = oidc_writer_config();

    let mut w_cfg = writer_dir.config_for_symmetric_oidc();
    w_cfg.enable_query_cache = false;
    w_cfg.oidc_config = Some(oidc.clone());

    let mut r_cfg = reader_dir.config_for_symmetric_oidc();
    r_cfg.enable_query_cache = false;
    r_cfg.read_only = true;
    r_cfg.oidc_config = Some(oidc);

    match mode {
        ReaderRefreshMode::ObjectStore => {
            w_cfg.cold_store = Some(Arc::clone(&store));
            w_cfg.object_store_prefix = prefix.clone();
            w_cfg.object_store_primary = true;
            r_cfg.cold_store = Some(Arc::clone(&store));
            r_cfg.object_store_prefix = prefix;
            r_cfg.object_store_primary = true;
        }
        ReaderRefreshMode::StatelessS3 => {
            w_cfg.stateless_s3 = Some((
                Arc::clone(&store),
                crate::storage::stateless_ingest::StatelessS3Config::new(&prefix, &writer_dir.0)
                    .with_manifest_poll_ttl_ms(0),
            ));
            r_cfg.stateless_s3 = Some((
                Arc::clone(&store),
                crate::storage::stateless_ingest::StatelessS3Config::new(&prefix, &reader_dir.0)
                    .with_manifest_poll_ttl_ms(0),
            ));
        }
    }

    let writer = TrajectDb::open(w_cfg).unwrap();
    writer
        .ingest_span(tenant_span("acme_span", "acme", 1_700_000_000_000_000_000))
        .unwrap();
    writer
        .ingest_span(tenant_span("beta_span", "beta", 1_700_000_000_001_000_000))
        .unwrap();
    writer.flush().unwrap();

    let reader = TrajectDb::open(r_cfg).unwrap();
    if sync_empty_cli {
        reader.sync_cli_api_key_roles(&[]).unwrap();
    }
    (writer_dir, reader_dir, writer, reader)
}

fn publish_writer_rbac(mode: ReaderRefreshMode, writer: &TrajectDb) {
    if matches!(mode, ReaderRefreshMode::ObjectStore) {
        writer.flush().unwrap();
    }
}

fn query_spans_count_http(db: &TrajectDb, token: &str) -> (u16, Option<i64>, String) {
    let resp = crate::server::routes::handle_request(
        db,
        &bearer_req(
            "POST",
            "/api/v1/query",
            token,
            &sql_query_body("SELECT COUNT(*) FROM spans"),
        ),
    );
    let body = String::from_utf8_lossy(&resp.body).into_owned();
    let count = if resp.status == 200 {
        crate::codec::json::parse(&body).ok().and_then(|v| {
            let row = v.get("rows")?.as_array()?.first()?;
            match row {
                JsonValue::Object(map) => map.values().next()?.as_i64(),
                JsonValue::Array(arr) => arr.first()?.as_i64(),
                _ => None,
            }
        })
    } else {
        None
    };
    (resp.status, count, body)
}

#[test]
fn reader_refresh_drops_ephemeral_oidc_role_after_revoke() {
    for mode in ReaderRefreshMode::ALL {
        for sync_empty_cli in [false, true] {
            let (_wdir, _rdir, writer, reader) = open_oidc_reader_pair(mode, sync_empty_cli);
            let viewer_tok = signed_role_token("viewer", "acme");
            let (viewer_role, _) = expected_oidc_names("viewer", false, "acme");

            let (st, cnt, body) = query_spans_count_http(&reader, &viewer_tok);
            assert_eq!(st, 200, "{mode:?} sync_empty_cli={sync_empty_cli}: {body}");
            assert_eq!(cnt, Some(1));

            let (wst, wcnt, wbody) = query_spans_count_http(&writer, &viewer_tok);
            assert_eq!(wst, 200, "{mode:?} writer initial: {wbody}");
            assert_eq!(wcnt, Some(1));

            writer
                .query(&format!("REVOKE ALL ON * FROM {viewer_role}"))
                .unwrap();
            publish_writer_rbac(mode, &writer);

            let (wst_after, _, wbody_after) = query_spans_count_http(&writer, &viewer_tok);
            assert_eq!(wst_after, 403, "{mode:?} writer after revoke: {wbody_after}");

            assert!(
                reader.refresh_object_store_manifest_nonblocking().unwrap(),
                "{mode:?} sync_empty_cli={sync_empty_cli}: reader refresh must advance"
            );

            let err = reader
                .query_as_role("SELECT COUNT(*) FROM spans", Some(&viewer_role))
                .expect_err("existing session must be refused after refresh");
            assert!(
                err.to_string().to_ascii_lowercase().contains("permission denied"),
                "{mode:?} sync_empty_cli={sync_empty_cli}: expected permission denied, got {err}"
            );

            let (rst1, _, rbody1) = query_spans_count_http(&reader, &viewer_tok);
            assert_eq!(
                rst1, 403,
                "{mode:?} sync_empty_cli={sync_empty_cli}: reader query after refresh must be 403: {rbody1}"
            );

            // Repeat after a fresh sign-in on the reader.
            let _ = reader.authenticate_http_bearer(Some(&viewer_tok)).unwrap();
            let (rst2, _, rbody2) = query_spans_count_http(&reader, &viewer_tok);
            assert_eq!(
                rst2, 403,
                "{mode:?} sync_empty_cli={sync_empty_cli}: reader query after new sign-in must stay 403: {rbody2}"
            );
        }
    }
}

#[test]
fn reader_refresh_drops_newer_ephemeral_oidc_role_signed_in_after_revoke() {
    for mode in ReaderRefreshMode::ALL {
        let (_wdir, _rdir, writer, reader) = open_oidc_reader_pair(mode, false);
        let viewer_tok = signed_role_token("viewer", "acme");
        let (viewer_role, _) = expected_oidc_names("viewer", false, "acme");

        let (wst, wcnt, wbody) = query_spans_count_http(&writer, &viewer_tok);
        assert_eq!(wst, 200, "{mode:?} writer initial: {wbody}");
        assert_eq!(wcnt, Some(1));

        writer
            .query(&format!("REVOKE ALL ON * FROM {viewer_role}"))
            .unwrap();
        publish_writer_rbac(mode, &writer);

        // First sign-in on the reader happens after the writer's REVOKE but before refresh,
        // giving the ephemeral role a newer timestamp than the stored revoked record.
        let (rst_pre, rcnt_pre, rbody_pre) = query_spans_count_http(&reader, &viewer_tok);
        assert_eq!(rst_pre, 200, "{mode:?} pre-refresh sign-in: {rbody_pre}");
        assert_eq!(rcnt_pre, Some(1));

        assert!(reader.refresh_object_store_manifest_nonblocking().unwrap());

        let err = reader
            .query_as_role("SELECT COUNT(*) FROM spans", Some(&viewer_role))
            .expect_err("existing session must be refused after refresh");
        assert!(
            err.to_string().to_ascii_lowercase().contains("permission denied"),
            "{mode:?}: expected permission denied, got {err}"
        );
        let (rst, _, rbody) = query_spans_count_http(&reader, &viewer_tok);
        assert_eq!(rst, 403, "{mode:?} after refresh must be 403: {rbody}");
        let (rst2, _, rbody2) = query_spans_count_http(&reader, &viewer_tok);
        assert_eq!(rst2, 403, "{mode:?} after new sign-in must stay 403: {rbody2}");
    }
}

#[test]
fn reader_refresh_drops_ephemeral_oidc_writer_role_after_create_role_without_grants() {
    for mode in ReaderRefreshMode::ALL {
        let (_wdir, _rdir, writer, reader) = open_oidc_reader_pair(mode, false);
        let writer_tok = signed_role_token("writer", "acme");
        let (reader_role, _) = expected_oidc_names("writer", false, "acme");
        let (writer_role, _) = expected_oidc_names("writer", true, "acme");
        assert_ne!(reader_role, writer_role);

        let (st, cnt, body) = query_spans_count_http(&reader, &writer_tok);
        assert_eq!(st, 200, "{mode:?} reader initial writer token: {body}");
        assert_eq!(cnt, Some(1));

        writer
            .query(&format!("CREATE ROLE {reader_role}"))
            .unwrap();
        publish_writer_rbac(mode, &writer);

        assert!(reader.refresh_object_store_manifest_nonblocking().unwrap());

        let err = reader
            .query_as_role("SELECT COUNT(*) FROM spans", Some(&reader_role))
            .expect_err("existing session must be refused after CREATE ROLE + refresh");
        assert!(
            err.to_string().to_ascii_lowercase().contains("permission denied"),
            "{mode:?}: expected permission denied, got {err}"
        );
        let (rst1, _, rbody1) = query_spans_count_http(&reader, &writer_tok);
        assert_eq!(rst1, 403, "{mode:?} after CREATE ROLE must be 403: {rbody1}");
        let (rst2, _, rbody2) = query_spans_count_http(&reader, &writer_tok);
        assert_eq!(rst2, 403, "{mode:?} after new sign-in must stay 403: {rbody2}");
    }
}

#[test]
fn reader_refresh_drops_ephemeral_oidc_roles_on_corrupt_role_record_without_failing() {
    for sync_empty_cli in [false, true] {
        let (_wdir, _rdir, writer, reader) =
            open_oidc_reader_pair(ReaderRefreshMode::ObjectStore, sync_empty_cli);
        let acme_tok = signed_role_token("viewer", "acme");
        let beta_tok = signed_role_token("viewer", "beta");
        let (acme_role, _) = expected_oidc_names("viewer", false, "acme");
        let (beta_role, _) = expected_oidc_names("viewer", false, "beta");

        let (st_a, cnt_a, body_a) = query_spans_count_http(&reader, &acme_tok);
        assert_eq!(st_a, 200, "sync_empty_cli={sync_empty_cli}: {body_a}");
        assert_eq!(cnt_a, Some(1));
        let (st_b, cnt_b, body_b) = query_spans_count_http(&reader, &beta_tok);
        assert_eq!(st_b, 200, "sync_empty_cli={sync_empty_cli}: {body_b}");
        assert_eq!(cnt_b, Some(1));

        let (wst, wcnt, wbody) = query_spans_count_http(&writer, &acme_tok);
        assert_eq!(wst, 200, "writer initial: {wbody}");
        assert_eq!(wcnt, Some(1));
        writer
            .query(&format!("REVOKE ALL ON * FROM {acme_role}"))
            .unwrap();
        writer
            .inner
            .write()
            .unwrap()
            .eval_lsm
            .put_raw_role_payload(
                "undecodable_role_record",
                now_unix_nanos(),
                b"not-valid-role-payload".to_vec(),
            )
            .unwrap();
        writer.flush().unwrap();

        let refreshed = reader.refresh_object_store_manifest_nonblocking();
        assert!(
            matches!(refreshed, Ok(true)),
            "sync_empty_cli={sync_empty_cli}: refresh must return Ok(true), got {refreshed:?}"
        );
        {
            let inner = reader.inner.read().unwrap();
            assert!(
                !inner.ephemeral_roles.contains_key(&acme_role),
                "sync_empty_cli={sync_empty_cli}: acme OidcScoped ephemeral entry must be removed"
            );
            assert!(
                !inner.ephemeral_roles.contains_key(&beta_role),
                "sync_empty_cli={sync_empty_cli}: beta OidcScoped ephemeral entry must be removed"
            );
        }
        assert!(
            reader.authenticate_http_bearer(Some(&acme_tok)).is_err(),
            "sync_empty_cli={sync_empty_cli}: sign-in must be refused when stored role catalog fails decode"
        );
        let (st_after, _, body_after) = query_spans_count_http(&reader, &acme_tok);
        assert_ne!(
            st_after, 200,
            "sync_empty_cli={sync_empty_cli}: HTTP sign-in must be refused: {body_after}"
        );
    }
}

#[test]
fn reader_refresh_keeps_ephemeral_oidc_role_over_stored_superuser_and_admin() {
    for mode in ReaderRefreshMode::ALL {
        for (label, is_superuser, can_admin) in
            [("superuser", true, true), ("can_admin_only", false, true)]
        {
            let (_wdir, _rdir, writer, reader) = open_oidc_reader_pair(mode, false);
            let viewer_tok = signed_role_token("viewer", "acme");
            let (viewer_role, _) = expected_oidc_names("viewer", false, "acme");

            writer
                .create_role(RoleDef {
                    role_name: viewer_role.clone(),
                    is_superuser,
                    can_write: is_superuser,
                    can_admin,
                    allowed_tables: HashSet::from(["*".into()]),
                    api_key: None,
                    created_ns: now_unix_nanos(),
                })
                .unwrap();
            publish_writer_rbac(mode, &writer);
            assert!(reader.refresh_object_store_manifest_nonblocking().unwrap());

            let (st, cnt, body) = query_spans_count_http(&reader, &viewer_tok);
            assert_eq!(st, 200, "{mode:?} {label} initial sign-in: {body}");
            assert_eq!(cnt, Some(1), "{mode:?} {label}: must see 1 row, not 2");

            writer.query("CREATE ROLE unrelated_published_role").unwrap();
            publish_writer_rbac(mode, &writer);
            assert!(reader.refresh_object_store_manifest_nonblocking().unwrap());

            // Check directly as the active role without re-signing in so dropping the
            // ephemeral role would immediately expose the stored elevated role (count 2).
            let direct = reader
                .query_as_role("SELECT COUNT(*) FROM spans", Some(&viewer_role))
                .unwrap();
            assert_eq!(
                direct.rows[0][0].as_i64(),
                Some(1),
                "{mode:?} {label}: active role after refresh must count 1, not 2"
            );
            let effective = reader
                .list_roles()
                .unwrap()
                .into_iter()
                .find(|r| r.role_name == viewer_role)
                .unwrap();
            assert!(!effective.is_superuser, "{mode:?} {label}");
            assert!(!effective.can_admin, "{mode:?} {label}");

            let (st2, cnt2, body2) = query_spans_count_http(&reader, &viewer_tok);
            assert_eq!(st2, 200, "{mode:?} {label} post-refresh HTTP: {body2}");
            assert_eq!(cnt2, Some(1));
        }
    }
}

#[test]
fn reader_refresh_keeps_ephemeral_oidc_role_when_not_stored() {
    for mode in ReaderRefreshMode::ALL {
        let (_wdir, _rdir, writer, reader) = open_oidc_reader_pair(mode, false);
        let viewer_tok = signed_role_token("viewer", "acme");
        let (viewer_role, _) = expected_oidc_names("viewer", false, "acme");

        let (st, cnt, body) = query_spans_count_http(&reader, &viewer_tok);
        assert_eq!(st, 200, "{mode:?} initial sign-in: {body}");
        assert_eq!(cnt, Some(1));

        writer.query("CREATE ROLE another_published_role").unwrap();
        publish_writer_rbac(mode, &writer);
        assert!(reader.refresh_object_store_manifest_nonblocking().unwrap());

        let direct = reader
            .query_as_role("SELECT COUNT(*) FROM spans", Some(&viewer_role))
            .unwrap();
        assert_eq!(
            direct.rows[0][0].as_i64(),
            Some(1),
            "{mode:?}: ephemeral role with no stored record must survive refresh"
        );
        let (st2, cnt2, body2) = query_spans_count_http(&reader, &viewer_tok);
        assert_eq!(st2, 200, "{mode:?} post-refresh HTTP: {body2}");
        assert_eq!(cnt2, Some(1));
    }
}

#[test]
fn reader_refresh_keeps_ephemeral_policy_with_stored_role_grant() {
    for mode in ReaderRefreshMode::ALL {
        let (_wdir, _rdir, writer, reader) = open_oidc_reader_pair(mode, false);
        let viewer_tok = signed_role_token("viewer", "acme");
        let (viewer_role, _) = expected_oidc_names("viewer", false, "acme");

        let (st, cnt, body) = query_spans_count_http(&reader, &viewer_tok);
        assert_eq!(st, 200, "{mode:?} initial sign-in: {body}");
        assert_eq!(cnt, Some(1));

        writer
            .query(&format!("CREATE ROLE {viewer_role}"))
            .unwrap();
        writer
            .query(&format!("GRANT SELECT ON spans TO {viewer_role}"))
            .unwrap();
        publish_writer_rbac(mode, &writer);
        assert!(reader.refresh_object_store_manifest_nonblocking().unwrap());

        let direct = reader
            .query_as_role("SELECT COUNT(*) FROM spans", Some(&viewer_role))
            .unwrap();
        assert_eq!(
            direct.rows[0][0].as_i64(),
            Some(1),
            "{mode:?}: stored role without stored RLS policy must keep ephemeral tenant filter (1, not 2)"
        );
        let (st2, cnt2, body2) = query_spans_count_http(&reader, &viewer_tok);
        assert_eq!(st2, 200, "{mode:?} post-refresh HTTP: {body2}");
        assert_eq!(cnt2, Some(1));
    }
}

#[test]
fn reader_refresh_preserves_key_file_api_key_role() {
    for mode in ReaderRefreshMode::ALL {
        let (_wdir, _rdir, writer, reader) = open_oidc_reader_pair(mode, false);
        let cli_key = "cli-reader-key-123";
        reader
            .sync_cli_api_key_roles(&[(Some("cli_reader".into()), cli_key.into())])
            .unwrap();

        let (kst0, kcnt0, kbody0) = query_spans_count_http(&reader, cli_key);
        assert_eq!(kst0, 200, "{mode:?} initial key-file query: {kbody0}");
        assert_eq!(kcnt0, Some(2));

        let viewer_tok = signed_role_token("viewer", "acme");
        let (viewer_role, _) = expected_oidc_names("viewer", false, "acme");
        assert_eq!(query_spans_count_http(&reader, &viewer_tok).0, 200);
        assert_eq!(query_spans_count_http(&writer, &viewer_tok).0, 200);
        writer
            .query(&format!("REVOKE ALL ON * FROM {viewer_role}"))
            .unwrap();
        publish_writer_rbac(mode, &writer);
        assert!(reader.refresh_object_store_manifest_nonblocking().unwrap());

        assert_eq!(
            reader.resolve_api_key_role(Some(cli_key)).as_deref(),
            Some("cli_reader"),
            "{mode:?}: key-file role must remain active after refresh"
        );
        let (kst1, kcnt1, kbody1) = query_spans_count_http(&reader, cli_key);
        assert_eq!(kst1, 200, "{mode:?} post-refresh key-file query: {kbody1}");
        assert_eq!(kcnt1, Some(2));
    }
}


fn bearer_get_raw_blob_req(hash: &str, token: &str) -> crate::server::http::HttpRequest {
    let mut req = bearer_req("GET", &format!("/api/v1/blobs/{hash}"), token, "");
    req.query = "raw=1".to_string();
    req
}

#[test]
fn oidc_revoked_role_cannot_download_media_by_hash_while_api_key_role_keeps_behavior() {
    let dir = Directory::new();
    let db = dir.open_for_symmetric_oidc();
    db.configure_oidc(oidc_writer_config()).unwrap();

    let writer_tok = signed_role_token("writer", "acme");
    let viewer_tok = signed_role_token("viewer", "acme");
    let viewer_select_tok = signed_role_token("auditor", "acme");
    let other_tenant_viewer_tok = signed_role_token("viewer", "beta");

    // Acme's writer uploads a blob ("abc") and a lossless raw 2x2 gray8 image.
    let blob_put = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/api/v1/blobs", &writer_tok, r#"{"data_b64":"YWJj"}"#),
    );
    assert_eq!(
        blob_put.status,
        201,
        "writer blob upload failed: {}",
        String::from_utf8_lossy(&blob_put.body)
    );
    let blob_hash = crate::codec::json::parse(&String::from_utf8_lossy(&blob_put.body))
        .unwrap()
        .get("blob_hash")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    let img_put = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/api/v1/media/image",
            &writer_tok,
            r#"{"width":2,"height":2,"pixel_format":"gray8","pixels_b64":"AQIDBA=="}"#,
        ),
    );
    assert_eq!(
        img_put.status,
        201,
        "writer image upload failed: {}",
        String::from_utf8_lossy(&img_put.body)
    );
    let image_hash = crate::codec::json::parse(&String::from_utf8_lossy(&img_put.body))
        .unwrap()
        .get("media_hash")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    let unknown_hash = "ff".repeat(32);

    let fetch_all_three = |token: &str, b_hash: &str, i_hash: &str| {
        let r_blob =
            crate::server::routes::handle_request(&db, &bearer_get_raw_blob_req(b_hash, token));
        let r_media = crate::server::routes::handle_request(
            &db,
            &bearer_req("GET", &format!("/api/v1/media/{b_hash}"), token, ""),
        );
        let r_img = crate::server::routes::handle_request(
            &db,
            &bearer_req("GET", &format!("/api/v1/media/image/{i_hash}"), token, ""),
        );
        (r_blob, r_media, r_img)
    };

    // Baseline: acme viewer reads all three routes with 200, and unknown hash returns 403.
    let (v_blob, v_media, v_img) = fetch_all_three(&viewer_tok, &blob_hash, &image_hash);
    assert_eq!(v_blob.status, 200);
    assert_eq!(v_blob.body, b"abc");
    assert_eq!(v_media.status, 200);
    assert!(!v_media.body.is_empty());
    assert_eq!(v_img.status, 200);
    assert_eq!(
        crate::codec::json::parse(&String::from_utf8_lossy(&v_img.body))
            .unwrap()
            .get("media_hash")
            .and_then(|v| v.as_str()),
        Some(image_hash.as_str())
    );

    let (unk_blob, unk_media, unk_img) = fetch_all_three(&viewer_tok, &unknown_hash, &unknown_hash);
    assert_eq!(unk_blob.status, 403);
    assert_eq!(unk_media.status, 403);
    assert_eq!(unk_img.status, 403);

    let assert_403_matches_unknown = |label: &str, token: &str, b_hash: &str, i_hash: &str| {
        let (r_blob, r_media, r_img) = fetch_all_three(token, b_hash, i_hash);
        assert_eq!(
            r_blob.status,
            403,
            "{label}: GET /api/v1/blobs?raw=1 expected 403, got {}: {}",
            r_blob.status,
            String::from_utf8_lossy(&r_blob.body)
        );
        assert_eq!(
            r_blob.body, unk_blob.body,
            "{label}: blob 403 body must match unknown hash"
        );
        assert_eq!(
            r_media.status,
            403,
            "{label}: GET /api/v1/media expected 403, got {}: {}",
            r_media.status,
            String::from_utf8_lossy(&r_media.body)
        );
        assert_eq!(
            r_media.body, unk_media.body,
            "{label}: media 403 body must match unknown hash"
        );
        assert_eq!(
            r_img.status,
            403,
            "{label}: GET /api/v1/media/image expected 403, got {}: {}",
            r_img.status,
            String::from_utf8_lossy(&r_img.body)
        );
        assert_eq!(
            r_img.body, unk_img.body,
            "{label}: image 403 body must match unknown hash"
        );
    };

    let assert_all_200 =
        |label: &str, token: &str, b_hash: &str, i_hash: &str, expected_blob: &[u8]| {
            let (r_blob, r_media, r_img) = fetch_all_three(token, b_hash, i_hash);
            assert_eq!(
                r_blob.status,
                200,
                "{label}: GET /api/v1/blobs?raw=1 expected 200, got {}: {}",
                r_blob.status,
                String::from_utf8_lossy(&r_blob.body)
            );
            assert_eq!(r_blob.body, expected_blob);
            assert_eq!(
                r_media.status,
                200,
                "{label}: GET /api/v1/media expected 200, got {}: {}",
                r_media.status,
                String::from_utf8_lossy(&r_media.body)
            );
            assert_eq!(
                r_img.status,
                200,
                "{label}: GET /api/v1/media/image expected 200, got {}: {}",
                r_img.status,
                String::from_utf8_lossy(&r_img.body)
            );
        };

    // 1a. Viewer after REVOKE ALL ON *: 403 with exact unknown-hash body; GRANT SELECT ON spans -> 200.
    let (viewer_role, _) = expected_oidc_names("viewer", false, "acme");
    db.query(&format!("REVOKE ALL ON * FROM {viewer_role}"))
        .unwrap();
    assert_403_matches_unknown(
        "viewer after REVOKE ALL ON *",
        &viewer_tok,
        &blob_hash,
        &image_hash,
    );

    db.query(&format!("GRANT SELECT ON spans TO {viewer_role}"))
        .unwrap();
    assert_all_200(
        "viewer after GRANT SELECT ON spans",
        &viewer_tok,
        &blob_hash,
        &image_hash,
        b"abc",
    );

    // 1b. Separately, fresh viewer after REVOKE SELECT ON *: 403 matching unknown hash; GRANT SELECT ON spans -> 200.
    assert_all_200(
        "auditor baseline",
        &viewer_select_tok,
        &blob_hash,
        &image_hash,
        b"abc",
    );
    let (auditor_role, _) = expected_oidc_names("auditor", false, "acme");
    db.query(&format!("REVOKE SELECT ON * FROM {auditor_role}"))
        .unwrap();
    assert_403_matches_unknown(
        "auditor after REVOKE SELECT ON *",
        &viewer_select_tok,
        &blob_hash,
        &image_hash,
    );

    db.query(&format!("GRANT SELECT ON spans TO {auditor_role}"))
        .unwrap();
    assert_all_200(
        "auditor after GRANT SELECT ON spans",
        &viewer_select_tok,
        &blob_hash,
        &image_hash,
        b"abc",
    );

    // 2. Writer after REVOKE SELECT ON *: 200 (write right counts); after REVOKE ALL ON *: 403.
    let (writer_role, _) = expected_oidc_names("writer", true, "acme");
    db.query(&format!("REVOKE SELECT ON * FROM {writer_role}"))
        .unwrap();
    assert_all_200(
        "writer after REVOKE SELECT ON *",
        &writer_tok,
        &blob_hash,
        &image_hash,
        b"abc",
    );

    db.query(&format!("REVOKE ALL ON * FROM {writer_role}"))
        .unwrap();
    assert_403_matches_unknown(
        "writer after REVOKE ALL ON *",
        &writer_tok,
        &blob_hash,
        &image_hash,
    );

    // Restoring a narrow write grant (INSERT ON spans) also restores download access.
    db.query(&format!("GRANT INSERT ON spans TO {writer_role}"))
        .unwrap();
    assert_all_200(
        "writer after GRANT INSERT ON spans",
        &writer_tok,
        &blob_hash,
        &image_hash,
        b"abc",
    );
    db.query(&format!("REVOKE ALL ON * FROM {writer_role}"))
        .unwrap();
    assert_403_matches_unknown(
        "writer after second REVOKE ALL ON *",
        &writer_tok,
        &blob_hash,
        &image_hash,
    );

    // 3. Viewer of another tenant: 403 on all three routes.
    assert_403_matches_unknown(
        "beta viewer on acme assets",
        &other_tenant_viewer_tok,
        &blob_hash,
        &image_hash,
    );

    // 4. API-key role `loader` with WRITE uploads its own different blob.
    // Reading it stays 200 even after REVOKE ALL ON *, and returns 401 after DROP ROLE.
    let loader_key = "loader_secret_key_for_media_download";
    db.query(&format!("CREATE ROLE loader WRITE API_KEY '{loader_key}'"))
        .unwrap();

    let loader_blob_put = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/api/v1/blobs", loader_key, r#"{"data_b64":"eHl6"}"#),
    );
    assert_eq!(
        loader_blob_put.status,
        201,
        "loader blob upload failed: {}",
        String::from_utf8_lossy(&loader_blob_put.body)
    );
    let loader_blob_hash =
        crate::codec::json::parse(&String::from_utf8_lossy(&loader_blob_put.body))
            .unwrap()
            .get("blob_hash")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
    assert_ne!(loader_blob_hash, blob_hash);

    let r_loader_blob = crate::server::routes::handle_request(
        &db,
        &bearer_get_raw_blob_req(&loader_blob_hash, loader_key),
    );
    assert_eq!(r_loader_blob.status, 200);
    assert_eq!(r_loader_blob.body, b"xyz");
    let r_loader_media = crate::server::routes::handle_request(
        &db,
        &bearer_req("GET", &format!("/api/v1/media/{loader_blob_hash}"), loader_key, ""),
    );
    assert_eq!(r_loader_media.status, 200);

    db.query("REVOKE ALL ON * FROM loader").unwrap();
    let r_loader_blob_revoked = crate::server::routes::handle_request(
        &db,
        &bearer_get_raw_blob_req(&loader_blob_hash, loader_key),
    );
    assert_eq!(r_loader_blob_revoked.status, 200);
    assert_eq!(r_loader_blob_revoked.body, b"xyz");
    let r_loader_media_revoked = crate::server::routes::handle_request(
        &db,
        &bearer_req("GET", &format!("/api/v1/media/{loader_blob_hash}"), loader_key, ""),
    );
    assert_eq!(r_loader_media_revoked.status, 200);
    assert_403_matches_unknown("loader on acme assets", loader_key, &blob_hash, &image_hash);

    db.query("DROP ROLE loader").unwrap();
    let (dropped_blob, dropped_media, dropped_img) =
        fetch_all_three(loader_key, &loader_blob_hash, &image_hash);
    assert_eq!(dropped_blob.status, 401);
    assert_eq!(dropped_media.status, 401);
    assert_eq!(dropped_img.status, 401);

    // Policy-scoped API-key role also keeps image download access after REVOKE ALL ON *,
    // and returns 401 after DROP ROLE.
    let img_loader_key = "img_loader_secret_key_for_media_download";
    db.query(&format!("CREATE ROLE img_loader WRITE API_KEY '{img_loader_key}'"))
        .unwrap();
    db.query("CREATE POLICY img_loader_rls ON media_assets FOR img_loader USING (project_id = 'gamma')")
        .unwrap();
    let img_loader_put = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/api/v1/media/image",
            img_loader_key,
            r#"{"width":2,"height":2,"pixel_format":"gray8","pixels_b64":"CQkICQ=="}"#,
        ),
    );
    assert_eq!(
        img_loader_put.status,
        201,
        "img_loader image upload failed: {}",
        String::from_utf8_lossy(&img_loader_put.body)
    );
    let loader_image_hash =
        crate::codec::json::parse(&String::from_utf8_lossy(&img_loader_put.body))
            .unwrap()
            .get("media_hash")
            .and_then(|v| v.as_str())
            .unwrap()
            .to_string();
    assert_ne!(loader_image_hash, image_hash);

    let r_img_before = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "GET",
            &format!("/api/v1/media/image/{loader_image_hash}"),
            img_loader_key,
            "",
        ),
    );
    assert_eq!(r_img_before.status, 200);

    db.query("REVOKE ALL ON * FROM img_loader").unwrap();
    let r_img_revoked = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "GET",
            &format!("/api/v1/media/image/{loader_image_hash}"),
            img_loader_key,
            "",
        ),
    );
    assert_eq!(r_img_revoked.status, 200);

    db.query("DROP ROLE img_loader").unwrap();
    let r_img_dropped = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "GET",
            &format!("/api/v1/media/image/{loader_image_hash}"),
            img_loader_key,
            "",
        ),
    );
    assert_eq!(r_img_dropped.status, 401);
}

#[test]
fn oidc_unscoped_admin_can_still_download_media_by_hash() {
    let dir = Directory::new();
    let db = dir.open_for_symmetric_oidc();
    let mut cfg = oidc_writer_config();
    cfg.admin_roles = vec!["platform_admin".into()];
    db.configure_oidc(cfg).unwrap();

    let writer_tok = signed_role_token("writer", "acme");
    let blob_put = crate::server::routes::handle_request(
        &db,
        &bearer_req("POST", "/api/v1/blobs", &writer_tok, r#"{"data_b64":"YWJj"}"#),
    );
    assert_eq!(blob_put.status, 201);
    let blob_hash = crate::codec::json::parse(&String::from_utf8_lossy(&blob_put.body))
        .unwrap()
        .get("blob_hash")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    let img_put = crate::server::routes::handle_request(
        &db,
        &bearer_req(
            "POST",
            "/api/v1/media/image",
            &writer_tok,
            r#"{"width":2,"height":2,"pixel_format":"gray8","pixels_b64":"AQIDBA=="}"#,
        ),
    );
    assert_eq!(img_put.status, 201);
    let image_hash = crate::codec::json::parse(&String::from_utf8_lossy(&img_put.body))
        .unwrap()
        .get("media_hash")
        .and_then(|v| v.as_str())
        .unwrap()
        .to_string();

    let exp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 3600;
    let mut claims = BTreeMap::new();
    claims.insert("iss".to_string(), JsonValue::String(OIDC_ISSUER.into()));
    claims.insert("aud".to_string(), JsonValue::String(OIDC_AUDIENCE.into()));
    claims.insert("sub".to_string(), JsonValue::String("admin-user".into()));
    claims.insert("exp".to_string(), JsonValue::Int(exp as i64));
    claims.insert("role".to_string(), JsonValue::String("platform_admin".into()));
    let admin_tok = crate::security::sign_jwt_hs256(None, &claims, OIDC_SECRET.as_bytes());

    let p = db.authenticate_http_bearer(Some(&admin_tok)).unwrap();
    assert_eq!(p.auth_method, "oidc_jwt");
    assert!(p.resolved_role.is_none());

    let r_blob = crate::server::routes::handle_request(
        &db,
        &bearer_get_raw_blob_req(&blob_hash, &admin_tok),
    );
    let r_media = crate::server::routes::handle_request(
        &db,
        &bearer_req("GET", &format!("/api/v1/media/{blob_hash}"), &admin_tok, ""),
    );
    let r_img = crate::server::routes::handle_request(
        &db,
        &bearer_req("GET", &format!("/api/v1/media/image/{image_hash}"), &admin_tok, ""),
    );
    assert_eq!(r_blob.status, 200);
    assert_eq!(r_blob.body, b"abc");
    assert_eq!(r_media.status, 200);
    assert_eq!(r_img.status, 200);
}

fn tenant_error_span_with_prompt(
    name: &str,
    tenant: &str,
    model: &str,
    prompt: &str,
    err_msg: &str,
    start_ns: u64,
) -> Span {
    let mut sp = tenant_span(name, tenant, start_ns);
    sp.model = model.into();
    sp.status = SpanStatus::Error;
    sp.status_message = err_msg.into();
    sp.input_messages = vec![ChatMessage {
        role: "user".into(),
        content: prompt.into(),
        name: None,
        tool_call_id: None,
        tool_calls: Vec::new(),
        parts: None,
    }];
    sp.output_text = format!("response for {tenant}: {err_msg}");
    sp.input_tokens = 128;
    sp.output_tokens = 32;
    sp
}

#[test]
fn reader_effective_roles_and_policies_isolate_tenants_after_create_and_grant() {
    for mode in ReaderRefreshMode::ALL {
        let store: Arc<dyn ObjectStore> =
            Arc::new(crate::storage::object_store::InMemoryObjectStore::new());
        let writer_dir = Directory::new();
        let reader_dir = Directory::new();
        let prefix = format!("oidc-ro-effective-{}", SpanId::new_random().to_hex());
        let oidc = oidc_writer_config();

        let mut w_cfg = writer_dir.config_for_symmetric_oidc();
        w_cfg.enable_query_cache = false;
        w_cfg.oidc_config = Some(oidc.clone());

        let mut r_cfg = reader_dir.config_for_symmetric_oidc();
        r_cfg.enable_query_cache = false;
        r_cfg.read_only = true;
        r_cfg.oidc_config = Some(oidc);

        match mode {
            ReaderRefreshMode::ObjectStore => {
                w_cfg.cold_store = Some(Arc::clone(&store));
                w_cfg.object_store_prefix = prefix.clone();
                w_cfg.object_store_primary = true;
                r_cfg.cold_store = Some(Arc::clone(&store));
                r_cfg.object_store_prefix = prefix;
                r_cfg.object_store_primary = true;
            }
            ReaderRefreshMode::StatelessS3 => {
                w_cfg.stateless_s3 = Some((
                    Arc::clone(&store),
                    crate::storage::stateless_ingest::StatelessS3Config::new(&prefix, &writer_dir.0)
                        .with_manifest_poll_ttl_ms(0),
                ));
                r_cfg.stateless_s3 = Some((
                    Arc::clone(&store),
                    crate::storage::stateless_ingest::StatelessS3Config::new(&prefix, &reader_dir.0)
                        .with_manifest_poll_ttl_ms(0),
                ));
            }
        }

        let writer = TrajectDb::open(w_cfg).unwrap();
        let acme_span = tenant_error_span_with_prompt(
            "acme_fail_span",
            "acme",
            "acme-model",
            "acme secret prompt alpha@acme.example",
            "acme_only_error_token",
            1_700_000_000_000_000_000,
        );
        let beta_span = tenant_error_span_with_prompt(
            "beta_fail_span",
            "beta",
            "beta-model",
            "beta secret prompt beta@beta.example",
            "beta_only_error_token",
            1_700_000_000_001_000_000,
        );
        let acme_trace_id = acme_span.trace_id;
        let acme_span_id = acme_span.span_id;
        let beta_trace_id = beta_span.trace_id;
        let beta_span_id = beta_span.span_id;
        let acme_trace_hex = acme_trace_id.to_hex();
        let beta_trace_hex = beta_trace_id.to_hex();
        writer.ingest_span(acme_span).unwrap();
        writer.ingest_span(beta_span).unwrap();
        // Record explicit reward scores so POST /api/v1/rl/rollout-forest builds rollouts for both tenants.
        writer
            .put_score(EvalScore {
                score_id: "acme-reward-1".into(),
                trace_id: acme_trace_id,
                span_id: Some(acme_span_id),
                name: "reward".into(),
                value_num: Some(1.0),
                value_bool: None,
                value_cat: None,
                source: crate::ScoreSource::Rlvr,
                evaluator_version: "v1".into(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 1_700_000_000_000_500_000,
                version_ns: 1_700_000_000_000_500_000,
            })
            .unwrap();
        writer
            .put_score(EvalScore {
                score_id: "beta-reward-1".into(),
                trace_id: beta_trace_id,
                span_id: Some(beta_span_id),
                name: "reward".into(),
                value_num: Some(0.25),
                value_bool: None,
                value_cat: None,
                source: crate::ScoreSource::Rlvr,
                evaluator_version: "v1".into(),
                rationale: String::new(),
                experiment_id: String::new(),
                dataset_item_id: String::new(),
                created_ns: 1_700_000_000_001_500_000,
                version_ns: 1_700_000_000_001_500_000,
            })
            .unwrap();
        writer.flush().unwrap();

        let reader = TrajectDb::open(r_cfg).unwrap();
        let writer_tok = signed_role_token("writer", "acme");
        let (reader_role, _) = expected_oidc_names("writer", false, "acme");

        // Phase 1: Initial sign-in on read-only server with a write role keeps the scoped role
        // and its tenant RLS policy strictly in memory (`ephemeral_roles` + `ephemeral_policies`).
        let (st, cnt, body) = query_spans_count_http(&reader, &writer_tok);
        assert_eq!(st, 200, "{mode:?} initial SELECT: {body}");
        assert_eq!(cnt, Some(1), "{mode:?} initial SELECT must only see acme");

        // All tenant-allowed analytics, clustering, autocomplete, Merkle, and SQL routes must
        // work using the in-memory effective role + policy and return ONLY `acme` rows.
        let assert_all_routes_scoped_to_acme = |phase: &str| {
            // 1. POST /api/v1/cluster
            let r_cluster = crate::server::routes::handle_request(
                &reader,
                &bearer_req("POST", "/api/v1/cluster", &writer_tok, r#"{"entity":"spans","k":2}"#),
            );
            let cluster_body = String::from_utf8_lossy(&r_cluster.body).into_owned();
            assert_eq!(
                r_cluster.status, 200,
                "{mode:?} {phase} POST /api/v1/cluster failed: {cluster_body}"
            );
            let cluster_json = crate::codec::json::parse(&cluster_body).unwrap();
            let clusters = cluster_json
                .get("clusters")
                .and_then(|v| v.as_array())
                .unwrap();
            let total_clustered: i64 = clusters
                .iter()
                .filter_map(|c| c.get("count").and_then(|v| v.as_i64()))
                .sum();
            assert_eq!(
                total_clustered, 1,
                "{mode:?} {phase} POST /api/v1/cluster must cluster only acme (1 span), got: {cluster_body}"
            );
            assert!(
                !cluster_body.contains(&beta_trace_hex)
                    && !cluster_body.contains("beta_only_error_token"),
                "{mode:?} {phase} POST /api/v1/cluster included beta data: {cluster_body}"
            );

            // 2. POST /api/v1/failures/cluster
            let r_fail = crate::server::routes::handle_request(
                &reader,
                &bearer_req("POST", "/api/v1/failures/cluster", &writer_tok, r#"{"k":2}"#),
            );
            let fail_body = String::from_utf8_lossy(&r_fail.body).into_owned();
            assert_eq!(
                r_fail.status, 200,
                "{mode:?} {phase} POST /api/v1/failures/cluster failed: {fail_body}"
            );
            let fail_arr = crate::codec::json::parse(&fail_body).unwrap();
            let fail_clusters = fail_arr.as_array().unwrap();
            let total_failed: i64 = fail_clusters
                .iter()
                .filter_map(|c| c.get("count").and_then(|v| v.as_i64()))
                .sum();
            assert_eq!(
                total_failed, 1,
                "{mode:?} {phase} POST /api/v1/failures/cluster must cluster only acme (1 span), got: {fail_body}"
            );
            assert!(
                !fail_body.contains(&beta_trace_hex)
                    && !fail_body.contains("beta_only_error_token"),
                "{mode:?} {phase} POST /api/v1/failures/cluster included beta data: {fail_body}"
            );

            // 3. POST /api/v1/rl/rollout-forest
            let r_forest = crate::server::routes::handle_request(
                &reader,
                &bearer_req("POST", "/api/v1/rl/rollout-forest", &writer_tok, "{}"),
            );
            let forest_body = String::from_utf8_lossy(&r_forest.body).into_owned();
            assert_eq!(
                r_forest.status, 200,
                "{mode:?} {phase} POST /api/v1/rl/rollout-forest failed: {forest_body}"
            );
            let forest_json = crate::codec::json::parse(&forest_body).unwrap();
            assert_eq!(
                forest_json.get("rollout_count").and_then(|v| v.as_i64()),
                Some(1),
                "{mode:?} {phase} POST /api/v1/rl/rollout-forest must include only acme (1 rollout), got: {forest_body}"
            );
            assert!(
                !forest_body.contains(&beta_trace_hex)
                    && !forest_body.contains("beta secret prompt"),
                "{mode:?} {phase} POST /api/v1/rl/rollout-forest included beta data: {forest_body}"
            );

            // 4. GET /api/v1/attributes/values?key=model
            let mut attr_req = bearer_req("GET", "/api/v1/attributes/values", &writer_tok, "");
            attr_req.query = "key=model".into();
            let r_attr = crate::server::routes::handle_request(&reader, &attr_req);
            let attr_body = String::from_utf8_lossy(&r_attr.body).into_owned();
            assert_eq!(
                r_attr.status, 200,
                "{mode:?} {phase} GET /api/v1/attributes/values failed: {attr_body}"
            );
            let attr_json = crate::codec::json::parse(&attr_body).unwrap();
            let attr_vals: Vec<&str> = attr_json
                .get("values")
                .and_then(|v| v.as_array())
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
            assert_eq!(
                attr_vals,
                vec!["acme-model"],
                "{mode:?} {phase} GET /api/v1/attributes/values must return only acme-model: {attr_body}"
            );

            // 4b. GET /api/v1/autocomplete?table=spans&column=model (both ObjectStore and StatelessS3)
            let mut ac_req = bearer_req("GET", "/api/v1/autocomplete", &writer_tok, "");
            ac_req.query = "table=spans&column=model".into();
            let r_ac = crate::server::routes::handle_request(&reader, &ac_req);
            let ac_body = String::from_utf8_lossy(&r_ac.body).into_owned();
            assert_eq!(
                r_ac.status, 200,
                "{mode:?} {phase} GET /api/v1/autocomplete failed: {ac_body}"
            );
            let ac_json = crate::codec::json::parse(&ac_body).unwrap();
            let ac_vals: Vec<&str> = ac_json
                .get("values")
                .and_then(|v| v.as_array())
                .unwrap()
                .iter()
                .filter_map(|v| v.as_str())
                .collect();
            assert_eq!(
                ac_vals,
                vec!["acme-model"],
                "{mode:?} {phase} GET /api/v1/autocomplete must return only acme-model: {ac_body}"
            );

            // 5. GET /api/v1/analytics/kv-cache and GET /api/v1/analytics/agent-loops
            let r_kv = crate::server::routes::handle_request(
                &reader,
                &bearer_req("GET", "/api/v1/analytics/kv-cache", &writer_tok, ""),
            );
            let kv_body = String::from_utf8_lossy(&r_kv.body).into_owned();
            assert_eq!(
                r_kv.status, 200,
                "{mode:?} {phase} GET /api/v1/analytics/kv-cache failed: {kv_body}"
            );
            let kv_json = crate::codec::json::parse(&kv_body).unwrap();
            assert_eq!(
                kv_json.get("traces_analyzed").and_then(|v| v.as_i64()),
                Some(1),
                "{mode:?} {phase} GET /api/v1/analytics/kv-cache must analyze only acme (1 trace): {kv_body}"
            );
            assert_eq!(
                kv_json.get("spans_analyzed").and_then(|v| v.as_i64()),
                Some(1),
                "{mode:?} {phase} GET /api/v1/analytics/kv-cache must analyze only acme (1 span): {kv_body}"
            );

            let r_loops = crate::server::routes::handle_request(
                &reader,
                &bearer_req("GET", "/api/v1/analytics/agent-loops", &writer_tok, ""),
            );
            let loops_body = String::from_utf8_lossy(&r_loops.body).into_owned();
            assert_eq!(
                r_loops.status, 200,
                "{mode:?} {phase} GET /api/v1/analytics/agent-loops failed: {loops_body}"
            );
            let loops_json = crate::codec::json::parse(&loops_body).unwrap();
            assert_eq!(
                loops_json.get("traces_scanned").and_then(|v| v.as_i64()),
                Some(1),
                "{mode:?} {phase} GET /api/v1/analytics/agent-loops must scan only acme (1 trace): {loops_body}"
            );

            // 6. POST /api/v1/merkle/scan-pii (exercises FactorizedMerkleDag::from_db_with_role)
            let r_pii = crate::server::routes::handle_request(
                &reader,
                &bearer_req("POST", "/api/v1/merkle/scan-pii", &writer_tok, "{}"),
            );
            let pii_body = String::from_utf8_lossy(&r_pii.body).into_owned();
            assert_eq!(
                r_pii.status, 200,
                "{mode:?} {phase} POST /api/v1/merkle/scan-pii failed: {pii_body}"
            );
            assert!(
                !pii_body.contains(&beta_trace_hex) && !pii_body.contains("beta@beta.example"),
                "{mode:?} {phase} POST /api/v1/merkle/scan-pii included beta data: {pii_body}"
            );

            // 7. SQL DIFF TRAJECTORIES, ANALYZE KV_CACHE, and SCAN MERKLE_PII
            let same_diff_sql = format!(
                "DIFF TRAJECTORIES '{acme_trace_hex}' VS '{acme_trace_hex}'"
            );
            let r_same_diff = crate::server::routes::handle_request(
                &reader,
                &bearer_req("POST", "/api/v1/query", &writer_tok, &sql_query_body(&same_diff_sql)),
            );
            let same_diff_body = String::from_utf8_lossy(&r_same_diff.body).into_owned();
            assert_eq!(
                r_same_diff.status, 200,
                "{mode:?} {phase} same-tenant DIFF TRAJECTORIES failed: {same_diff_body}"
            );
            let cross_diff_sql = format!(
                "DIFF TRAJECTORIES '{acme_trace_hex}' VS '{beta_trace_hex}'"
            );
            let r_cross_diff = crate::server::routes::handle_request(
                &reader,
                &bearer_req("POST", "/api/v1/query", &writer_tok, &sql_query_body(&cross_diff_sql)),
            );
            let cross_diff_body = String::from_utf8_lossy(&r_cross_diff.body).into_owned();
            assert_ne!(
                r_cross_diff.status, 200,
                "{mode:?} {phase} cross-tenant DIFF TRAJECTORIES must refuse beta trace: {cross_diff_body}"
            );
            assert!(
                cross_diff_body.contains("trace_a_spans=1, trace_b_spans=0")
                    && !cross_diff_body.contains("unknown role"),
                "{mode:?} {phase} cross-tenant DIFF TRAJECTORIES must filter beta via RLS: {cross_diff_body}"
            );

            let r_sql_kv = crate::server::routes::handle_request(
                &reader,
                &bearer_req(
                    "POST",
                    "/api/v1/query",
                    &writer_tok,
                    &sql_query_body("ANALYZE KV_CACHE"),
                ),
            );
            let sql_kv_body = String::from_utf8_lossy(&r_sql_kv.body).into_owned();
            assert_eq!(
                r_sql_kv.status,
                200,
                "{mode:?} {phase} ANALYZE KV_CACHE failed: {sql_kv_body}"
            );
            let sql_kv_json = crate::codec::json::parse(&sql_kv_body).unwrap();
            let sql_kv_detail = sql_kv_json
                .get("detail")
                .expect("ANALYZE KV_CACHE response must include detail");
            assert_eq!(
                sql_kv_detail.get("traces_analyzed").and_then(|v| v.as_i64()),
                Some(1),
                "{mode:?} {phase} ANALYZE KV_CACHE must analyze only acme (1 trace): {sql_kv_body}"
            );
            assert_eq!(
                sql_kv_detail.get("spans_analyzed").and_then(|v| v.as_i64()),
                Some(1),
                "{mode:?} {phase} ANALYZE KV_CACHE must analyze only acme (1 span): {sql_kv_body}"
            );

            // 7b. SELECT table_name FROM information_schema.tables lists spans before and after grant.
            let r_info = crate::server::routes::handle_request(
                &reader,
                &bearer_req(
                    "POST",
                    "/api/v1/query",
                    &writer_tok,
                    &sql_query_body("SELECT table_name FROM information_schema.tables"),
                ),
            );
            let info_body = String::from_utf8_lossy(&r_info.body).into_owned();
            assert_eq!(
                r_info.status, 200,
                "{mode:?} {phase} SELECT table_name FROM information_schema.tables failed: {info_body}"
            );
            let info_json = crate::codec::json::parse(&info_body).unwrap();
            let info_tables: Vec<&str> = info_json
                .get("rows")
                .and_then(|v| v.as_array())
                .unwrap()
                .iter()
                .filter_map(|row| row.get("table_name").and_then(|v| v.as_str()))
                .collect();
            assert!(
                info_tables.contains(&"spans"),
                "{mode:?} {phase} information_schema.tables must list spans: {info_tables:?}"
            );

            let r_sql_pii = crate::server::routes::handle_request(
                &reader,
                &bearer_req(
                    "POST",
                    "/api/v1/query",
                    &writer_tok,
                    &sql_query_body("SCAN MERKLE_PII"),
                ),
            );
            let sql_pii_body = String::from_utf8_lossy(&r_sql_pii.body).into_owned();
            assert_eq!(
                r_sql_pii.status, 200,
                "{mode:?} {phase} SCAN MERKLE_PII failed: {sql_pii_body}"
            );
            assert!(
                !sql_pii_body.contains(&beta_trace_hex),
                "{mode:?} {phase} SCAN MERKLE_PII included beta trace: {sql_pii_body}"
            );

            // 8. Direct Dag algebra check (`FactorizedMerkleDag::from_db_with_role`)
            let dag = crate::query::dag_algebra::FactorizedMerkleDag::from_db_with_role(
                &reader,
                None,
                Some(&reader_role),
            )
            .unwrap();
            assert_eq!(
                dag.trajectory_count(),
                1,
                "{mode:?} {phase} FactorizedMerkleDag must contain only acme trajectory"
            );
        };

        assert_all_routes_scoped_to_acme("before_create_role");

        // Phase 2: Admin creates a stored role with the exact reader role name on the writer
        // (no grants, no stored policy), then grants `SELECT ON spans` and flushes.
        // After refresh, the stored role replaces the ephemeral role while the tenant policy
        // remains only in `ephemeral_policies`.
        writer
            .query(&format!("CREATE ROLE {reader_role}"))
            .unwrap();
        writer
            .query(&format!("GRANT SELECT ON spans TO {reader_role}"))
            .unwrap();
        publish_writer_rbac(mode, &writer);

        assert!(
            reader.refresh_object_store_manifest_nonblocking().unwrap(),
            "{mode:?}: reader refresh must advance after CREATE ROLE + GRANT"
        );

        // Sanity check: SELECT still sees only acme (1 row).
        let (st_after, cnt_after, body_after) = query_spans_count_http(&reader, &writer_tok);
        assert_eq!(st_after, 200, "{mode:?} SELECT after refresh: {body_after}");
        assert_eq!(cnt_after, Some(1), "{mode:?} SELECT after refresh must see only acme");

        // All routes must STILL see ONLY acme (never beta)!
        assert_all_routes_scoped_to_acme("after_create_role_grant_and_refresh");

        // Phase 3: Admin revokes all grants on the writer and flushes; after refresh the reader
        // denies SELECT and all three routes with 403.
        writer
            .query(&format!("REVOKE ALL ON * FROM {reader_role}"))
            .unwrap();
        publish_writer_rbac(mode, &writer);
        assert!(
            reader.refresh_object_store_manifest_nonblocking().unwrap(),
            "{mode:?}: reader refresh must advance after REVOKE ALL"
        );
        let (st_rev, _, body_rev) = query_spans_count_http(&reader, &writer_tok);
        assert_eq!(st_rev, 403, "{mode:?} SELECT after REVOKE ALL: {body_rev}");
        let rev_diff_sql = format!(
            "DIFF TRAJECTORIES '{acme_trace_hex}' VS '{acme_trace_hex}'"
        );
        for (method, path, query, req_body) in [
            ("POST", "/api/v1/cluster", "", r#"{"entity":"spans","k":2}"#.to_string()),
            ("POST", "/api/v1/failures/cluster", "", r#"{"k":2}"#.to_string()),
            ("POST", "/api/v1/rl/rollout-forest", "", "{}".to_string()),
            ("GET", "/api/v1/attributes/values", "key=model", String::new()),
            ("GET", "/api/v1/analytics/kv-cache", "", String::new()),
            ("GET", "/api/v1/analytics/agent-loops", "", String::new()),
            ("POST", "/api/v1/merkle/scan-pii", "", "{}".to_string()),
            ("POST", "/api/v1/query", "", sql_query_body(&rev_diff_sql)),
            ("POST", "/api/v1/query", "", sql_query_body("ANALYZE KV_CACHE")),
            ("POST", "/api/v1/query", "", sql_query_body("SCAN MERKLE_PII")),
        ] {
            let mut req = bearer_req(method, path, &writer_tok, &req_body);
            req.query = query.into();
            let r = crate::server::routes::handle_request(&reader, &req);
            assert_eq!(
                r.status, 403,
                "{mode:?} {method} {path} ({query}) after REVOKE ALL must return 403, got {}: {}",
                r.status,
                String::from_utf8_lossy(&r.body)
            );
        }
        assert!(
            matches!(
                crate::query::dag_algebra::FactorizedMerkleDag::from_db_with_role(
                    &reader,
                    None,
                    Some(&reader_role),
                ),
                Err(DbError::PermissionDenied(_))
            ),
            "{mode:?} FactorizedMerkleDag::from_db_with_role after REVOKE ALL must return PermissionDenied"
        );
        let mut ac_rev_req = bearer_req("GET", "/api/v1/autocomplete", &writer_tok, "");
        ac_rev_req.query = "table=spans&column=model".into();
        let r_ac_rev = crate::server::routes::handle_request(&reader, &ac_rev_req);
        let ac_rev_body = String::from_utf8_lossy(&r_ac_rev.body).into_owned();
        let ac_rev_json = crate::codec::json::parse(&ac_rev_body).unwrap();
        assert!(
            ac_rev_json
                .get("values")
                .and_then(|v| v.as_array())
                .is_some_and(|arr| arr.is_empty()),
            "{mode:?} GET /api/v1/autocomplete after REVOKE ALL must return no values: {ac_rev_body}"
        );
        let r_info_rev = crate::server::routes::handle_request(
            &reader,
            &bearer_req(
                "POST",
                "/api/v1/query",
                &writer_tok,
                &sql_query_body("SELECT table_name FROM information_schema.tables"),
            ),
        );
        let info_rev_body = String::from_utf8_lossy(&r_info_rev.body).into_owned();
        if r_info_rev.status == 200 {
            let info_rev_json = crate::codec::json::parse(&info_rev_body).unwrap();
            let info_rev_tables: Vec<&str> = info_rev_json
                .get("rows")
                .and_then(|v| v.as_array())
                .unwrap()
                .iter()
                .filter_map(|row| row.get("table_name").and_then(|v| v.as_str()))
                .collect();
            assert!(
                !info_rev_tables.contains(&"spans"),
                "{mode:?} information_schema.tables after REVOKE ALL must omit spans: {info_rev_tables:?}"
            );
        } else {
            assert_eq!(
                r_info_rev.status, 403,
                "{mode:?} unexpected info_schema status: {info_rev_body}"
            );
        }
    }
}


#[test]
fn reader_effective_role_checks_external_tables_annotations_and_revocation() {
    let (_wdir, _rdir, writer, reader) =
        open_oidc_reader_pair(ReaderRefreshMode::ObjectStore, false);
    let acme_span = tenant_error_span_with_prompt(
        "acme_ann_span",
        "acme",
        "acme-model",
        "acme prompt",
        "acme err",
        1_700_000_000_010_000_000,
    );
    let beta_span = tenant_error_span_with_prompt(
        "beta_ann_span",
        "beta",
        "beta-model",
        "beta prompt",
        "beta err",
        1_700_000_000_011_000_000,
    );
    let acme_tid = acme_span.trace_id;
    let beta_tid = beta_span.trace_id;
    writer.ingest_span(acme_span).unwrap();
    writer.ingest_span(beta_span).unwrap();
    writer.flush().unwrap();
    assert!(reader.refresh_object_store_manifest_nonblocking().unwrap());

    let writer_tok = signed_role_token("writer", "acme");
    let (reader_role, _) = expected_oidc_names("writer", false, "acme");
    let (st, _, body) = query_spans_count_http(&reader, &writer_tok);
    assert_eq!(st, 200, "initial sign-in failed: {body}");

    // 1. read_external_table_with_role resolves the ephemeral role (must reach NotFound, not "unknown role").
    let ext_err = reader
        .read_external_table_with_role("nonexistent_ext_tbl", None, Some(&reader_role))
        .expect_err("nonexistent external table must fail with NotFound");
    assert!(
        matches!(ext_err, DbError::NotFound(_)),
        "ephemeral role with wildcard grant must pass RBAC and hit NotFound, got {ext_err:?}"
    );

    // 2. role_admin_info resolves the ephemeral role instead of returning "unknown role".
    let (is_unscoped_admin, resolved_name) = reader.role_admin_info(Some(&reader_role)).unwrap();
    assert!(!is_unscoped_admin);
    assert_eq!(resolved_name.as_deref(), Some(reader_role.as_str()));

    // 3. authorize_annotation_write uses get_role_effective + policies_for_role_effective:
    //    - Read-only ephemeral role lacks write privileges -> denied for lacking score write privilege, not "unknown role".
    let ann_ro_err = reader
        .authorize_annotation_write(acme_tid, None, Some(&reader_role))
        .expect_err("read-only ephemeral role must not authorize annotation writes");
    assert!(
        ann_ro_err.to_string().contains("lacks write privileges"),
        "expected lacks write privileges, got {ann_ro_err}"
    );

    //    - Ephemeral writable role with ephemeral policy for `acme` allows annotating `acme`
    //      and denies annotating `beta` (proving `policies_for_role_effective` is consulted!).
    let mut eph_writer_role = GrantedRole::from(RoleDef {
        role_name: "eph_annotator".into(),
        is_superuser: false,
        can_write: true,
        can_admin: false,
        allowed_tables: HashSet::from(["*".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    });
    eph_writer_role.write_tables.insert("*".into());
    {
        let mut inner = reader.inner.write().unwrap();
        inner.ephemeral_roles.insert(
            "eph_annotator".into(),
            (eph_writer_role, RoleOrigin::OidcScoped),
        );
        inner.ephemeral_policies.insert(
            "eph_annotator_rls".into(),
            RlsPolicy {
                policy_name: "eph_annotator_rls".into(),
                table_name: "*".into(),
                role_name: "eph_annotator".into(),
                filter_column: "project_id".into(),
                filter_value: "acme".into(),
                created_ns: now_unix_nanos(),
            },
        );
    }
    reader
        .authorize_annotation_write(acme_tid, None, Some("eph_annotator"))
        .expect("ephemeral annotator must be allowed to annotate its own tenant trace");
    let beta_ann_err = reader
        .authorize_annotation_write(beta_tid, None, Some("eph_annotator"))
        .expect_err("ephemeral annotator must be refused on foreign tenant trace");
    assert!(
        matches!(beta_ann_err, DbError::PermissionDenied(_)),
        "expected PermissionDenied on beta trace, got {beta_ann_err:?}"
    );
    let beta_ann_padded_err = reader
        .authorize_annotation_write(beta_tid, None, Some(" eph_annotator "))
        .expect_err("whitespace-padded read-only lookup must still enforce canonical role policies");
    assert!(
        matches!(beta_ann_padded_err, DbError::PermissionDenied(_)),
        "expected PermissionDenied for padded role lookup on beta trace, got {beta_ann_padded_err:?}"
    );

    // 4. After revoking the ephemeral role (`revoke_ephemeral_role`), every effective-role path
    //    fails closed with PermissionDenied (never falls back to stale durable state).
    writer
        .query(&format!("CREATE ROLE {reader_role}"))
        .unwrap();
    writer
        .query(&format!("GRANT SELECT ON * TO {reader_role}"))
        .unwrap();
    writer.flush().unwrap();
    assert!(reader.refresh_object_store_manifest_nonblocking().unwrap());
    // Before revocation, the stored wildcard grant passes external-table RBAC and reaches NotFound.
    let pre_rev_ext_err = reader
        .read_external_table_with_role("nonexistent_ext_tbl", None, Some(&reader_role))
        .expect_err("stored wildcard grant must pass RBAC and hit NotFound");
    assert!(
        matches!(pre_rev_ext_err, DbError::NotFound(_)),
        "expected NotFound before revoke_ephemeral_role, got {pre_rev_ext_err:?}"
    );
    reader.revoke_ephemeral_role(&reader_role).unwrap();

    for (label, err) in [
        (
            "cluster_entities",
            reader
                .cluster_entities("spans", 2, None, None, Some(&reader_role))
                .unwrap_err(),
        ),
        (
            "autocomplete_attribute_values",
            reader
                .autocomplete_attribute_values("model", "", 10, Some(&reader_role))
                .unwrap_err(),
        ),
        (
            "query_rollout_forest_with_role",
            reader
                .query_rollout_forest_with_role(
                    &crate::rl::forest_io::RolloutForestQuery::default(),
                    Some(&reader_role),
                )
                .unwrap_err(),
        ),
        (
            "dag_from_db_with_role",
            crate::query::dag_algebra::FactorizedMerkleDag::from_db_with_role(
                &reader,
                None,
                Some(&reader_role),
            )
            .unwrap_err(),
        ),
        (
            "read_external_table_with_role",
            reader
                .read_external_table_with_role("nonexistent_ext_tbl", None, Some(&reader_role))
                .unwrap_err(),
        ),
    ] {
        assert!(
            matches!(err, DbError::PermissionDenied(_)) && err.to_string().contains("unknown role"),
            "{label}: revoked role must fail closed with PermissionDenied(unknown role), got {err:?}"
        );
    }
}


#[test]
fn replicated_oidc_apply_replaces_superuser_and_admin_roles() {
    let dir = Directory::new();
    let db = dir.open();

    // 1. Existing SUPERUSER role with the OIDC role name is replaced on replicated apply, matching
    //    sign-in on the leader.
    let su_role = "oidc_writer_aabbccddeeff";
    db.query(&format!("CREATE ROLE {su_role} SUPERUSER")).unwrap();
    assert!(
        db.oidc_role_values_if_oidc_scoped(su_role).unwrap().is_none(),
        "superuser role must never be stamped into an OIDC log envelope"
    );
    let su_vals = OidcRoleValues {
        role_name: su_role.into(),
        can_write: true,
        policy: Some(OidcPolicyValues {
            policy_name: "oidc_rls_aabbccddeeff".into(),
            filter_column: "tenant_id".into(),
            filter_value: "acme".into(),
        }),
    };
    db.store_oidc_pair_for_apply(&su_vals).unwrap();
    let after_su = db
        .list_roles()
        .unwrap()
        .into_iter()
        .find(|r| r.role_name == su_role)
        .expect("replaced superuser role must exist");
    assert!(!after_su.is_superuser, "replicated apply must replace SUPERUSER role");
    assert!(!after_su.can_admin, "replaced role must not be admin");
    assert!(after_su.can_write);
    assert!(
        db.list_policies()
            .unwrap()
            .iter()
            .any(|p| p.role_name == su_role && p.filter_value == "acme")
    );

    // 2. Existing ADMIN (can_admin) role is also replaced on replicated apply.
    let admin_role = "oidc_writer_112233445566";
    db.create_role(RoleDef {
        role_name: admin_role.into(),
        is_superuser: false,
        can_write: true,
        can_admin: true,
        allowed_tables: HashSet::from(["*".to_string()]),
        api_key: None,
        created_ns: now_unix_nanos(),
    })
    .unwrap();
    assert!(
        db.oidc_role_values_if_oidc_scoped(admin_role).unwrap().is_none(),
        "admin role must never be stamped into an OIDC log envelope"
    );
    let admin_vals = OidcRoleValues {
        role_name: admin_role.into(),
        can_write: false,
        policy: Some(OidcPolicyValues {
            policy_name: "oidc_rls_112233445566".into(),
            filter_column: "tenant_id".into(),
            filter_value: "beta".into(),
        }),
    };
    db.store_oidc_pair_for_apply(&admin_vals).unwrap();
    let after_admin = db
        .list_roles()
        .unwrap()
        .into_iter()
        .find(|r| r.role_name == admin_role)
        .expect("replaced admin role must exist");
    assert!(!after_admin.is_superuser);
    assert!(!after_admin.can_admin, "replicated apply must replace ADMIN role");
    assert!(!after_admin.can_write);

    // 3. An existing non-superuser, non-admin OIDC role with revoked grants is still preserved.
    db.query(&format!("REVOKE ALL ON * FROM {su_role}")).unwrap();
    db.store_oidc_pair_for_apply(&su_vals).unwrap();
    let preserved = db
        .list_roles()
        .unwrap()
        .into_iter()
        .find(|r| r.role_name == su_role)
        .unwrap();
    assert!(
        !preserved.can_write && preserved.allowed_tables.is_empty(),
        "existing non-admin, non-superuser role must keep its revoked grants on replicated apply"
    );
}
