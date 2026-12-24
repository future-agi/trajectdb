use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::security::enterprise::{base64url_encode, sign_jwt_hs256};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::server::{QueryLane, classify_query_lane};
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "tdb_tenant_fair_{tag}_{}_{}",
        std::process::id(),
        trajectdb::model::ids::SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn http_status(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> u16 {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).unwrap();
    if !body.is_empty() {
        stream.write_all(body).unwrap();
    }
    stream.flush().unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let head = String::from_utf8_lossy(&raw);
    head.lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

fn mint_tenant_jwt(
    iss: &str,
    aud: &str,
    secret: &[u8],
    sub: &str,
    tenant: &str,
) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut c = BTreeMap::new();
    c.insert("iss".into(), JsonValue::String(iss.into()));
    c.insert("aud".into(), JsonValue::String(aud.into()));
    c.insert("sub".into(), JsonValue::String(sub.into()));
    c.insert("role".into(), JsonValue::String("analyst".into()));
    c.insert("tenant_id".into(), JsonValue::String(tenant.into()));
    c.insert("exp".into(), JsonValue::Int(now + 3600));
    c.insert("iat".into(), JsonValue::Int(now));
    sign_jwt_hs256(None, &c, secret)
}

#[test]
fn plain_like_and_large_group_by_route_to_heavy_lane() {
    // Positive controls: simple point/filter queries remain fast.
    for fast_sql in [
        "SELECT count() FROM spans WHERE project_id = 'p1'",
        "SELECT * FROM spans WHERE trace_id = '00000000000000000000000000000001' LIMIT 10",
        "SELECT * FROM spans WHERE name = 'LIKE' -- GROUP BY",
    ] {
        assert_eq!(
            classify_query_lane(fast_sql),
            QueryLane::Fast,
            "expected fast lane: {fast_sql}"
        );
    }

    // Plain LIKE scans and unfiltered / multi-key GROUP BY scans must route to Heavy.
    for heavy_sql in [
        "SELECT * FROM spans WHERE output_text LIKE '%timeout%' LIMIT 10",
        "SELECT * FROM spans WHERE output_text NOT LIKE '%ok%'",
        "SELECT trace_id, model, count(), sum(cost_usd) FROM spans GROUP BY trace_id, model",
        "SELECT model, user_id, count() FROM spans GROUP BY model, user_id ORDER BY count() DESC",
    ] {
        assert_eq!(
            classify_query_lane(heavy_sql),
            QueryLane::Heavy,
            "expected heavy lane: {heavy_sql}"
        );
    }
}

#[test]
fn rate_limiter_shares_bucket_across_credentials_within_same_tenant() {
    let dir = make_temp_dir("tenant_rl");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["rl-admin-key".into()];
    let db = TrajectDb::open(db_cfg).unwrap();

    // Two distinct roles + API keys both scoped to `tenant_alpha`, plus one role scoped to `tenant_beta`.
    for (role, key, tenant) in [
        ("alpha_agent_1", "alpha-key-1", "tenant_alpha"),
        ("alpha_agent_2", "alpha-key-2", "tenant_alpha"),
        ("beta_agent_1", "beta-key-1", "tenant_beta"),
    ] {
        db.create_role(RoleDef {
            role_name: role.into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".into()]),
            api_key: Some(key.into()),
            created_ns: 1,
        })
        .unwrap();
        db.create_policy(RlsPolicy {
            policy_name: format!("pol_{role}"),
            table_name: "spans".into(),
            role_name: role.into(),
            filter_column: "project_id".into(),
            filter_value: tenant.into(),
            created_ns: 1,
        })
        .unwrap();
    }

    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.rate_limit_rps = Some(1); // burst = 4
    let http = spawn_server_with_config(db, hcfg).unwrap();
    let addr = http.addr.clone();

    // Exhaust tenant_alpha's burst via alpha-key-1.
    for i in 0..4 {
        let st = http_status(
            &addr,
            "POST",
            "/api/v1/query",
            &[
                ("X-API-Key", "alpha-key-1"),
                ("Content-Type", "application/json"),
            ],
            br#"{"query":"SELECT 1"}"#,
        );
        assert_ne!(st, 429, "alpha-key-1 burst req {i}");
    }
    // Second distinct API key for the SAME tenant must share the tenant bucket and be limited!
    let st_same_tenant = http_status(
        &addr,
        "POST",
        "/api/v1/query",
        &[
            ("X-API-Key", "alpha-key-2"),
            ("Content-Type", "application/json"),
        ],
        br#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(
        st_same_tenant, 429,
        "second API key in the same tenant must share the tenant rate-limit bucket"
    );

    // Positive control: a different tenant (tenant_beta) is unaffected.
    let st_other_tenant = http_status(
        &addr,
        "POST",
        "/api/v1/query",
        &[
            ("X-API-Key", "beta-key-1"),
            ("Content-Type", "application/json"),
        ],
        br#"{"query":"SELECT 1"}"#,
    );
    assert_ne!(
        st_other_tenant, 429,
        "isolated tenant_beta must not be rate-limited by tenant_alpha"
    );

    // OIDC: two distinct subjects in the same tenant_id share one tenant bucket.
    let hs_secret = "tenant-fair-hs256-secret-32-byte!";
    let oidc_payload = format!(
        r#"{{
            "issuer": "https://issuer.tenant-fair.local",
            "audience": "trajectdb",
            "clock_skew_secs": 30,
            "allowed_algs": ["HS256"],
            "hs256_secret": "{hs_secret}",
            "role_claim": "role",
            "tenant_claim": "tenant_id",
            "tenant_rls_column": "project_id",
            "jwks": {{"keys": [{{"kty": "oct", "k": "{}"}}]}}
        }}"#,
        base64url_encode(hs_secret.as_bytes())
    );
    assert_eq!(
        http_status(
            &addr,
            "POST",
            "/api/v1/security/oidc",
            &[
                ("X-API-Key", "rl-admin-key"),
                ("Content-Type", "application/json"),
            ],
            oidc_payload.as_bytes(),
        ),
        200
    );
    let jwt_s1 = mint_tenant_jwt(
        "https://issuer.tenant-fair.local",
        "trajectdb",
        hs_secret.as_bytes(),
        "agent-1",
        "org_shared",
    );
    let jwt_s2 = mint_tenant_jwt(
        "https://issuer.tenant-fair.local",
        "trajectdb",
        hs_secret.as_bytes(),
        "agent-2",
        "org_shared",
    );
    let jwt_other = mint_tenant_jwt(
        "https://issuer.tenant-fair.local",
        "trajectdb",
        hs_secret.as_bytes(),
        "agent-3",
        "org_isolated",
    );
    for _ in 0..4 {
        assert_ne!(
            http_status(
                &addr,
                "POST",
                "/",
                &[("Authorization", &format!("Bearer {jwt_s1}"))],
                b"SELECT 1",
            ),
            429
        );
    }
    assert_eq!(
        http_status(
            &addr,
            "POST",
            "/",
            &[("Authorization", &format!("Bearer {jwt_s2}"))],
            b"SELECT 1",
        ),
        429,
        "two OIDC subjects in the same tenant must share one rate-limit bucket"
    );
    assert_ne!(
        http_status(
            &addr,
            "POST",
            "/",
            &[("Authorization", &format!("Bearer {jwt_other}"))],
            b"SELECT 1",
        ),
        429,
        "different OIDC tenant must remain unaffected"
    );
}

#[test]
fn two_level_fair_governor_is_work_conserving_and_protects_victim_tenant_and_runs() {
    use std::sync::Arc;
    use std::thread;
    use trajectdb::server::{
        QueryConcurrencyGovernor, QueryCostHint, QueryTenantGuard, WaitClass,
        classify_query_lane_with_cost, set_thread_wait_class,
    };

    // 1. Evidence-based scan cost promotes large scans even without heavy keywords.
    assert_eq!(
        classify_query_lane_with_cost(
            "SELECT trace_id FROM spans",
            Some(QueryCostHint {
                estimated_rows: 1_000,
                estimated_bytes: 64 * 1024,
            }),
        ),
        QueryLane::Fast
    );
    assert_eq!(
        classify_query_lane_with_cost(
            "SELECT trace_id FROM spans",
            Some(QueryCostHint {
                estimated_rows: 250_000,
                estimated_bytes: 64 * 1024 * 1024,
            }),
        ),
        QueryLane::Heavy
    );

    // 2. Work-conserving: a single tenant alone can use 100% of max_heavy (4/4).
    let gov = Arc::new(QueryConcurrencyGovernor::with_lanes(12, 4));
    {
        let _tg = QueryTenantGuard::enter("solo_tenant", Some("run_1".into()));
        let p1 = gov.try_acquire_lane(QueryLane::Heavy).expect("1/4");
        let p2 = gov.try_acquire_lane(QueryLane::Heavy).expect("2/4");
        let p3 = gov.try_acquire_lane(QueryLane::Heavy).expect("3/4");
        let p4 = gov.try_acquire_lane(QueryLane::Heavy).expect("4/4");
        assert!(gov.try_acquire_lane(QueryLane::Heavy).is_none());
        assert_eq!(gov.snapshot().active_tenants, 1);
        drop((p1, p2, p3, p4));
    }

    // 3. Noisy-neighbor fairness: aggressor holds all 2 heavy slots AND queues 4 extra heavy
    //    waiters (PerConnection). A newly arriving victim tenant MUST jump ahead of ALL 4
    //    aggressor waiters and get the VERY FIRST freed heavy slot!
    let gov2 = Arc::new(QueryConcurrencyGovernor::with_lanes(8, 2));
    let _agg_guard = QueryTenantGuard::enter("tenant_aggressor", Some("agg_run".into()));
    let h1 = gov2.try_acquire_lane(QueryLane::Heavy).expect("agg slot 1");
    let h2 = gov2.try_acquire_lane(QueryLane::Heavy).expect("agg slot 2");
    drop(_agg_guard);

    let admission_order = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let mut agg_handles = Vec::new();
    for i in 0..4usize {
        let g = Arc::clone(&gov2);
        let ord = Arc::clone(&admission_order);
        agg_handles.push(thread::spawn(move || {
            set_thread_wait_class(WaitClass::PerConnection);
            let _tg = QueryTenantGuard::enter("tenant_aggressor", Some("agg_run".into()));
            let p = g
                .acquire_lane_timeout(QueryLane::Heavy, Duration::from_secs(5))
                .expect("agg waiter eventually admitted");
            ord.lock().unwrap().push(format!("agg_{i}"));
            thread::sleep(Duration::from_millis(15));
            drop(p);
        }));
    }
    // Wait until all 4 aggressor waiters are queued.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while gov2.heavy_waiting() < 4 && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(gov2.heavy_waiting(), 4);

    // Now spawn victim tenant AFTER the 4 aggressor waiters.
    let g_v = Arc::clone(&gov2);
    let ord_v = Arc::clone(&admission_order);
    let victim_handle = thread::spawn(move || {
        set_thread_wait_class(WaitClass::PerConnection);
        let _tg = QueryTenantGuard::enter("tenant_victim", Some("victim_run".into()));
        let p = g_v
            .acquire_lane_timeout(QueryLane::Heavy, Duration::from_secs(5))
            .expect("victim waiter must be admitted");
        ord_v.lock().unwrap().push("victim".into());
        thread::sleep(Duration::from_millis(10));
        drop(p);
    });
    while gov2.heavy_waiting() < 5 && std::time::Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(gov2.heavy_waiting(), 5);

    // Release 1 aggressor slot -> victim MUST be first in admission_order!
    drop(h1);
    victim_handle.join().unwrap();
    drop(h2);
    for h in agg_handles {
        h.join().unwrap();
    }
    let order = admission_order.lock().unwrap().clone();
    assert_eq!(
        order.first().map(String::as_str),
        Some("victim"),
        "victim tenant must be admitted ahead of queued aggressor waiters; order={order:?}"
    );

    // 4. Second level fairness: within ONE tenant, a fresh run (`run_b`) gets prioritized ahead
    //    of queued waiters from an already-active run (`run_a`).
    let gov3 = Arc::new(QueryConcurrencyGovernor::with_lanes(8, 1));
    let _ra_guard = QueryTenantGuard::enter("tenant_same", Some("run_a".into()));
    let r1 = gov3.try_acquire_lane(QueryLane::Heavy).expect("run_a slot");
    drop(_ra_guard);
    let run_order = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
    let mut ra_waiters = Vec::new();
    for _ in 0..2 {
        let g = Arc::clone(&gov3);
        let ord = Arc::clone(&run_order);
        ra_waiters.push(thread::spawn(move || {
            set_thread_wait_class(WaitClass::PerConnection);
            let _tg = QueryTenantGuard::enter("tenant_same", Some("run_a".into()));
            let p = g
                .acquire_lane_timeout(QueryLane::Heavy, Duration::from_secs(5))
                .expect("run_a waiter");
            ord.lock().unwrap().push("run_a".into());
            thread::sleep(Duration::from_millis(10));
            drop(p);
        }));
    }
    while gov3.heavy_waiting() < 2 {
        thread::sleep(Duration::from_millis(5));
    }
    let g_rb = Arc::clone(&gov3);
    let ord_rb = Arc::clone(&run_order);
    let rb_handle = thread::spawn(move || {
        set_thread_wait_class(WaitClass::PerConnection);
        let _tg = QueryTenantGuard::enter("tenant_same", Some("run_b".into()));
        let p = g_rb
            .acquire_lane_timeout(QueryLane::Heavy, Duration::from_secs(5))
            .expect("run_b waiter");
        ord_rb.lock().unwrap().push("run_b".into());
        drop(p);
    });
    while gov3.heavy_waiting() < 3 {
        thread::sleep(Duration::from_millis(5));
    }
    drop(r1);
    rb_handle.join().unwrap();
    for h in ra_waiters {
        h.join().unwrap();
    }
    let rorder = run_order.lock().unwrap().clone();
    assert_eq!(
        rorder.first().map(String::as_str),
        Some("run_b"),
        "idle agent run_b of same tenant must be admitted ahead of busy run_a waiters; order={rorder:?}"
    );

    // 5. Verify Prometheus metrics export active_tenants & tenant_fairness_rejected_total.
    let prom = gov2.prometheus_metrics();
    assert!(prom.contains("trajectdb_query_governor_active_tenants"));
    assert!(prom.contains("trajectdb_query_governor_tenant_fairness_rejected_total"));
}

