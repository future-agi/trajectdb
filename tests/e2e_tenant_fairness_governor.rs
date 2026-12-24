use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::json::JsonValue;
use trajectdb::security::enterprise::{base64url_encode, sign_jwt_hs256};
use trajectdb::security::{RlsPolicy, RoleDef};
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::server::{
    MAX_TRACKED_RUN_SERVICE_ENTRIES, MAX_TRACKED_TENANT_SERVICE_ENTRIES,
    QueryConcurrencyGovernor, QueryCostHint, QueryLane, QueryTenantGuard, WaitClass,
    classify_query_lane, classify_query_lane_with_cost, global_query_governor,
    set_thread_wait_class,
};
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

fn http_request(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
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
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let body_text = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b.to_string())
        .unwrap_or_default();
    (status, body_text)
}

fn http_status(
    addr: &str,
    method: &str,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> u16 {
    http_request(addr, method, path, headers, body).0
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

fn create_tenant_role(db: &TrajectDb, role: &str, api_key: &str, tenant: &str) {
    db.create_role(RoleDef {
        role_name: role.into(),
        is_superuser: false,
        can_write: false,
        can_admin: false,
        allowed_tables: HashSet::from(["spans".into()]),
        api_key: Some(api_key.into()),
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

#[test]
fn dashboard_queries_stay_fast_while_unbounded_scans_route_to_heavy() {
    // Ordinary dashboard queries (filtered GROUP BY, single-key GROUP BY, bounded GROUP BY,
    // prefix LIKE, filtered/limited LIKE, literals/comments) must stay on the Fast lane.
    for fast_sql in [
        "SELECT count() FROM spans WHERE project_id = 'p1'",
        "SELECT * FROM spans WHERE trace_id = '00000000000000000000000000000001' LIMIT 10",
        "SELECT * FROM spans WHERE name = 'LIKE' -- GROUP BY",
        "SELECT model, count(), avg(latency_ms) FROM spans WHERE project_id = 'p1' GROUP BY model",
        "SELECT model, status, count() FROM spans WHERE project_id = 'p1' GROUP BY model, status",
        "SELECT model, count() FROM spans GROUP BY model",
        "SELECT model, user_id, count() FROM spans GROUP BY model, user_id ORDER BY count() DESC LIMIT 50",
        "SELECT * FROM spans WHERE name LIKE 'agent.%'",
        "SELECT * FROM spans WHERE project_id = 'p1' AND output_text LIKE '%timeout%' LIMIT 50",
        "SELECT * FROM spans WHERE output_text LIKE '%timeout%' LIMIT 100",
    ] {
        assert_eq!(
            classify_query_lane(fast_sql),
            QueryLane::Fast,
            "expected fast lane: {fast_sql}"
        );
    }

    // Genuinely unbounded full-table leading-wildcard / NOT LIKE scans and unfiltered multi-key
    // or HAVING GROUP BY scans route to Heavy.
    for heavy_sql in [
        "SELECT * FROM spans WHERE output_text LIKE '%timeout%'",
        "SELECT * FROM spans WHERE output_text NOT LIKE '%ok%'",
        "SELECT * FROM spans WHERE output_text ILIKE '%delta%' LIMIT 10",
        "SELECT trace_id, model, count(), sum(cost_usd) FROM spans GROUP BY trace_id, model",
        "SELECT model, user_id, count() FROM spans GROUP BY model, user_id ORDER BY count() DESC",
        "SELECT model, count() FROM spans GROUP BY model HAVING count() > 5",
    ] {
        assert_eq!(
            classify_query_lane(heavy_sql),
            QueryLane::Heavy,
            "expected heavy lane: {heavy_sql}"
        );
    }
}

#[test]
fn single_user_dashboard_succeeds_without_spurious_503_under_saturated_heavy_lane() {
    let _gov_guard = super::e2e_tra216_http_keepalive_governor_fairness::GOV_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let dir = make_temp_dir("single_user_dash");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["dash-admin-key".into()];
    let db = TrajectDb::open(db_cfg).unwrap();
    create_tenant_role(&db, "solo_dash_role", "solo-dash-key", "proj_solo");

    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.workers = 16;
    let http = spawn_server_with_config(db, hcfg).unwrap();
    let addr = http.addr.clone();

    // Saturate every heavy-lane slot externally to prove ordinary dashboard GROUP BY, LIKE, and
    // REST vector search queries do not contend on the 4-slot heavy lane or return spurious 503s.
    let gov = global_query_governor();
    let mut held_heavy = Vec::new();
    while let Some(p) = gov.try_acquire_lane(QueryLane::Heavy) {
        held_heavy.push(p);
    }
    assert!(
        gov.try_acquire_lane(QueryLane::Heavy).is_none(),
        "heavy lane must be fully saturated"
    );

    let requests: Vec<(&str, &str, Vec<u8>)> = vec![
        (
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT model, count() FROM spans WHERE project_id = 'proj_solo' GROUP BY model"}"#.to_vec(),
        ),
        (
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT model, status, count() FROM spans WHERE project_id = 'proj_solo' GROUP BY model, status"}"#.to_vec(),
        ),
        (
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT model, count() FROM spans GROUP BY model"}"#.to_vec(),
        ),
        (
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT * FROM spans WHERE project_id = 'proj_solo' AND name LIKE 'agent.%' LIMIT 50"}"#.to_vec(),
        ),
        (
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT * FROM spans WHERE project_id = 'proj_solo' AND name LIKE '%tool%' LIMIT 25"}"#.to_vec(),
        ),
        (
            "POST",
            "/",
            b"SELECT model, count() FROM spans WHERE project_id = 'proj_solo' GROUP BY model".to_vec(),
        ),
        (
            "POST",
            "/",
            b"SELECT * FROM spans WHERE name LIKE 'http.%' LIMIT 20".to_vec(),
        ),
        (
            "POST",
            "/api/v1/vectors/search",
            br#"{"vector":[0.1,0.2,0.3,0.4],"k":10,"tenant_id":"proj_solo"}"#.to_vec(),
        ),
        (
            "POST",
            "/api/v1/vectors/search",
            br#"{"vector":[0.4,0.3,0.2,0.1],"k":20,"tenant_id":"proj_solo"}"#.to_vec(),
        ),
        (
            "POST",
            "/api/v1/query",
            br#"{"query":"SELECT model, status, count() FROM spans GROUP BY model, status LIMIT 50"}"#.to_vec(),
        ),
    ];

    let barrier = Arc::new(Barrier::new(requests.len()));
    let mut handles = Vec::with_capacity(requests.len());
    for (idx, (method, path, body)) in requests.into_iter().enumerate() {
        let addr_c = addr.clone();
        let b = Arc::clone(&barrier);
        handles.push(thread::spawn(move || {
            b.wait();
            let (st, resp_body) = http_request(
                &addr_c,
                method,
                path,
                &[
                    ("X-API-Key", "solo-dash-key"),
                    ("Content-Type", "application/json"),
                ],
                &body,
            );
            (idx, path, st, resp_body)
        }));
    }

    for h in handles {
        let (idx, path, st, resp_body) = h.join().unwrap();
        assert_ne!(
            st, 503,
            "dashboard request {idx} ({path}) got spurious 503: {resp_body}"
        );
        assert_eq!(
            st, 200,
            "dashboard request {idx} ({path}) expected 200, got {st}: {resp_body}"
        );
    }

    drop(held_heavy);
    http.stop();
}

#[test]
fn clickhouse_http_and_mcp_carry_tenant_attribution_in_fair_scheduler() {
    let _gov_guard = super::e2e_tra216_http_keepalive_governor_fairness::GOV_TEST_LOCK
        .lock()
        .unwrap_or_else(|p| p.into_inner());
    let dir = make_temp_dir("ch_mcp_attr");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec!["attr-admin-key".into()];
    let db = TrajectDb::open(db_cfg).unwrap();
    create_tenant_role(&db, "alpha_ch_mcp", "alpha-ch-mcp-key", "tenant_alpha_attr");
    create_tenant_role(&db, "beta_rest", "beta-rest-key", "tenant_beta_attr");

    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.workers = 4; // half pool = 2; tenant_alpha holding all heavy slots hits fairness cap
    let http = spawn_server_with_config(db, hcfg).unwrap();
    let addr = http.addr.clone();

    let gov = global_query_governor();
    let mut alpha_heavy = Vec::new();
    {
        // Canonical RLS tenant label produced by `AuthenticatedPrincipal::tenant_label()`.
        let _tg = QueryTenantGuard::enter("rls:project_id=tenant_alpha_attr", None);
        while let Some(p) = gov.try_acquire_lane(QueryLane::Heavy) {
            alpha_heavy.push(p);
        }
    }
    assert!(
        alpha_heavy.len() >= 2,
        "need at least 2 heavy slots for attribution test"
    );
    let beta_fast = {
        let _tg = QueryTenantGuard::enter("rls:project_id=tenant_beta_attr", None);
        gov.try_acquire_lane(QueryLane::Fast)
            .expect("beta fast permit")
    };

    // 1. ClickHouse HTTP POST `/` for saturated tenant_alpha must be attributed to
    //    `tenant_alpha_attr` and rejected immediately by per-tenant fairness burst protection.
    let before_ch_post = gov.snapshot().tenant_fairness_rejected_total;
    let (st_ch_post, body_ch_post) = http_request(
        &addr,
        "POST",
        "/",
        &[("X-API-Key", "alpha-ch-mcp-key")],
        b"SELECT count() FROM spans WHERE name ILIKE '%probe%'",
    );
    assert_eq!(st_ch_post, 503, "ClickHouse HTTP POST body: {body_ch_post}");
    assert_eq!(
        gov.snapshot().tenant_fairness_rejected_total,
        before_ch_post + 1,
        "ClickHouse HTTP POST must carry authenticated tenant attribution into the governor"
    );

    // 2. ClickHouse HTTP GET `/?query=...` (using ClickHouse-native auth header) must also carry
    //    authenticated tenant attribution.
    let before_ch_get = gov.snapshot().tenant_fairness_rejected_total;
    let (st_ch_get, body_ch_get) = http_request(
        &addr,
        "GET",
        "/?query=SELECT%20count()%20FROM%20spans%20WHERE%20name%20ILIKE%20%27%25probe%25%27",
        &[("X-ClickHouse-Key", "alpha-ch-mcp-key")],
        b"",
    );
    assert_eq!(st_ch_get, 503, "ClickHouse HTTP GET body: {body_ch_get}");
    assert_eq!(
        gov.snapshot().tenant_fairness_rejected_total,
        before_ch_get + 1,
        "ClickHouse HTTP GET must carry authenticated tenant attribution into the governor"
    );

    // 3. MCP `POST /mcp` (`trajectdb_query_sql`) for saturated tenant_alpha must also carry
    //    authenticated tenant attribution in the fair scheduler.
    let before_mcp = gov.snapshot().tenant_fairness_rejected_total;
    let mcp_body = br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"trajectdb_query_sql","arguments":{"query":"SELECT count() FROM spans WHERE name ILIKE '%probe%'"}}}"#;
    let (st_mcp, body_mcp) = http_request(
        &addr,
        "POST",
        "/mcp",
        &[
            ("X-API-Key", "alpha-ch-mcp-key"),
            ("Content-Type", "application/json"),
        ],
        mcp_body,
    );
    assert_eq!(st_mcp, 200, "MCP JSON-RPC envelope status: {body_mcp}");
    assert!(
        body_mcp.contains("too many simultaneous queries"),
        "expected MCP governor fairness rejection, got: {body_mcp}"
    );
    assert_eq!(
        gov.snapshot().tenant_fairness_rejected_total,
        before_mcp + 1,
        "MCP tool execution must carry authenticated tenant attribution into the governor"
    );

    // 4. Meanwhile, tenant_beta over REST is below its fair share (1 active < half pool = 2),
    //    so it queues cleanly without fairness rejection and completes as soon as one slot opens.
    let before_beta = gov.snapshot().tenant_fairness_rejected_total;
    let addr_beta = addr.clone();
    let beta_handle = thread::spawn(move || {
        http_request(
            &addr_beta,
            "POST",
            "/api/v1/query",
            &[
                ("X-API-Key", "beta-rest-key"),
                ("Content-Type", "application/json"),
            ],
            br#"{"query":"SELECT count() FROM spans WHERE name ILIKE '%probe%'"}"#,
        )
    });
    let wait_dl = Instant::now() + Duration::from_secs(5);
    while gov.heavy_waiting() < 1 && Instant::now() < wait_dl {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        gov.heavy_waiting(),
        1,
        "tenant_beta REST heavy query must queue rather than being rejected"
    );
    assert_eq!(
        gov.snapshot().tenant_fairness_rejected_total,
        before_beta,
        "tenant_beta must not increment tenant_fairness_rejected_total"
    );

    // Release one heavy slot -> tenant_beta completes immediately with HTTP 200.
    alpha_heavy.pop();
    let (st_beta, body_beta) = beta_handle.join().unwrap();
    assert_eq!(st_beta, 200, "tenant_beta REST body: {body_beta}");

    drop(beta_fast);
    drop(alpha_heavy);
    http.stop();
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
        create_tenant_role(&db, role, key, tenant);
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
    // Second distinct API key for the SAME tenant must share the tenant bucket and be limited.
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
    http.stop();
}

#[test]
fn two_level_fair_governor_is_work_conserving_and_protects_victim_tenant_and_runs() {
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
    //    waiters (PerConnection). A newly arriving victim tenant must jump ahead of all 4
    //    aggressor waiters and get the very first freed heavy slot.
    let gov2 = Arc::new(QueryConcurrencyGovernor::with_lanes(8, 2));
    let _agg_guard = QueryTenantGuard::enter("tenant_aggressor", Some("agg_run".into()));
    let h1 = gov2.try_acquire_lane(QueryLane::Heavy).expect("agg slot 1");
    let h2 = gov2.try_acquire_lane(QueryLane::Heavy).expect("agg slot 2");
    drop(_agg_guard);

    let admission_order = Arc::new(Mutex::new(Vec::<String>::new()));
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
    let deadline = Instant::now() + Duration::from_secs(5);
    while gov2.heavy_waiting() < 4 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(gov2.heavy_waiting(), 4);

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
    while gov2.heavy_waiting() < 5 && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(gov2.heavy_waiting(), 5);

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

    // 4. Second-level fairness: within one tenant, a fresh run (`run_b`) gets prioritized ahead
    //    of queued waiters from an already-active run (`run_a`).
    let gov3 = Arc::new(QueryConcurrencyGovernor::with_lanes(8, 1));
    let _ra_guard = QueryTenantGuard::enter("tenant_same", Some("run_a".into()));
    let r1 = gov3.try_acquire_lane(QueryLane::Heavy).expect("run_a slot");
    drop(_ra_guard);
    let run_order = Arc::new(Mutex::new(Vec::<String>::new()));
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
    thread::sleep(Duration::from_millis(5));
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

#[test]
fn high_history_tenant_does_not_starve_and_tracking_tables_stay_bounded() {
    // 1. High-history tenant accrues real service debit (~300 ms), then queues on a single heavy
    //    slot while fresh tenants arrive continuously. Aging ensures it completes promptly.
    let gov = Arc::new(QueryConcurrencyGovernor::with_lanes(8, 1));
    {
        let _tg = QueryTenantGuard::enter("tenant_long_history", Some("hist_run".into()));
        let p = gov.try_acquire_lane(QueryLane::Heavy).expect("history seed");
        thread::sleep(Duration::from_millis(300));
        drop(p);
    }

    let _init_fresh = QueryTenantGuard::enter("fresh_initial", None);
    let initial_slot = gov.try_acquire_lane(QueryLane::Heavy).expect("slot");
    drop(_init_fresh);

    let vet_done = Arc::new(AtomicBool::new(false));
    let g_vet = Arc::clone(&gov);
    let vet_done_c = Arc::clone(&vet_done);
    let vet_handle = thread::spawn(move || {
        set_thread_wait_class(WaitClass::PerConnection);
        let _tg = QueryTenantGuard::enter("tenant_long_history", Some("hist_run".into()));
        let t0 = Instant::now();
        let p = g_vet
            .acquire_lane_timeout(QueryLane::Heavy, Duration::from_secs(3))
            .expect("high-history tenant must not starve to timeout");
        let waited = t0.elapsed();
        vet_done_c.store(true, Ordering::Release);
        drop(p);
        waited
    });

    let dl = Instant::now() + Duration::from_secs(5);
    while gov.heavy_waiting() < 1 && Instant::now() < dl {
        thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(gov.heavy_waiting(), 1);

    let g_fresh = Arc::clone(&gov);
    let vet_done_f = Arc::clone(&vet_done);
    let fresh_stream = thread::spawn(move || {
        set_thread_wait_class(WaitClass::PerConnection);
        let mut n = 0usize;
        while !vet_done_f.load(Ordering::Acquire) && n < 50 {
            let _tg = QueryTenantGuard::enter(format!("fresh_tenant_{n}"), None);
            if let Some(p) =
                g_fresh.acquire_lane_timeout(QueryLane::Heavy, Duration::from_millis(150))
            {
                thread::sleep(Duration::from_millis(30));
                drop(p);
            }
            n += 1;
        }
    });
    thread::sleep(Duration::from_millis(15));
    drop(initial_slot);

    let waited = vet_handle.join().unwrap();
    fresh_stream.join().unwrap();
    assert!(
        waited < Duration::from_secs(2),
        "high-history tenant took too long to make progress: {waited:?}"
    );

    // 2. Bounded tracking tables: 6,000 distinct tenants + 10,000 client-chosen run IDs cannot
    //    grow the governor's in-memory tracking maps beyond their hard caps.
    let gov_bound = QueryConcurrencyGovernor::with_lanes(16, 4);
    for i in 0..10_000usize {
        let tenant = format!("tenant_{}", i % 6_000);
        let run = format!("client-chosen-run-{i}-{}", "z".repeat(256));
        let _tg = QueryTenantGuard::enter(tenant, Some(run));
        let p = gov_bound.try_acquire_lane(QueryLane::Fast).expect("permit");
        drop(p);
    }
    assert!(
        gov_bound.tracked_tenant_entries() <= MAX_TRACKED_TENANT_SERVICE_ENTRIES,
        "tenant table exceeded cap: {}",
        gov_bound.tracked_tenant_entries()
    );
    assert!(
        gov_bound.tracked_run_entries() <= MAX_TRACKED_RUN_SERVICE_ENTRIES,
        "run table exceeded cap: {}",
        gov_bound.tracked_run_entries()
    );
}
