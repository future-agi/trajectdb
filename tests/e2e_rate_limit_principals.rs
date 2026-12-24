//! Rate limiter must key on the same authenticated principal as authentication
//! (X-ClickHouse-Key, Basic, X-ClickHouse-User, ?password=, and OIDC (iss, sub)) while keeping
//! unverified credentials in the per-IP bucket.

use std::collections::BTreeMap;
use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use trajectdb::cluster::coordinator::spawn_coordinator;
use trajectdb::cluster::sharding::ConsistentHashRing;
use trajectdb::codec::json::JsonValue;
use trajectdb::security::RoleDef;
use trajectdb::security::enterprise::{base64url_encode, sign_jwt_hs256};
use trajectdb::server::http::{HttpServerConfig, spawn_server_with_config};
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_temp_dir(tag: &str) -> TempDirGuard {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_tra222_{}_{}",
        tag,
        trajectdb::model::ids::SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    TempDirGuard(dir)
}

fn b64_std(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(n >> 18) & 63] as char);
        out.push(TABLE[(n >> 12) & 63] as char);
        out.push(if chunk.len() > 1 { TABLE[(n >> 6) & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { TABLE[n & 63] as char } else { '=' });
    }
    out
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

fn mint_hs256(iss: &str, aud: &str, secret: &[u8], sub: &str, exp_offset: i64) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let mut c = BTreeMap::new();
    c.insert("iss".into(), JsonValue::String(iss.into()));
    c.insert("aud".into(), JsonValue::String(aud.into()));
    c.insert("sub".into(), JsonValue::String(sub.into()));
    c.insert("role".into(), JsonValue::String("analyst".into()));
    c.insert("tenant_id".into(), JsonValue::String(sub.into()));
    c.insert("exp".into(), JsonValue::Int(now + 3600 + exp_offset));
    c.insert("iat".into(), JsonValue::Int(now));
    sign_jwt_hs256(None, &c, secret)
}

#[test]
fn test_rate_limiter_keys_all_auth_forms_and_oidc() {
    let dir = make_temp_dir("single");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec![
        "key-admin".into(),
        "key-a-1".into(),
        "key-b-1".into(),
        "key-b-2".into(),
        "key-b-3".into(),
        "key-b-4".into(),
        "key-b-5".into(),
        "key-rot".into(),
        "key-pos-a".into(),
        "key-pos-b".into(),
    ];
    let db = TrajectDb::open(db_cfg).unwrap();
    // Two non-superuser role keys that are NOT static api_keys, so they key the
    // limiter through the persisted role-key branch.
    for (role, key) in [("team_a", "role-key-a"), ("team_b", "role-key-b")] {
        db.create_role(RoleDef {
            role_name: role.into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::from(["spans".to_string()]),
            api_key: Some(key.into()),
            created_ns: 1,
        })
        .unwrap();
    }

    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.rate_limit_rps = Some(1); // burst = 4
    let http = spawn_server_with_config(db, hcfg).unwrap();
    let addr = http.addr.clone();

    // Configure OIDC for checks 2 & 3
    let hs_secret = "tra222-hs256-secret-32-bytes-ok!";
    let oidc_payload = format!(
        r#"{{
            "issuer": "https://issuer.tra222.local",
            "audience": "trajectdb",
            "clock_skew_secs": 30,
            "allowed_algs": ["HS256"],
            "hs256_secret": "{hs_secret}",
            "role_claim": "role",
            "tenant_claim": "tenant_id",
            "tenant_rls_column": "user_id",
            "jwks": {{"keys": [{{"kty": "oct", "k": "{}"}}]}}
        }}"#,
        base64url_encode(hs_secret.as_bytes())
    );
    assert_eq!(
        http_status(
            &addr,
            "POST",
            "/api/v1/security/oidc",
            &[("X-API-Key", "key-admin"), ("Content-Type", "application/json")],
            oidc_payload.as_bytes(),
        ),
        200
    );

    // 1. Exhaust key-a-1 via X-ClickHouse-Key (burst 4 -> 5th is 429)
    for i in 0..4 {
        let st = http_status(&addr, "POST", "/", &[("X-ClickHouse-Key", "key-a-1")], b"SELECT 1");
        assert_ne!(st, 429, "burst req {i}");
    }
    assert_eq!(
        http_status(&addr, "POST", "/", &[("X-ClickHouse-Key", "key-a-1")], b"SELECT 1"),
        429
    );

    // Key B's first request must NOT be 429 across all credential forms
    assert_ne!(
        http_status(&addr, "POST", "/", &[("X-ClickHouse-Key", "key-b-1")], b"SELECT 1"),
        429
    );
    let basic_user_pass = format!("Basic {}", b64_std(b"default:key-b-2"));
    assert_ne!(
        http_status(&addr, "POST", "/", &[("Authorization", &basic_user_pass)], b"SELECT 1"),
        429
    );
    let basic_user_only = format!("Basic {}", b64_std(b"key-b-3:"));
    assert_ne!(
        http_status(&addr, "POST", "/", &[("Authorization", &basic_user_only)], b"SELECT 1"),
        429
    );
    assert_ne!(
        http_status(&addr, "POST", "/", &[("X-ClickHouse-User", "key-b-4")], b"SELECT 1"),
        429
    );
    assert_ne!(
        http_status(&addr, "POST", "/?password=key-b-5", &[], b"SELECT 1"),
        429
    );

    // Persisted role keys (not static api_keys) get their own buckets too. Every earlier
    // request used a verified static key, so the ip:<peer> bucket is still full here: if
    // role keys fell back to the IP bucket, role-key-a would drain it and role-key-b's
    // first request would be 429.
    for i in 0..4 {
        let st = http_status(&addr, "POST", "/", &[("X-ClickHouse-Key", "role-key-a")], b"SELECT 1");
        assert_ne!(st, 429, "role-key-a burst req {i}");
    }
    assert_eq!(
        http_status(&addr, "POST", "/", &[("X-ClickHouse-Key", "role-key-a")], b"SELECT 1"),
        429
    );
    assert_ne!(
        http_status(&addr, "POST", "/", &[("X-ClickHouse-Key", "role-key-b")], b"SELECT 1"),
        429
    );
    let basic_role_b = format!("Basic {}", b64_std(b"default:role-key-b"));
    assert_ne!(
        http_status(&addr, "POST", "/", &[("Authorization", &basic_role_b)], b"SELECT 1"),
        429
    );

    // 2. OIDC: two valid JWTs with different `sub`
    let jwt_alice_1 = mint_hs256("https://issuer.tra222.local", "trajectdb", hs_secret.as_bytes(), "alice", 0);
    let jwt_alice_2 = mint_hs256("https://issuer.tra222.local", "trajectdb", hs_secret.as_bytes(), "alice", 10);
    let jwt_bob = mint_hs256("https://issuer.tra222.local", "trajectdb", hs_secret.as_bytes(), "bob", 0);
    let auth_a1 = format!("Bearer {jwt_alice_1}");
    let auth_a2 = format!("Bearer {jwt_alice_2}");
    let auth_b = format!("Bearer {jwt_bob}");

    for _ in 0..4 {
        assert_ne!(
            http_status(&addr, "POST", "/", &[("Authorization", &auth_a1)], b"SELECT 1"),
            429
        );
    }
    // Same sub, different token string -> shares Alice's bucket -> 429!
    assert_eq!(
        http_status(&addr, "POST", "/", &[("Authorization", &auth_a2)], b"SELECT 1"),
        429
    );
    // Different sub (Bob) -> NOT 429
    assert_ne!(
        http_status(&addr, "POST", "/", &[("Authorization", &auth_b)], b"SELECT 1"),
        429
    );

    // 3. Same API key rotating between X-API-Key, X-ClickHouse-Key, and Basic shares one bucket
    let basic_rot = format!("Basic {}", b64_std(b"default:key-rot"));
    assert_ne!(http_status(&addr, "POST", "/", &[("X-API-Key", "key-rot")], b"SELECT 1"), 429);
    assert_ne!(http_status(&addr, "POST", "/", &[("X-ClickHouse-Key", "key-rot")], b"SELECT 1"), 429);
    assert_ne!(http_status(&addr, "POST", "/", &[("Authorization", &basic_rot)], b"SELECT 1"), 429);
    assert_ne!(http_status(&addr, "POST", "/", &[("X-API-Key", "key-rot")], b"SELECT 1"), 429);
    assert_eq!(http_status(&addr, "POST", "/", &[("X-ClickHouse-Key", "key-rot")], b"SELECT 1"), 429);

    // 4. Negative control: rotating invalid credentials share one ip:<peer> bucket (at most 4 non-429)
    let mut non_429 = 0usize;
    for i in 0..20 {
        let bad = format!("invalid-key-{i}");
        let bad_basic = format!("Basic {}", b64_std(format!("u:{bad}").as_bytes()));
        let bad_jwt = format!("Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ7aX0ifQ.bad{i}");
        let hdr = match i % 3 {
            0 => ("X-ClickHouse-Key", bad.as_str()),
            1 => ("Authorization", bad_basic.as_str()),
            _ => ("Authorization", bad_jwt.as_str()),
        };
        if http_status(&addr, "POST", "/", &[hdr], b"SELECT 1") != 429 {
            non_429 += 1;
        }
    }
    assert!(non_429 <= 4, "invalid credential rotation bypassed IP bucket: non_429={non_429}");

    // 5. Positive control: X-API-Key two-key isolation
    for _ in 0..4 {
        assert_ne!(http_status(&addr, "POST", "/", &[("X-API-Key", "key-pos-a")], b"SELECT 1"), 429);
    }
    assert_eq!(http_status(&addr, "POST", "/", &[("X-API-Key", "key-pos-a")], b"SELECT 1"), 429);
    assert_ne!(http_status(&addr, "POST", "/", &[("X-API-Key", "key-pos-b")], b"SELECT 1"), 429);
}

/// the handler treats `GET /?%71uery=...` as ClickHouse SQL and reads `?password=` for
/// it, so the rate limiter keys such a request on that principal, as for the plain `query=` form.
#[test]
fn test_rate_limiter_keys_password_for_encoded_query_name() {
    let dir = make_temp_dir("encoded_query");
    let mut db_cfg = DbConfig::new(&dir.0);
    db_cfg.api_keys = vec![
        "key-plain-a".into(),
        "key-plain-b".into(),
        "key-enc-a".into(),
        "key-enc-b".into(),
    ];
    let db = TrajectDb::open(db_cfg).unwrap();
    let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
    hcfg.rate_limit_rps = Some(1); // burst = 4
    let http = spawn_server_with_config(db, hcfg).unwrap();
    let addr = http.addr.clone();

    // The plain name first (control), then the encoded name, each with two keys of its own. If
    // the limiter missed the password, both keys would share the ip:<peer> bucket and the
    // second key's first request would be 429.
    for (name, key_a, key_b) in [
        ("query", "key-plain-a", "key-plain-b"),
        ("%71uery", "key-enc-a", "key-enc-b"),
    ] {
        let path = |key: &str| format!("/?{name}=SELECT%201&password={key}");
        for i in 0..4 {
            let st = http_status(&addr, "GET", &path(key_a), &[], b"");
            assert_ne!(st, 429, "{name} burst req {i}");
        }
        assert_eq!(
            http_status(&addr, "GET", &path(key_a), &[], b""),
            429,
            "{name}"
        );
        assert_ne!(
            http_status(&addr, "GET", &path(key_b), &[], b""),
            429,
            "{name}"
        );
    }
}

#[test]
fn test_cluster_coordinator_forwards_principal_so_shards_do_not_share_ip_bucket() {
    let dir = make_temp_dir("cluster");
    let mut shard_handles = Vec::new();
    let mut shard_addrs = Vec::new();
    for sid in 0..2usize {
        let mut cfg = DbConfig::new(dir.0.join(format!("shard_{sid}")));
        cfg.api_keys = vec!["key-cluster-a".into(), "key-cluster-b".into()];
        let db = TrajectDb::open(cfg).unwrap();
        let mut hcfg = HttpServerConfig::new("127.0.0.1:0");
        hcfg.rate_limit_rps = Some(1);
        let h = spawn_server_with_config(db, hcfg).unwrap();
        shard_addrs.push(h.addr.clone());
        shard_handles.push(h);
    }

    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", shard_addrs[0])]);
    ring.add_shard(1, vec![format!("http://{}", shard_addrs[1])]);
    let coord = spawn_coordinator(ring, "127.0.0.1:0").unwrap();
    let caddr = coord.addr.clone();

    for _ in 0..4 {
        assert_ne!(
            http_status(&caddr, "POST", "/", &[("X-ClickHouse-Key", "key-cluster-a")], b"SELECT 1"),
            429
        );
    }
    assert_eq!(
        http_status(&caddr, "POST", "/", &[("X-ClickHouse-Key", "key-cluster-a")], b"SELECT 1"),
        429
    );
    assert_ne!(
        http_status(&caddr, "POST", "/", &[("X-ClickHouse-Key", "key-cluster-b")], b"SELECT 1"),
        429
    );
}
