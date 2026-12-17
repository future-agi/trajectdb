//! Persistence and reopen-precedence tests for live OIDC settings (TRA-341).
use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::engine::{AuthenticatedPrincipal, HttpAuthFailure};
use trajectdb::security::enterprise::base64url_encode;
use trajectdb::security::{base64url_decode, sign_jwt_hs256, sign_jwt_rs256, JwkKey, OidcConfig};
use trajectdb::server::{
    http::HttpRequest,
    routes::{handle_request, handle_request_with_principal},
};
use trajectdb::storage::{object_store::InMemoryObjectStore, stateless_ingest::StatelessS3Config};
use trajectdb::{DbConfig, SpanId, TrajectDb};

struct Temp(PathBuf);
impl Temp {
    fn new() -> Self {
        Self(std::env::temp_dir().join(format!("settings-{}", SpanId::new_random().to_hex())))
    }
}
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

// Repeated bytes stand in for public metadata. No key pair exists.
fn settings(label: &str) -> OidcConfig {
    let mut cfg = OidcConfig::new(format!("https://{label}.invalid"), format!("aud-{label}"));
    let bytes = [if label == "start" { 0xa5 } else { 0xb5 }; 256];
    cfg.jwks = vec![JwkKey::rsa(
        Some(label.to_owned()),
        base64url_encode(&bytes),
        "AQAB",
    )];
    cfg.allowed_algs = vec!["RS256".into()];
    cfg.role_claim = format!("groups-{label}");
    cfg.tenant_claim = format!("team-{label}");
    cfg.tenant_rls_column = "project_id".into();
    cfg.clock_skew_secs = 32;
    cfg.default_role = "example".into();
    cfg.admin_roles = vec![format!("operator-{label}")];
    cfg.write_roles = vec![format!("reviewer-{label}")];
    cfg
}

fn api(db: &TrajectDb, method: &str, body: JsonValue, status: u16) -> JsonValue {
    let principal = AuthenticatedPrincipal {
        actor: "fixture".into(),
        resolved_role: Some("fixture".into()),
        is_admin: true,
        is_superuser: true,
        can_write: true,
        tenant_scopes: vec![],
        unscoped_single_tenant: true,
        auth_method: "fixture",
        forwarding_credential: None,
    };
    let response = handle_request_with_principal(
        db,
        &HttpRequest {
            method: method.into(),
            path: "/api/v1/security/oidc".into(),
            query: String::new(),
            headers: Default::default(),
            body: body.to_canonical_string().into_bytes(),
        },
        principal,
    );
    assert_eq!(response.status, status);
    json::parse(std::str::from_utf8(&response.body).unwrap()).unwrap()
}

fn apply(db: &TrajectDb) {
    let response = api(db, "POST", settings("saved").to_public_json(), 200);
    assert_eq!(response.get("status").unwrap().as_str(), Some("configured"));
    assert_summary(db, "saved");
}

fn assert_summary(db: &TrajectDb, label: &str) {
    let response = api(db, "GET", JsonValue::Null, 200);
    assert_eq!(response.get("configured").unwrap().as_bool(), Some(true));
    assert_eq!(
        response.get("oidc"),
        Some(&settings(label).to_public_json())
    );
}

#[test]
fn saved_overrides_startup_until_reset() {
    let root = Temp::new();
    let mut cfg = DbConfig::new(&root.0);
    cfg.oidc_config = Some(settings("start"));
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert_summary(&db, "start");
        apply(&db);
    }
    let db = TrajectDb::open(cfg.clone()).unwrap();
    assert_summary(&db, "saved");
    let response = api(&db, "GET", JsonValue::Null, 200);
    assert_eq!(response.get("source").unwrap().as_str(), Some("saved"));
    api(
        &db,
        "POST",
        json::parse(r#"{"reset_to_startup":true}"#).unwrap(),
        200,
    );
    assert_summary(&db, "start");
    drop(db);
    let db = TrajectDb::open(cfg).unwrap();
    assert_summary(&db, "start");
    assert_eq!(
        api(&db, "GET", JsonValue::Null, 200)
            .get("source")
            .unwrap()
            .as_str(),
        Some("startup")
    );
}

#[test]
fn rotated_keys_and_narrowed_admin_roles_survive_reopen_auth() {
    let root = Temp::new();
    let mut startup = OidcConfig::new("https://sso.example", "trajectdb-prod");
    startup.allowed_algs = vec!["HS256".into()];
    startup.hs256_secret = Some("startup-signing-secret-k1".into());
    startup.admin_roles = vec!["platform_admin".into(), "ops".into()];

    let mut rotated = OidcConfig::new("https://sso.example", "trajectdb-prod");
    rotated.allowed_algs = vec!["HS256".into()];
    rotated.hs256_secret = Some("rotated-signing-secret-k2".into());
    rotated.admin_roles = vec!["platform_admin".into()];

    let mint = |role: &str, secret: &str| {
        let claims = BTreeMap::from([
            ("iss".into(), JsonValue::String("https://sso.example".into())),
            ("aud".into(), JsonValue::String("trajectdb-prod".into())),
            ("exp".into(), JsonValue::Int(4_102_444_800)),
            ("sub".into(), JsonValue::String("alice".into())),
            ("role".into(), JsonValue::String(role.into())),
        ]);
        sign_jwt_hs256(None, &claims, secret.as_bytes())
    };
    let a1 = mint("platform_admin", "startup-signing-secret-k1");
    let o1 = mint("ops", "startup-signing-secret-k1");
    let a2 = mint("platform_admin", "rotated-signing-secret-k2");
    let o2 = mint("ops", "rotated-signing-secret-k2");

    let mut cfg = DbConfig::new(&root.0);
    cfg.api_keys = vec!["admin-bootstrap-key".into()];
    cfg.oidc_config = Some(startup);
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert!(db.authenticate_http_bearer(Some(&o1)).unwrap().is_superuser);
        db.configure_oidc(rotated).unwrap();
    }
    let db = TrajectDb::open(cfg).unwrap();
    assert!(matches!(
        db.authenticate_http_bearer(Some(&a1)),
        Err(HttpAuthFailure::Unauthorized(_))
    ));
    assert!(matches!(
        db.authenticate_http_bearer(Some(&o2)),
        Err(HttpAuthFailure::Forbidden(_))
    ));
    assert!(db.authenticate_http_bearer(Some(&a2)).unwrap().is_superuser);
}

#[test]
fn startup_only_control() {
    let root = Temp::new();
    let mut cfg = DbConfig::new(&root.0);
    cfg.oidc_config = Some(settings("start"));
    for _ in 0..2 {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert_summary(&db, "start");
    }
}

#[test]
fn api_only_reopen() {
    let root = Temp::new();
    apply(&TrajectDb::open_path(&root.0).unwrap());
    let db = TrajectDb::open_path(&root.0).unwrap();
    assert!(db.has_oidc_configured());
    assert_summary(&db, "saved");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(root.0.join("oidc_settings.bin"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
}

#[test]
fn stateless_reopens_from_object_store_without_local_state() {
    let store = Arc::new(InMemoryObjectStore::new());
    let open = |dir: &Temp| {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.oidc_config = Some(settings("start"));
        cfg.stateless_s3 = Some((store.clone(), StatelessS3Config::new("fixture", &dir.0)));
        TrajectDb::open(cfg).unwrap()
    };
    {
        let root = Temp::new();
        apply(&open(&root));
    }
    let root = Temp::new();
    let db = open(&root);
    assert_summary(&db, "saved");
    assert_eq!(
        api(&db, "GET", JsonValue::Null, 200)
            .get("source")
            .unwrap()
            .as_str(),
        Some("saved")
    );
    api(
        &db,
        "POST",
        json::parse(r#"{"reset_to_startup":true}"#).unwrap(),
        200,
    );
    drop(db);
    let other = Temp::new();
    assert_summary(&open(&other), "start");
}

#[test]
fn failed_save_does_not_publish() {
    let root = Temp::new();
    let mut cfg = DbConfig::new(&root.0);
    cfg.oidc_config = Some(settings("start"));
    let db = TrajectDb::open(cfg).unwrap();
    fs::create_dir(root.0.join("oidc_settings.bin")).unwrap();
    api(&db, "POST", settings("saved").to_public_json(), 500);
    assert_summary(&db, "start");
}

#[test]
fn unreadable_state_is_not_treated_as_absent() {
    let root = Temp::new();
    let mut cfg = DbConfig::new(&root.0);
    cfg.oidc_config = Some(settings("start"));
    fs::create_dir_all(&root.0).unwrap();
    fs::write(root.0.join("oidc_settings.bin"), []).unwrap();
    assert!(TrajectDb::open(cfg).is_err());
}

#[test]
fn reader_and_coordinator_resolve_the_same_local_override() {
    let root = Temp::new();
    apply(&TrajectDb::open_path(&root.0).unwrap());
    let mut cfg = DbConfig::new(&root.0).with_read_only(true);
    cfg.oidc_config = Some(settings("start"));
    let coordinator = TrajectDb::coordinator_oidc_settings(&root.0, cfg.oidc_config.clone(), None)
        .unwrap()
        .unwrap();
    assert_eq!(
        coordinator.to_public_json(),
        settings("saved").to_public_json()
    );
    let reader = TrajectDb::open(cfg).unwrap();
    assert_summary(&reader, "saved");
    api(&reader, "POST", settings("start").to_public_json(), 403);
    assert_summary(&reader, "saved");
}

#[test]
fn encrypted_mock_settings_and_redacted_responses() {
    use trajectdb::crypto::aead::KeyRing;
    let root = Temp::new();
    let mut cfg = DbConfig::new(&root.0);
    cfg.key_ring = Some(KeyRing::new(1, [0x22; 32]));
    let mut record = settings("saved");
    let marker = "not-a-credential-fixture-marker";
    record.hs256_secret = Some(marker.to_owned());
    record.jwks.push(JwkKey::hs256(
        Some("metadata-only".into()),
        marker.as_bytes(),
    ));
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        db.configure_oidc(record).unwrap();
        let public = api(&db, "GET", JsonValue::Null, 200).to_canonical_string();
        assert!(!public.contains(marker));
        assert!(!public.contains(&base64url_encode(marker.as_bytes())));
        let blob = fs::read(root.0.join("oidc_settings.bin")).unwrap();
        for value in [marker, "operator-saved", "aud-saved"] {
            assert!(
                !blob
                    .windows(value.len())
                    .any(|window| window == value.as_bytes())
            );
        }
    }
    let db = TrajectDb::open(cfg).unwrap();
    let current = db.oidc_verifier().config_snapshot().unwrap();
    assert!(current.hs256_secret.as_deref() == Some(marker));
    assert!(current.jwks[1].k == Some(base64url_encode(marker.as_bytes())));
}

#[test]
fn object_store_primary_persists_oidc_override_for_stateless_readers() {
    use std::sync::Arc;
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

    let root = Temp::new();
    let obj_dir = root.0.join("object_store");
    let writer_dir = root.0.join("writer_local");
    let reader_dir = root.0.join("reader_scratch");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());

    let mut wcfg = DbConfig::new(&writer_dir);
    wcfg.cold_store = Some(Arc::clone(&store));
    wcfg.object_store_primary = true;
    wcfg.object_store_prefix = "shared-oidc-prefix".to_string();
    wcfg.oidc_config = Some(settings("start"));
    {
        let writer = TrajectDb::open(wcfg).unwrap();
        apply(&writer);
        assert_summary(&writer, "saved");
    }

    // Separate reader scratch directory on the same object store prefix MUST load the saved override!
    let mut rcfg = DbConfig::new(&reader_dir).with_read_only(true);
    rcfg.cold_store = Some(Arc::clone(&store));
    rcfg.object_store_primary = true;
    rcfg.object_store_prefix = "shared-oidc-prefix".to_string();
    rcfg.oidc_config = Some(settings("start"));
    let reader = TrajectDb::open(rcfg).unwrap();
    assert_summary(&reader, "saved");
}

// Ticket acceptance checks with RSA-2048 keys, applied through POST /api/v1/security/oidc
// and verified with real bearer tokens on the authenticated HTTP path.

const ISSUER: &str = "https://sso.example";
const AUDIENCE: &str = "trajectdb-prod";
const ADMIN_KEY: &str = "tra341-admin-key";
// The RSA-2048 test key pair also used by tests/e2e_v07_enterprise_security.rs.
const RSA_N_B64U: &str = "mMkqDk5vh1w6LWlag4m30vf7ODHfxJjyOPnNI41JnNaDHZWac9A5abam2bE4g1lqhK4dcUTbE7EoZchf5ruv6EghPLL5lc4e5c7i08_DFAZmhW4A1hDtoI0lVVguqQOao6keM7xRApRUBP4uEKgGBPBvvAQzmcQzLkhWpk22N3zj1NJ_3UVKPiw07SZM9sShFKjLMpPI0re4BfSHbW75zoW3Ofr9dcA_reKf7IkN6lUyV5cOouEjqlHiFzOLm6LTtayfzZoBG-bgbTwVy56LtInrfncqREJoQdfIGwbFtUcAbf-suqgotyBiFV41P7Sdyae7SB7tGsUyjUi23208qw";
const RSA_D_B64U: &str = "By7F3GBRm_J5BbODPtXVn4Rq-gxWMb7i_Ey6GSbGRCpNhbGHzlQGrvKYS3mqZ3pnqI8q8S1Eg1t7w7U01PsT3P6vGVRsqV9EUpd0UHLe_-0BGtq-DVJEaZzZGXcI0odJ2NHViqcaw91HSejNL5lGlyraheNIrbzsjwt1j2Ht5BPXYcEGwAzKrUc3kdZqxOn2mfI4S31XR2I_dK0XdTBeagJG1JKuCpSHib6KB_6ZbDiHpYKqjiPHJ_LyxDObZXmA_Zs7wGiH7vFPULGASfbNMiEjw35Bv3cTXa6RYbhP6grUCilexpKGFj3_5Ma_lpHXJOaeu5bMrjoQQqGDX7wg0Q";

struct RsaKey {
    kid: &'static str,
    n: Vec<u8>,
    e: Vec<u8>,
    d: Vec<u8>,
}

/// Square of a big-endian unsigned integer, returned big-endian without leading zeros.
fn square_be(x: &[u8]) -> Vec<u8> {
    let digits: Vec<u64> = x.iter().rev().map(|&b| u64::from(b)).collect();
    let mut acc = vec![0u64; 2 * digits.len()];
    for (i, a) in digits.iter().enumerate() {
        for (j, b) in digits.iter().enumerate() {
            acc[i + j] += a * b;
        }
    }
    let mut out = Vec::with_capacity(acc.len());
    let mut carry = 0u64;
    for value in acc {
        let total = value + carry;
        out.push((total & 0xff) as u8);
        carry = total >> 8;
    }
    assert_eq!(carry, 0);
    out.reverse();
    let first = out.iter().position(|&b| b != 0).unwrap_or(out.len());
    out.split_off(first)
}

/// k1 is the stored key pair (n, e, d). k2 is (n, e², d²): e·d ≡ 1 (mod λ(n)) implies
/// e²·d² ≡ 1, so k2 is a valid RSA key pair, and a signature made with either key does
/// not verify under the other one's public exponent.
fn rsa_keys() -> (RsaKey, RsaKey) {
    let n = base64url_decode(RSA_N_B64U).unwrap();
    let d = base64url_decode(RSA_D_B64U).unwrap();
    let k2 = RsaKey {
        kid: "k2",
        n: n.clone(),
        e: square_be(&[1, 0, 1]),
        d: square_be(&d),
    };
    let k1 = RsaKey {
        kid: "k1",
        n,
        e: vec![1, 0, 1],
        d,
    };
    (k1, k2)
}

impl RsaKey {
    fn jwk(&self) -> JwkKey {
        JwkKey::rsa(
            Some(self.kid.to_owned()),
            base64url_encode(&self.n),
            base64url_encode(&self.e),
        )
    }

    /// A token for `role` with no tenant claim.
    fn mint(&self, role: &str) -> String {
        let claims = BTreeMap::from([
            ("iss".into(), JsonValue::String(ISSUER.into())),
            ("aud".into(), JsonValue::String(AUDIENCE.into())),
            ("exp".into(), JsonValue::Int(4_102_444_800)),
            ("sub".into(), JsonValue::String(format!("{role}-user"))),
            ("role".into(), JsonValue::String(role.into())),
        ]);
        sign_jwt_rs256(Some(self.kid), &claims, &self.n, &self.d).unwrap()
    }
}

fn rsa_settings(keys: &[&RsaKey], admin_roles: &[&str]) -> OidcConfig {
    let mut cfg = OidcConfig::new(ISSUER, AUDIENCE);
    cfg.allowed_algs = vec!["RS256".into()];
    cfg.jwks = keys.iter().map(|key| key.jwk()).collect();
    cfg.admin_roles = admin_roles.iter().map(|role| (*role).to_owned()).collect();
    cfg
}

/// Call the OIDC settings endpoint through the authenticated HTTP path.
fn bearer(db: &TrajectDb, method: &str, token: &str, body: Vec<u8>) -> (u16, JsonValue) {
    let mut headers = HashMap::new();
    headers.insert("authorization".to_string(), format!("Bearer {token}"));
    headers.insert("content-type".to_string(), "application/json".to_string());
    let response = handle_request(
        db,
        &HttpRequest {
            method: method.into(),
            path: "/api/v1/security/oidc".into(),
            query: String::new(),
            headers,
            body,
        },
    );
    let parsed = std::str::from_utf8(&response.body)
        .ok()
        .and_then(|text| json::parse(text).ok())
        .unwrap_or(JsonValue::Null);
    (response.status, parsed)
}

/// Rotate to jwks [k2] and admin_roles [platform_admin] with the admin API key.
fn post_rotation(db: &TrajectDb, k2: &RsaKey) {
    let body = rsa_settings(&[k2], &["platform_admin"])
        .to_public_json()
        .to_canonical_string()
        .into_bytes();
    let (status, response) = bearer(db, "POST", ADMIN_KEY, body);
    assert_eq!(status, 200, "{response:?}");
    assert_eq!(
        response.get("status").and_then(JsonValue::as_str),
        Some("configured")
    );
}

/// Checks 1a-1d: k1 is no longer trusted, `ops` is no longer an admin role, k2 works, and
/// GET reports exactly the posted key and allowlist.
fn assert_rotated(db: &TrajectDb, k1: &RsaKey, k2: &RsaKey) {
    assert!(matches!(
        db.authenticate_http_bearer(Some(&k1.mint("platform_admin"))),
        Err(HttpAuthFailure::Unauthorized(_))
    ));
    assert_eq!(bearer(db, "GET", &k1.mint("platform_admin"), Vec::new()).0, 401);
    assert_eq!(bearer(db, "GET", &k1.mint("ops"), Vec::new()).0, 401);
    // k1's private key presented under k2's kid must still fail: the keys differ.
    let relabelled = RsaKey {
        kid: k2.kid,
        n: k1.n.clone(),
        e: k1.e.clone(),
        d: k1.d.clone(),
    };
    assert_eq!(
        bearer(db, "GET", &relabelled.mint("platform_admin"), Vec::new()).0,
        401
    );
    assert_eq!(bearer(db, "GET", &k2.mint("ops"), Vec::new()).0, 403);
    let (status, body) = bearer(db, "GET", &k2.mint("platform_admin"), Vec::new());
    assert_eq!(status, 200, "{body:?}");
    assert_eq!(body.get("source").and_then(JsonValue::as_str), Some("saved"));
    let oidc = body.get("oidc").expect("OIDC summary");
    let kids: Vec<&str> = oidc
        .get("jwks")
        .and_then(JsonValue::as_array)
        .expect("jwks")
        .iter()
        .filter_map(|key| key.get("kid").and_then(JsonValue::as_str))
        .collect();
    assert_eq!(kids, ["k2"]);
    assert_eq!(
        oidc.get("admin_roles"),
        Some(&JsonValue::Array(vec![JsonValue::String(
            "platform_admin".into()
        )]))
    );
}

#[test]
fn rsa_rotation_posted_live_survives_reopen() {
    let root = Temp::new();
    let (k1, k2) = rsa_keys();
    let mut cfg = DbConfig::new(&root.0);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    cfg.oidc_config = Some(rsa_settings(&[&k1], &["platform_admin", "ops"]));
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert!(db.authenticate_http_bearer(Some(&k1.mint("ops"))).unwrap().is_superuser);
        post_rotation(&db, &k2);
        // Check 4a: the rotation is already in force before the reopen.
        assert_rotated(&db, &k1, &k2);
    }
    // The reopen passes the same startup settings, which still trust k1 and `ops`.
    let db = TrajectDb::open(cfg).unwrap();
    assert_rotated(&db, &k1, &k2);
}

#[test]
fn rsa_api_only_post_survives_reopen() {
    let root = Temp::new();
    let (k1, k2) = rsa_keys();
    let mut cfg = DbConfig::new(&root.0);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    {
        let db = TrajectDb::open(cfg.clone()).unwrap();
        assert!(!db.has_oidc_configured());
        post_rotation(&db, &k2);
    }
    let db = TrajectDb::open(cfg).unwrap();
    assert!(db.has_oidc_configured());
    assert_rotated(&db, &k1, &k2);
}

#[test]
fn rsa_rotation_survives_stateless_reopen_with_a_wiped_local_dir() {
    let (k1, k2) = rsa_keys();
    let store = Arc::new(InMemoryObjectStore::new());
    let open = |dir: &Temp| {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.api_keys = vec![ADMIN_KEY.into()];
        cfg.oidc_config = Some(rsa_settings(&[&k1], &["platform_admin", "ops"]));
        cfg.stateless_s3 = Some((store.clone(), StatelessS3Config::new("fixture", &dir.0)));
        TrajectDb::open(cfg).unwrap()
    };
    {
        let first = Temp::new();
        let db = open(&first);
        post_rotation(&db, &k2);
        assert_rotated(&db, &k1, &k2);
    }
    let fresh = Temp::new();
    let db = open(&fresh);
    assert_rotated(&db, &k1, &k2);
}

#[test]
fn rsa_startup_settings_apply_when_nothing_was_posted() {
    let root = Temp::new();
    let (k1, _) = rsa_keys();
    let mut cfg = DbConfig::new(&root.0);
    cfg.api_keys = vec![ADMIN_KEY.into()];
    cfg.oidc_config = Some(rsa_settings(&[&k1], &["platform_admin", "ops"]));
    drop(TrajectDb::open(cfg.clone()).unwrap());
    let db = TrajectDb::open(cfg).unwrap();
    for role in ["platform_admin", "ops"] {
        assert!(db.authenticate_http_bearer(Some(&k1.mint(role))).unwrap().is_superuser);
    }
    let (status, body) = bearer(&db, "GET", &k1.mint("ops"), Vec::new());
    assert_eq!(status, 200, "{body:?}");
    assert_eq!(body.get("source").and_then(JsonValue::as_str), Some("startup"));
}

#[test]
fn rsa_rotation_reaches_a_reader_on_the_same_prefix_when_it_opens() {
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};

    let root = Temp::new();
    let (k1, k2) = rsa_keys();
    let obj_dir = root.0.join("object_store");
    let store: Arc<dyn ObjectStore> = Arc::new(LocalFsObjectStore::new(&obj_dir).unwrap());
    let node = |dir: &str, read_only: bool| {
        let mut cfg = DbConfig::new(root.0.join(dir)).with_read_only(read_only);
        if !read_only {
            cfg.api_keys = vec![ADMIN_KEY.into()];
        }
        cfg.cold_store = Some(Arc::clone(&store));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = "tra341-prefix".to_string();
        cfg.oidc_config = Some(rsa_settings(&[&k1], &["platform_admin", "ops"]));
        TrajectDb::open(cfg).unwrap()
    };
    {
        let writer = node("writer", false);
        post_rotation(&writer, &k2);
    }
    let reader = node("reader", true);
    assert_rotated(&reader, &k1, &k2);
}

#[test]
fn coordinator_post_updates_its_own_verifier_and_state_dir() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::security::OidcVerifier;
    use trajectdb::server::http::spawn_server;

    let root = Temp::new();
    let (k1, k2) = rsa_keys();
    let startup = rsa_settings(&[&k1], &["platform_admin", "ops"]);
    let mut shard_cfg = DbConfig::new(root.0.join("shard"));
    shard_cfg.api_keys = vec![ADMIN_KEY.into()];
    shard_cfg.oidc_config = Some(startup.clone());
    let shard = spawn_server(TrajectDb::open(shard_cfg).unwrap(), "127.0.0.1:0", 4).unwrap();
    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", shard.addr)]);

    // The wiring `trajectdb coordinator --state-dir DIR` builds from its OIDC flags.
    let state_dir = root.0.join("coordinator_state");
    let load = || {
        TrajectDb::coordinator_oidc_settings(&state_dir, Some(startup.clone()), None).unwrap()
    };
    let verifier = Arc::new(OidcVerifier::new(load()));
    let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0");
    coord_cfg.oidc_enabled = true;
    let hook_verifier = Arc::clone(&verifier);
    let hook_dir = state_dir.clone();
    let hook_startup = startup.clone();
    coord_cfg.oidc_settings_apply = Some(Arc::new(move |next: Option<OidcConfig>| {
        TrajectDb::apply_coordinator_oidc_settings(
            Some(&hook_dir),
            &hook_verifier,
            Some(&hook_startup),
            next,
            None,
        )
    }));
    let coord = spawn_coordinator_with_config(ring, coord_cfg).unwrap();
    let addr = coord.addr.to_string();

    let post = |token: &str, body: &str| -> u16 {
        let mut stream = TcpStream::connect(&addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let request = format!(
            "POST /api/v1/security/oidc HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw);
        text.lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0)
    };
    let is_admin = |key: &RsaKey, role: &str| verifier.verify_jwt(&key.mint(role)).map(|c| c.is_admin);

    let rotation = rsa_settings(&[&k2], &["platform_admin"]);
    let rotation_body = rotation.to_public_json().to_canonical_string();

    // A POST the shards refuse leaves the coordinator's verifier unchanged.
    assert_ne!(post("not-a-valid-key", &rotation_body), 200);
    assert!(is_admin(&k1, "ops").unwrap());

    assert_eq!(post(ADMIN_KEY, &rotation_body), 200);
    assert!(is_admin(&k1, "platform_admin").is_err());
    assert!(is_admin(&k2, "platform_admin").unwrap());
    assert!(!is_admin(&k2, "ops").unwrap());
    // A coordinator restarted with the same flags and state directory loads the override.
    assert_eq!(
        load().map(|cfg| cfg.to_public_json()),
        Some(rotation.to_public_json())
    );

    assert_eq!(post(ADMIN_KEY, r#"{"reset_to_startup":true}"#), 200);
    assert!(is_admin(&k1, "ops").unwrap());
    assert!(is_admin(&k2, "platform_admin").is_err());
    assert_eq!(
        load().map(|cfg| cfg.to_public_json()),
        Some(startup.to_public_json())
    );
}
