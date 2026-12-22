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

/// A running reader picks up a rotation posted to the writer on its next manifest poll, without
/// a restart. A saved reset restores its startup settings. A corrupt or missing record keeps
/// the settings in force, counts a failure, and after repeated failures `/readyz` reports 503.
#[test]
fn rsa_rotation_reaches_a_running_reader_without_restart() {
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::stateless_state_key;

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
        cfg.object_store_prefix = "tra341-live-prefix".to_string();
        cfg.oidc_config = Some(rsa_settings(&[&k1], &["platform_admin", "ops"]));
        TrajectDb::open(cfg).unwrap()
    };
    let writer = node("writer", false);
    let reader = node("reader", true);
    let a1 = k1.mint("platform_admin");
    assert!(reader.authenticate_http_bearer(Some(&a1)).unwrap().is_superuser);
    assert!(!reader.poll_saved_oidc_settings().unwrap(), "nothing changed yet");

    // Rotation: the running reader follows on its next poll.
    post_rotation(&writer, &k2);
    assert!(reader.poll_saved_oidc_settings().unwrap());
    assert_rotated(&reader, &k1, &k2);
    assert!(!reader.poll_saved_oidc_settings().unwrap(), "an unchanged record is not reapplied");

    // A corrupt record keeps the rotated settings and counts each failure.
    let key = stateless_state_key("tra341-live-prefix", "oidc_settings.bin").unwrap();
    let good = store.get(&key).unwrap();
    store.put(&key, b"not a sealed OIDC record").unwrap();
    for _ in 0..3 {
        assert!(reader.poll_saved_oidc_settings().is_err());
    }
    assert_eq!(reader.oidc_settings_reload_failures(), (3, 3));
    assert_rotated(&reader, &k1, &k2);
    let readyz = |db: &TrajectDb| {
        handle_request(
            db,
            &HttpRequest {
                method: "GET".into(),
                path: "/readyz".into(),
                query: String::new(),
                headers: Default::default(),
                body: Vec::new(),
            },
        )
        .status
    };
    // Failures that have not yet lasted the not-ready window keep the reader in service.
    assert_eq!(readyz(&reader), 200, "a short burst of failures does not drain the reader");
    reader.set_oidc_settings_reload_not_ready_after(std::time::Duration::ZERO);
    assert_eq!(readyz(&reader), 503);

    // A deleted record never restores the startup settings.
    store.delete(&key).unwrap();
    assert!(reader.poll_saved_oidc_settings().is_err());
    assert_rotated(&reader, &k1, &k2);

    // The good record again: ready, and still rotated.
    store.put(&key, &good).unwrap();
    assert!(!reader.poll_saved_oidc_settings().unwrap());
    assert_eq!(reader.oidc_settings_reload_failures().0, 0);
    assert_eq!(readyz(&reader), 200);

    // A saved reset restores the reader's startup settings.
    let (status, body) = bearer(
        &writer,
        "POST",
        ADMIN_KEY,
        br#"{"reset_to_startup":true}"#.to_vec(),
    );
    assert_eq!(status, 200, "{body:?}");
    assert!(reader.poll_saved_oidc_settings().unwrap());
    assert!(reader.authenticate_http_bearer(Some(&a1)).unwrap().is_superuser);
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
    // The HTTP listener checks JWTs with the same Arc that the settings hook below updates.
    coord_cfg.oidc_verifier = Some(Arc::clone(&verifier));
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

    // This coordinator has OIDC and no API keys, so its HTTP listener refuses any credential that
    // is not a JWT before forwarding it, the shards' API key included.
    assert_eq!(post(ADMIN_KEY, &rotation_body), 401);
    // A refused POST leaves the coordinator's verifier unchanged, whether the coordinator refuses
    // it or the shards do (an admin JWT with a body the shards cannot parse).
    assert_ne!(post("not-a-valid-key", &rotation_body), 200);
    assert_ne!(post(&k1.mint("platform_admin"), "{"), 200);
    assert!(is_admin(&k1, "ops").unwrap());

    assert_eq!(post(&k1.mint("platform_admin"), &rotation_body), 200);
    assert!(is_admin(&k1, "platform_admin").is_err());
    assert!(is_admin(&k2, "platform_admin").unwrap());
    assert!(!is_admin(&k2, "ops").unwrap());
    // The HTTP listener reads the same verifier: a token signed with the rotated-out key is now
    // refused by the coordinator itself, before any body is decoded or forwarded.
    assert_eq!(post(&k1.mint("platform_admin"), r#"{"reset_to_startup":true}"#), 401);
    // A coordinator restarted with the same flags and state directory loads the override.
    assert_eq!(
        load().map(|cfg| cfg.to_public_json()),
        Some(rotation.to_public_json())
    );

    assert_eq!(post(&k2.mint("platform_admin"), r#"{"reset_to_startup":true}"#), 200);
    assert!(is_admin(&k1, "ops").unwrap());
    assert!(is_admin(&k2, "platform_admin").is_err());
    assert_eq!(
        load().map(|cfg| cfg.to_public_json()),
        Some(startup.to_public_json())
    );
}

/// One HTTP/1.1 request with a bearer token; returns the status and the body.
fn http_call(addr: &str, method: &str, path: &str, token: &str, body: &str) -> (u16, String) {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
    let request = format!(
        "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    stream.write_all(request.as_bytes()).unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse::<u16>().ok())
        .unwrap_or(0);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, rest)| rest.to_owned())
        .unwrap_or_default();
    (status, body)
}

/// A coordinator that could keep a POSTed OIDC change only in memory refuses it with 400
/// before changing any shard, so neither the shard nor the coordinator changes. It answers
/// 400 only to a superuser; other callers get a 401 or 403 from the coordinator's own JWT
/// check. The same coordinator without the refusal (`--allow-ephemeral-oidc`) applies the
/// change.
#[test]
fn coordinator_without_state_dir_refuses_the_post_before_any_shard_changes() {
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
    let shard_addr = shard.addr.to_string();
    let rotation = rsa_settings(&[&k2], &["platform_admin"])
        .to_public_json()
        .to_canonical_string();
    let shard_source = || {
        let (status, body) = http_call(&shard_addr, "GET", "/api/v1/security/oidc", ADMIN_KEY, "");
        assert_eq!(status, 200, "{body}");
        json::parse(&body)
            .unwrap()
            .get("source")
            .and_then(JsonValue::as_str)
            .map(str::to_owned)
    };

    let coordinator = |refuse: bool| {
        let mut ring = ConsistentHashRing::new(64);
        ring.add_shard(0, vec![format!("http://{shard_addr}")]);
        let verifier = Arc::new(OidcVerifier::new(Some(startup.clone())));
        let mut cfg = CoordinatorConfig::new("127.0.0.1:0");
        cfg.oidc_enabled = true;
        // The HTTP listener checks JWTs with the same Arc that the settings hook below updates.
        cfg.oidc_verifier = Some(Arc::clone(&verifier));
        cfg.refuse_memory_only_oidc_settings = refuse;
        let hook_verifier = Arc::clone(&verifier);
        let hook_startup = startup.clone();
        // The memory-only wiring `trajectdb coordinator` builds without --state-dir.
        cfg.oidc_settings_apply = Some(Arc::new(move |next: Option<OidcConfig>| {
            TrajectDb::apply_coordinator_oidc_settings(
                None,
                &hook_verifier,
                Some(&hook_startup),
                next,
                None,
            )
        }));
        (spawn_coordinator_with_config(ring, cfg).unwrap(), verifier)
    };

    let (refusing, refusing_verifier) = coordinator(true);
    // This coordinator has OIDC and no API keys, so its HTTP listener takes only a JWT; the
    // shards' API key stays for the direct shard calls.
    let (status, body) = http_call(
        &refusing.addr.to_string(),
        "POST",
        "/api/v1/security/oidc",
        &k1.mint("platform_admin"),
        &rotation,
    );
    assert_eq!(status, 400, "{body}");
    assert!(body.contains("--state-dir"), "{body}");
    assert!(body.contains("No shard was changed"), "{body}");
    assert_eq!(shard_source().as_deref(), Some("startup"));
    assert!(refusing_verifier
        .verify_jwt(&k1.mint("ops"))
        .unwrap()
        .is_admin);
    // The caller is authorized before the 400: a credential that is not a JWT and a valid
    // token without the superuser privilege get a 401 or 403 from the coordinator's own JWT
    // check, not a description of the coordinator's storage, and still nothing changes.
    for token in ["not-a-valid-key".to_owned(), k1.mint("viewer")] {
        let (status, body) = http_call(
            &refusing.addr.to_string(),
            "POST",
            "/api/v1/security/oidc",
            &token,
            &rotation,
        );
        assert!(matches!(status, 401 | 403), "{status}: {body}");
        assert!(!body.contains("--state-dir"), "{body}");
    }
    assert_eq!(shard_source().as_deref(), Some("startup"));
    drop(refusing);

    let (allowing, allowing_verifier) = coordinator(false);
    let (status, body) = http_call(
        &allowing.addr.to_string(),
        "POST",
        "/api/v1/security/oidc",
        &k1.mint("platform_admin"),
        &rotation,
    );
    assert_eq!(status, 200, "{body}");
    assert_eq!(shard_source().as_deref(), Some("saved"));
    assert!(allowing_verifier.verify_jwt(&k1.mint("ops")).is_err());
    assert!(allowing_verifier
        .verify_jwt(&k2.mint("platform_admin"))
        .unwrap()
        .is_admin);
}

/// When every shard accepts a POSTed OIDC change but the coordinator cannot apply its own copy,
/// the coordinator answers 500, keeps its previous settings and fails closed: although it
/// started with neither OIDC nor API keys, OIDC counts as active, so it no longer treats a
/// request without credentials, or the ClickHouse `default` user, as an anonymous superuser.
/// The next change it applies clears that.
#[test]
fn coordinator_fails_closed_when_it_cannot_apply_an_oidc_change_the_shards_accepted() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::security::OidcVerifier;
    use trajectdb::server::clickhouse_tcp::ClickHouseTcpHandler;
    use trajectdb::server::http::spawn_server;

    let root = Temp::new();
    let (k1, k2) = rsa_keys();
    let mut shard_cfg = DbConfig::new(root.0.join("shard"));
    shard_cfg.api_keys = vec![ADMIN_KEY.into()];
    shard_cfg.oidc_config = Some(rsa_settings(&[&k1], &["platform_admin", "ops"]));
    let shard = spawn_server(TrajectDb::open(shard_cfg).unwrap(), "127.0.0.1:0", 4).unwrap();
    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{}", shard.addr)]);

    // No OIDC and no API keys on the coordinator; its own apply fails while `fail` is set.
    let verifier = Arc::new(OidcVerifier::new(None));
    let fail = Arc::new(AtomicBool::new(true));
    let mut cfg = CoordinatorConfig::new("127.0.0.1:0");
    cfg.oidc_verifier = Some(Arc::clone(&verifier));
    let (hook_verifier, hook_fail) = (Arc::clone(&verifier), Arc::clone(&fail));
    cfg.oidc_settings_apply = Some(Arc::new(move |next: Option<OidcConfig>| {
        if hook_fail.load(Ordering::SeqCst) {
            return Err(trajectdb::error::DbError::Storage("injected save failure".into()));
        }
        TrajectDb::apply_coordinator_oidc_settings(None, &hook_verifier, None, next, None)
    }));
    let coord = spawn_coordinator_with_config(ring, cfg).unwrap();
    let addr = coord.addr.to_string();
    let (ch_handler, _) = coord.clickhouse_tcp_handler_with_cancel();
    let default_is_anonymous = || {
        ch_handler
            .authenticate(Some("default"))
            .is_ok_and(|p| p.auth_method == "anonymous")
    };
    assert!(!coord.state().oidc_active(), "started without OIDC");
    assert!(default_is_anonymous(), "an open coordinator maps `default` to anonymous");

    let rotation = rsa_settings(&[&k2], &["platform_admin"])
        .to_public_json()
        .to_canonical_string();
    let (status, body) = http_call(&addr, "POST", "/api/v1/security/oidc", ADMIN_KEY, &rotation);
    assert_eq!(status, 500, "{body}");
    assert!(!verifier.is_configured(), "the coordinator keeps its previous settings");
    assert!(coord.state().oidc_active(), "a failed apply fails closed");
    assert!(!default_is_anonymous(), "no anonymous superuser after a failed apply");

    fail.store(false, Ordering::SeqCst);
    let (status, body) = http_call(&addr, "POST", "/api/v1/security/oidc", ADMIN_KEY, &rotation);
    assert_eq!(status, 200, "{body}");
    assert!(verifier.is_configured());
    assert!(verifier.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);
    assert!(coord.state().oidc_active());
}

/// Writer and read-only reader on one object-store prefix, both started with k1 trusted.
fn writer_and_reader(
    root: &Temp,
    prefix: &str,
    k1: &RsaKey,
) -> (
    TrajectDb,
    TrajectDb,
    Arc<dyn trajectdb::storage::object_store::ObjectStore>,
) {
    use trajectdb::storage::object_store::{LocalFsObjectStore, ObjectStore};
    let store: Arc<dyn ObjectStore> =
        Arc::new(LocalFsObjectStore::new(root.0.join("object_store")).unwrap());
    let node = |dir: &str, read_only: bool| {
        let mut cfg = DbConfig::new(root.0.join(dir)).with_read_only(read_only);
        if !read_only {
            cfg.api_keys = vec![ADMIN_KEY.into()];
        }
        cfg.cold_store = Some(Arc::clone(&store));
        cfg.object_store_primary = true;
        cfg.object_store_prefix = prefix.to_string();
        cfg.oidc_config = Some(rsa_settings(&[k1], &["platform_admin", "ops"]));
        TrajectDb::open(cfg).unwrap()
    };
    let writer = node("writer", false);
    writer.flush().unwrap();
    let reader = node("reader", true);
    (writer, reader, store)
}

/// A rotation POSTed to the writer reaches a reader that is already running, through its
/// manifest tailer and without a restart.
#[test]
fn rsa_rotation_reaches_a_running_reader_without_a_restart() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};

    let root = Temp::new();
    let (k1, k2) = rsa_keys();
    let (writer, reader, _store) = writer_and_reader(&root, "oidc-reload-live", &k1);
    assert!(reader.authenticate_http_bearer(Some(&k1.mint("ops"))).unwrap().is_superuser);
    // Nothing was saved yet, and a writable node never reloads.
    assert!(!reader.reload_oidc_settings().unwrap());
    assert!(!writer.reload_oidc_settings().unwrap());

    let shutdown = Arc::new(AtomicBool::new(false));
    let tailer = reader.spawn_manifest_tailer(Duration::from_millis(20), Arc::clone(&shutdown));
    post_rotation(&writer, &k2);
    let deadline = Instant::now() + Duration::from_secs(10);
    while reader
        .authenticate_http_bearer(Some(&k1.mint("platform_admin")))
        .is_ok()
    {
        assert!(Instant::now() < deadline, "the running reader still trusts k1");
        std::thread::sleep(Duration::from_millis(20));
    }
    shutdown.store(true, Ordering::SeqCst);
    tailer.join().unwrap();
    assert_rotated(&reader, &k1, &k2);
    let metrics = reader.prometheus_metrics().unwrap();
    assert!(
        metrics.contains("\ntrajectdb_oidc_reload_failures_total 0\n"),
        "{metrics}"
    );
    assert!(
        !metrics.contains("\ntrajectdb_oidc_last_reload_timestamp_seconds 0\n"),
        "{metrics}"
    );
}

/// An unreadable or missing record keeps the reader's settings in force, so a reader never
/// falls back to startup settings that trust a rotated-out key; each failure is counted.
#[test]
fn reader_keeps_its_settings_when_the_saved_record_is_unreadable_or_missing() {
    let root = Temp::new();
    let (k1, k2) = rsa_keys();
    let prefix = "oidc-reload-corrupt";
    let (writer, reader, store) = writer_and_reader(&root, prefix, &k1);
    post_rotation(&writer, &k2);
    assert!(reader.reload_oidc_settings().unwrap());
    assert_rotated(&reader, &k1, &k2);
    // The same bytes again change nothing.
    assert!(!reader.reload_oidc_settings().unwrap());

    let key =
        trajectdb::storage::stateless_ingest::stateless_state_key(prefix, "oidc_settings.bin")
            .unwrap();
    store.put(&key, b"not a settings record").unwrap();
    assert!(reader.reload_oidc_settings().is_err());
    assert!(reader.reload_oidc_settings().is_err());
    assert_rotated(&reader, &k1, &k2);
    store.delete(&key).unwrap();
    assert!(reader.reload_oidc_settings().is_err());
    assert_rotated(&reader, &k1, &k2);
    let metrics = reader.prometheus_metrics().unwrap();
    assert!(
        metrics.contains("\ntrajectdb_oidc_reload_failures_total 3\n"),
        "{metrics}"
    );

    // A valid record written afterwards is applied again: a reset returns the reader to its
    // startup settings, which trust k1.
    let (status, response) = bearer(
        &writer,
        "POST",
        ADMIN_KEY,
        br#"{"reset_to_startup":true}"#.to_vec(),
    );
    assert_eq!(status, 200, "{response:?}");
    assert!(reader.reload_oidc_settings().unwrap());
    assert!(reader.authenticate_http_bearer(Some(&k1.mint("ops"))).unwrap().is_superuser);
}

/// A coordinator started with OIDC settings but with neither `--state-dir` nor `--raft-dir`
/// cannot save a posted change, so a restart would bring back its startup keys. It refuses the
/// POST before any shard changes, and a caller without superuser rights gets the coordinator's
/// own authentication answer.
#[test]
fn coordinator_without_state_dir_refuses_post_before_any_shard_changes() {
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::atomic::{AtomicUsize, Ordering};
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
    let shard_addr = shard.addr.to_string();
    let mut ring = ConsistentHashRing::new(64);
    ring.add_shard(0, vec![format!("http://{shard_addr}")]);

    // The wiring `trajectdb coordinator` builds from its OIDC flags when neither --state-dir
    // nor --raft-dir is given.
    let verifier = Arc::new(OidcVerifier::new(Some(startup.clone())));
    let hook_calls = Arc::new(AtomicUsize::new(0));
    let mut coord_cfg = CoordinatorConfig::new("127.0.0.1:0");
    coord_cfg.oidc_enabled = true;
    // The HTTP listener checks JWTs with the same Arc that the settings hook below updates.
    coord_cfg.oidc_verifier = Some(Arc::clone(&verifier));
    let hook_verifier = Arc::clone(&verifier);
    let hook_startup = startup.clone();
    let hook_counter = Arc::clone(&hook_calls);
    coord_cfg.oidc_settings_apply = Some(Arc::new(move |next: Option<OidcConfig>| {
        hook_counter.fetch_add(1, Ordering::SeqCst);
        TrajectDb::apply_coordinator_oidc_settings(
            None,
            &hook_verifier,
            Some(&hook_startup),
            next,
            None,
        )
    }));
    coord_cfg.oidc_settings_memory_only = true;
    let coord = spawn_coordinator_with_config(ring, coord_cfg).unwrap();
    let coord_addr = coord.addr.to_string();

    let call = |addr: &str, method: &str, token: &str, body: &str| -> (u16, String) {
        let mut stream = TcpStream::connect(addr).unwrap();
        stream.set_read_timeout(Some(Duration::from_secs(30))).unwrap();
        let request = format!(
            "{method} /api/v1/security/oidc HTTP/1.1\r\nHost: {addr}\r\nAuthorization: Bearer {token}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        stream.write_all(request.as_bytes()).unwrap();
        let mut raw = Vec::new();
        let _ = stream.read_to_end(&mut raw);
        let text = String::from_utf8_lossy(&raw).into_owned();
        let status = text
            .lines()
            .next()
            .and_then(|line| line.split_whitespace().nth(1))
            .and_then(|code| code.parse::<u16>().ok())
            .unwrap_or(0);
        (status, text)
    };
    let is_admin = |key: &RsaKey, role: &str| verifier.verify_jwt(&key.mint(role)).map(|c| c.is_admin);
    let rotation_body = rsa_settings(&[&k2], &["platform_admin"])
        .to_public_json()
        .to_canonical_string();

    // A caller the coordinator's own JWT check does not accept gets its answer, not the refusal.
    let (status, text) = call(&coord_addr, "POST", "not-a-valid-key", &rotation_body);
    assert!(matches!(status, 401 | 403), "{text}");
    assert!(!text.contains("--state-dir"), "{text}");

    // A superuser's rotation and reset are both refused with the remedy named. This coordinator
    // has OIDC and no API keys, so its HTTP listener takes only a JWT; the shards' API key stays
    // for the direct shard calls below.
    for body in [rotation_body.as_str(), r#"{"reset_to_startup":true}"#] {
        let (status, text) = call(&coord_addr, "POST", &k1.mint("platform_admin"), body);
        assert_eq!(status, 400, "{text}");
        assert!(text.contains("--state-dir"), "{text}");
        assert!(text.contains("No shard was changed"), "{text}");
    }

    // Nothing changed: the hook never ran, the coordinator verifier still trusts k1 only,
    // and the shard still reports its startup settings and accepts a k1 token.
    assert_eq!(hook_calls.load(Ordering::SeqCst), 0);
    assert!(is_admin(&k1, "ops").unwrap());
    assert!(is_admin(&k2, "platform_admin").is_err());
    let (status, text) = call(&shard_addr, "GET", ADMIN_KEY, "");
    assert_eq!(status, 200, "{text}");
    assert!(text.contains(r#""source":"startup""#), "{text}");
    let (status, text) = call(&shard_addr, "GET", &k1.mint("ops"), "");
    assert_eq!(status, 200, "{text}");
}

/// Send an HTTP POST with custom headers and a gzip-compressed body to test auth-before-decode.
fn http_post_gzip_headers(
    addr: &str,
    path: &str,
    headers: &[(&str, &str)],
    raw_body: &[u8],
) -> (u16, String) {
    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::time::Duration;

    let mut enc = GzEncoder::new(Vec::new(), Compression::fast());
    enc.write_all(raw_body).unwrap();
    let gz = enc.finish().unwrap();

    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_read_timeout(Some(Duration::from_secs(15))).unwrap();
    let mut extra = String::new();
    for (k, v) in headers {
        extra.push_str(&format!("{k}: {v}\r\n"));
    }
    let head = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\n{extra}Content-Type: application/json\r\nContent-Encoding: gzip\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
        gz.len()
    );
    stream.write_all(head.as_bytes()).unwrap();
    stream.write_all(&gz).unwrap();
    stream.flush().unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw);
    let text = String::from_utf8_lossy(&raw).into_owned();
    let status = text
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    (status, text)
}

/// Send an HTTP POST with gzip-compressed body to test auth-before-decode on a peer coordinator.
fn http_post_gzip(addr: &str, path: &str, token: Option<&str>, raw_body: &[u8]) -> (u16, String) {
    let bearer;
    let headers: Vec<(&str, &str)> = match token {
        Some(t) => {
            bearer = format!("Bearer {t}");
            vec![("Authorization", bearer.as_str())]
        }
        None => Vec::new(),
    };
    http_post_gzip_headers(addr, path, &headers, raw_body)
}

/// OIDC key rotation and reset posted to one coordinator replicate automatically across peer
/// coordinators attached to the Raft control plane (embedded `NetworkedRaftNode`), updating
/// their live verifiers, local state directories, and newly restarted stateless coordinators
/// without requiring per-replica POSTs. Symmetric HS256 secrets require an active `KeyRing`
/// before any shard is modified.
#[test]
fn coordinator_oidc_rotation_and_reset_replicate_across_raft_peer_replicas() {
    use std::collections::HashMap;
    use std::net::TcpListener;
    use std::time::{Duration, Instant};
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::raft::RaftRole;
    use trajectdb::cluster::raft_net::{NetworkedRaftNode, RaftNetConfig};
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::crypto::aead::KeyRing;
    use trajectdb::security::OidcVerifier;
    use trajectdb::server::http::spawn_server;

    let root = Temp::new();
    let (k1, k2) = rsa_keys();
    let startup = rsa_settings(&[&k1], &["platform_admin", "ops"]);

    let mut shard_cfg = DbConfig::new(root.0.join("shard"));
    shard_cfg.api_keys = vec![ADMIN_KEY.into()];
    shard_cfg.oidc_config = Some(startup.clone());
    let shard = spawn_server(TrajectDb::open(shard_cfg).unwrap(), "127.0.0.1:0", 4).unwrap();
    let shard_url = format!("http://{}", shard.addr);

    // Spawn a 3-node Raft control-plane cluster on free loopback ports.
    let listeners: Vec<TcpListener> = (0..3)
        .map(|_| TcpListener::bind("127.0.0.1:0").unwrap())
        .collect();
    let addrs: HashMap<u64, String> = listeners
        .iter()
        .enumerate()
        .map(|(i, l)| ((i + 1) as u64, l.local_addr().unwrap().to_string()))
        .collect();
    drop(listeners);

    let mut raft_nodes = HashMap::new();
    for id in 1..=3u64 {
        let peers: HashMap<u64, String> = addrs
            .iter()
            .filter(|&(&k, _)| k != id)
            .map(|(&k, v)| (k, v.clone()))
            .collect();
        let mut rcfg = RaftNetConfig::new(id, addrs[&id].clone(), peers);
        rcfg.persist_dir = Some(root.0.join(format!("raft_{id}")));
        rcfg.heartbeat_ms = 50;
        rcfg.election_timeout_ms = 250;
        raft_nodes.insert(id, NetworkedRaftNode::spawn(rcfg).unwrap());
    }
    let elect_deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < elect_deadline {
        let has_leader = raft_nodes.values().any(|n| {
            n.status().is_ok_and(|s| s.role == RaftRole::Leader) && n.has_fresh_quorum()
        });
        if has_leader && raft_nodes.values().all(|n| n.has_fresh_quorum()) {
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(
        raft_nodes.values().all(|n| n.has_fresh_quorum()),
        "3-node Raft cluster must reach fresh quorum"
    );

    let spawn_peer = |raft_id: u64, state_dir: Option<std::path::PathBuf>, ring_key: Option<KeyRing>| {
        let mut ring = ConsistentHashRing::new(64);
        ring.add_shard(0, vec![shard_url.clone()]);
        let verifier = Arc::new(OidcVerifier::new(Some(startup.clone())));
        let mut cfg = CoordinatorConfig::new("127.0.0.1:0");
        cfg.workers = 4;
        cfg.control_plane = Some(Arc::clone(&raft_nodes[&raft_id]));
        cfg.oidc_enabled = true;
        cfg.oidc_verifier = Some(Arc::clone(&verifier));
        cfg.oidc_startup_config = Some(startup.clone());
        cfg.oidc_settings_key_ring = ring_key.clone();
        cfg.oidc_settings_sync_dir = state_dir.clone();
        let hook_verifier = Arc::clone(&verifier);
        let hook_startup = startup.clone();
        cfg.oidc_settings_apply = Some(Arc::new(move |next: Option<OidcConfig>| {
            TrajectDb::apply_coordinator_oidc_settings(
                state_dir.as_deref(),
                &hook_verifier,
                Some(&hook_startup),
                next,
                ring_key.as_ref(),
            )
        }));
        (spawn_coordinator_with_config(ring, cfg).unwrap(), verifier)
    };

    let dir_a = root.0.join("coord_a_state");
    let dir_b = root.0.join("coord_b_state");
    std::fs::create_dir_all(&dir_a).unwrap();
    std::fs::create_dir_all(&dir_b).unwrap();
    let (coord_a, verifier_a) = spawn_peer(1, Some(dir_a.clone()), None);
    let (coord_b, verifier_b) = spawn_peer(2, Some(dir_b.clone()), None);

    // Without a KeyRing, symmetric HS256 OIDC settings are refused with 400 before any shard changes.
    let hs256_body = r#"{"issuer":"https://idp.example","audience":"trajectdb","hs256_secret":"super-secret-hs256-key-for-raft-check","admin_roles":["platform_admin"]}"#;
    let (st_unauth, _) = http_call(&coord_a.addr, "POST", "/api/v1/security/oidc", "bad-token", hs256_body);
    assert_eq!(st_unauth, 401, "unauthenticated caller must get 401, not storage refusal");
    let (st_hs_refuse, body_hs_refuse) = http_call(
        &coord_a.addr,
        "POST",
        "/api/v1/security/oidc",
        &k1.mint("platform_admin"),
        hs256_body,
    );
    assert_eq!(st_hs_refuse, 400, "unencrypted symmetric secret over Raft must be refused: {body_hs_refuse}");
    assert!(
        verifier_a.verify_jwt(&k1.mint("ops")).is_ok(),
        "refused HS256 POST must leave verifier A unchanged"
    );

    // Rotate k1 -> k2 via Coordinator A ONLY.
    let rotation = rsa_settings(&[&k2], &["platform_admin"]);
    let rotation_body = rotation.to_public_json().to_canonical_string();
    let (st_rot, body_rot) = http_call(
        &coord_a.addr,
        "POST",
        "/api/v1/security/oidc",
        &k1.mint("platform_admin"),
        &rotation_body,
    );
    assert_eq!(st_rot, 200, "rotation POST to coord A failed: {body_rot}");
    assert!(verifier_a.verify_jwt(&k1.mint("platform_admin")).is_err());
    assert!(verifier_a.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);

    // Peer Coordinator B automatically picks up the Raft-replicated rotation without a restart.
    let sync_deadline = Instant::now() + Duration::from_secs(10);
    while verifier_b.verify_jwt(&k1.mint("platform_admin")).is_ok() {
        assert!(
            Instant::now() < sync_deadline,
            "peer coordinator B did not apply Raft-replicated OIDC rotation in time"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(verifier_b.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);
    assert!(!verifier_b.verify_jwt(&k2.mint("ops")).unwrap().is_admin);

    // Peer Coordinator B enforces the rotated key on HTTP before decoding request bodies.
    let before_b_decodes = coord_b.body_decompression_count();
    let (st_old_b, text_old_b) = http_post_gzip(
        &coord_b.addr,
        "/api/v1/query",
        Some(&k1.mint("platform_admin")),
        br#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(st_old_b, 401, "peer B must reject rotated-out k1 JWT: {text_old_b}");
    assert_eq!(
        coord_b.body_decompression_count(),
        before_b_decodes,
        "peer B must not decompress body for rotated-out k1 JWT"
    );
    let (st_new_b, text_new_b) = http_post_gzip(
        &coord_b.addr,
        "/api/v1/query",
        Some(&k2.mint("platform_admin")),
        br#"{"query":"SELECT 42 AS answer"}"#,
    );
    assert_eq!(st_new_b, 200, "peer B must accept new k2 JWT: {text_new_b}");
    assert!(text_new_b.contains("42"), "{text_new_b}");

    // Peer B also persisted the replicated settings to its own local state_dir.
    assert_eq!(
        TrajectDb::coordinator_oidc_settings(&dir_b, Some(startup.clone()), None)
            .unwrap()
            .map(|c| c.to_public_json()),
        Some(rotation.to_public_json())
    );

    // A newly started stateless Coordinator C (no state_dir, startup flags still holding k1)
    // loads k2 from Raft immediately on startup before serving any traffic.
    let (coord_c, verifier_c) = spawn_peer(3, None, None);
    assert!(verifier_c.verify_jwt(&k1.mint("platform_admin")).is_err());
    assert!(verifier_c.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);

    // Reset via Coordinator B ONLY: replicates back to Coordinator A and Coordinator C.
    let (st_rst, body_rst) = http_call(
        &coord_b.addr,
        "POST",
        "/api/v1/security/oidc",
        &k2.mint("platform_admin"),
        r#"{"reset_to_startup":true}"#,
    );
    assert_eq!(st_rst, 200, "reset POST to coord B failed: {body_rst}");
    let reset_deadline = Instant::now() + Duration::from_secs(10);
    while verifier_a.verify_jwt(&k1.mint("ops")).is_err()
        || verifier_c.verify_jwt(&k1.mint("ops")).is_err()
    {
        assert!(
            Instant::now() < reset_deadline,
            "peer coordinators A and C did not apply Raft-replicated OIDC reset in time"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(verifier_a.verify_jwt(&k2.mint("platform_admin")).is_err());
    assert!(verifier_c.verify_jwt(&k2.mint("platform_admin")).is_err());

    coord_c.stop();
    coord_b.stop();
    coord_a.stop();

    // With a shared KeyRing, symmetric HS256 settings seal cleanly and replicate across peers.
    let key_ring = KeyRing::new(1, [0x42u8; 32]);
    let (enc_a, enc_va) = spawn_peer(1, None, Some(key_ring.clone()));
    let (enc_b, enc_vb) = spawn_peer(2, None, Some(key_ring));
    let (st_hs_ok, body_hs_ok) = http_call(
        &enc_a.addr,
        "POST",
        "/api/v1/security/oidc",
        &k1.mint("platform_admin"),
        hs256_body,
    );
    assert_eq!(st_hs_ok, 200, "encrypted HS256 POST over Raft failed: {body_hs_ok}");
    let hs_deadline = Instant::now() + Duration::from_secs(10);
    while enc_vb.config_summary().and_then(|v| v.get("has_hs256_secret").and_then(JsonValue::as_bool))
        != Some(true)
    {
        assert!(
            Instant::now() < hs_deadline,
            "peer B did not unseal and apply encrypted HS256 OIDC settings from Raft"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert_eq!(
        enc_va
            .config_summary()
            .and_then(|v| v.get("has_hs256_secret").and_then(JsonValue::as_bool)),
        Some(true)
    );
    enc_b.stop();
    enc_a.stop();
    for node in raft_nodes.values() {
        node.stop();
    }
    shard.stop();
}

/// Stateless coordinators watching an external Raft HTTP `/topology` + `/propose` endpoint
/// replicate OIDC rotations across replicas and recover them on restart without a local state dir.
#[test]
fn coordinator_oidc_rotation_replicates_via_external_raft_http_endpoints() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::raft_net::{ClusterCatalogCommand, ClusterCatalogStateMachine};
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
    let shard_url = format!("http://{}", shard.addr);

    // Minimal external Raft HTTP control-plane mock serving /topology and /propose.
    let catalog = Arc::new(Mutex::new(ClusterCatalogStateMachine::default()));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let raft_http_url = format!("http://{}", listener.local_addr().unwrap());
    let stop_raft = Arc::new(AtomicBool::new(false));
    let stop_raft_bg = Arc::clone(&stop_raft);
    let catalog_bg = Arc::clone(&catalog);
    let raft_thread = std::thread::spawn(move || {
        while !stop_raft_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut filled = 0usize;
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut buf[filled..]) else {
                            break None;
                        };
                        if n == 0 {
                            break None;
                        }
                        filled += n;
                        if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    };
                    let Some(hend) = header_end else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..hend]).into_owned();
                    let first = head.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let cl: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = buf[hend..filled].to_vec();
                    while body.len() < cl {
                        let mut chunk = vec![0u8; cl - body.len()];
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let (code, resp_body) = if method == "POST" && path == "/propose" {
                        match ClusterCatalogCommand::from_bytes(&body) {
                            Ok(cmd) => {
                                let mut sm = catalog_bg.lock().unwrap();
                                sm.apply(&cmd);
                                let reply = ClusterCatalogStateMachine::proposal_json(sm.epoch);
                                (200, reply.to_canonical_string())
                            }
                            Err(e) => (400, format!(r#"{{"error":"{e}"}}"#)),
                        }
                    } else if path == "/topology" {
                        let sm = catalog_bg.lock().unwrap();
                        (200, String::from_utf8(sm.to_snapshot_bytes()).unwrap())
                    } else {
                        (404, r#"{"error":"not found"}"#.into())
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let spawn_stateless = || {
        let mut ring = ConsistentHashRing::new(64);
        ring.add_shard(0, vec![shard_url.clone()]);
        let verifier = Arc::new(OidcVerifier::new(Some(startup.clone())));
        let mut cfg = CoordinatorConfig::new("127.0.0.1:0");
        cfg.workers = 4;
        cfg.raft_http_endpoints = vec![raft_http_url.clone()];
        cfg.oidc_enabled = true;
        cfg.oidc_verifier = Some(Arc::clone(&verifier));
        cfg.oidc_startup_config = Some(startup.clone());
        (spawn_coordinator_with_config(ring, cfg).unwrap(), verifier)
    };

    let (coord_a, verifier_a) = spawn_stateless();
    let (coord_b, verifier_b) = spawn_stateless();

    let rotation_body = rsa_settings(&[&k2], &["platform_admin"])
        .to_public_json()
        .to_canonical_string();
    let (st, body) = http_call(
        &coord_a.addr,
        "POST",
        "/api/v1/security/oidc",
        &k1.mint("platform_admin"),
        &rotation_body,
    );
    assert_eq!(st, 200, "stateless Raft-HTTP rotation failed: {body}");
    assert!(verifier_a.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);

    let deadline = Instant::now() + Duration::from_secs(10);
    while verifier_b.verify_jwt(&k1.mint("platform_admin")).is_ok() {
        assert!(
            Instant::now() < deadline,
            "peer coordinator B did not sync OIDC settings from external Raft /topology"
        );
        std::thread::sleep(Duration::from_millis(30));
    }
    assert!(verifier_b.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);

    // A freshly started stateless replica immediately loads k2 from /topology on startup.
    let (coord_c, verifier_c) = spawn_stateless();
    assert!(verifier_c.verify_jwt(&k1.mint("platform_admin")).is_err());
    assert!(verifier_c.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);

    coord_c.stop();
    coord_b.stop();
    coord_a.stop();
    stop_raft.store(true, Ordering::Release);
    raft_thread.join().unwrap();
    shard.stop();
}

/// Two non-Raft coordinator replicas sharing a persistent `--state-dir` synchronize live OIDC
/// updates without restart. Starting both without OIDC, posting OIDC settings to Coordinator A
/// causes Coordinator B to reload `oidc_settings.bin`, immediately activate auth-before-decode
/// on its live HTTP listener, and fail closed if the saved file is later corrupted or deleted.
#[test]
fn coordinator_oidc_syncs_across_peers_sharing_state_dir_and_activates_preauth_decode() {
    use std::time::{Duration, Instant};
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::sharding::ConsistentHashRing;
    use trajectdb::security::OidcVerifier;
    use trajectdb::server::http::spawn_server;

    let root = Temp::new();
    let (k1, k2) = rsa_keys();
    let shared_state_dir = root.0.join("shared_coord_state");
    std::fs::create_dir_all(&shared_state_dir).unwrap();

    let mut shard_cfg = DbConfig::new(root.0.join("shard"));
    shard_cfg.api_keys = vec![ADMIN_KEY.into()];
    let shard = spawn_server(TrajectDb::open(shard_cfg).unwrap(), "127.0.0.1:0", 4).unwrap();
    let shard_url = format!("http://{}", shard.addr);

    let spawn_shared_peer = || {
        let mut ring = ConsistentHashRing::new(64);
        ring.add_shard(0, vec![shard_url.clone()]);
        let verifier = Arc::new(OidcVerifier::new(None));
        let mut cfg = CoordinatorConfig::new("127.0.0.1:0");
        cfg.workers = 4;
        cfg.oidc_enabled = false;
        cfg.oidc_verifier = Some(Arc::clone(&verifier));
        cfg.oidc_settings_sync_dir = Some(shared_state_dir.clone());
        cfg.oidc_settings_poll_interval_ms = 50;
        (spawn_coordinator_with_config(ring, cfg).unwrap(), verifier)
    };

    let (coord_a, verifier_a) = spawn_shared_peer();
    let (coord_b, verifier_b) = spawn_shared_peer();
    assert!(!coord_a.state().oidc_active());
    assert!(!coord_b.state().oidc_active());

    // Enable OIDC with k2 via Coordinator A ONLY (using shard admin key before OIDC is enabled).
    let k2_body = rsa_settings(&[&k2], &["platform_admin"])
        .to_public_json()
        .to_canonical_string();
    let (st, body) = http_call(&coord_a.addr, "POST", "/api/v1/security/oidc", ADMIN_KEY, &k2_body);
    assert_eq!(st, 200, "initial OIDC POST to coord A failed: {body}");
    assert!(verifier_a.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);

    // Coordinator B automatically reloads `oidc_settings.bin` from the shared state dir.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !verifier_b.is_configured() {
        assert!(
            Instant::now() < deadline,
            "peer coordinator B did not reload OIDC settings from shared state_dir"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(coord_b.state().oidc_active());
    assert!(verifier_b.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);

    // Coordinator B immediately enforces auth-before-decode on its live HTTP listener without restart.
    let before_b = coord_b.body_decompression_count();
    for bad_token in [None, Some("invalid.jwt.token"), Some(&k1.mint("platform_admin"))] {
        let (st_bad, text_bad) = http_post_gzip(
            &coord_b.addr,
            "/api/v1/query",
            bad_token,
            br#"{"query":"SELECT 1"}"#,
        );
        assert_eq!(
            st_bad, 401,
            "peer B must reject {bad_token:?} before decode after shared state_dir sync: {text_bad}"
        );
    }
    assert_eq!(
        coord_b.body_decompression_count(),
        before_b,
        "peer B must decode 0 bodies for rejected requests"
    );
    let (st_ok, text_ok) = http_post_gzip(
        &coord_b.addr,
        "/api/v1/query",
        Some(&k2.mint("platform_admin")),
        br#"{"query":"SELECT 7 AS v"}"#,
    );
    assert_eq!(st_ok, 200, "peer B must accept synced k2 JWT: {text_ok}");
    assert!(text_ok.contains('7'), "{text_ok}");
    assert_eq!(coord_b.body_decompression_count(), before_b + 1);

    // Corrupting or deleting the shared file fails closed: peer B keeps k2, counts sync failures,
    // exports the counter on /metrics, and continues verifying credentials before decompression
    // (including rejecting invalid JWTs and bare X-ClickHouse-User headers with 0 decompressions).
    let file = shared_state_dir.join("oidc_settings.bin");
    std::fs::write(&file, b"corrupt-oidc-record").unwrap();
    assert!(coord_b.sync_oidc_settings_now().is_err());
    assert!(verifier_b.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);
    assert!(coord_b.state().oidc_sync_failures() >= 1);

    let before_corrupt_b = coord_b.body_decompression_count();
    let (st_corrupt_jwt, text_corrupt_jwt) = http_post_gzip(
        &coord_b.addr,
        "/api/v1/query",
        Some("invalid.jwt.after.corrupt"),
        br#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(st_corrupt_jwt, 401, "invalid JWT after file corruption must be 401: {text_corrupt_jwt}");
    let (st_corrupt_bare, text_corrupt_bare) = http_post_gzip_headers(
        &coord_b.addr,
        "/api/v1/query",
        &[("X-ClickHouse-User", "x")],
        br#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(st_corrupt_bare, 401, "bare X-ClickHouse-User after file corruption must be 401: {text_corrupt_bare}");
    assert_eq!(
        coord_b.body_decompression_count(),
        before_corrupt_b,
        "peer B must decode 0 bodies for rejected requests after file corruption"
    );

    std::fs::remove_file(&file).unwrap();
    assert!(coord_b.sync_oidc_settings_now().is_err());
    assert!(verifier_b.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);
    assert!(coord_b.state().oidc_active());

    let before_deleted_b = coord_b.body_decompression_count();
    let (st_del_k1, text_del_k1) = http_post_gzip(
        &coord_b.addr,
        "/api/v1/query",
        Some(&k1.mint("platform_admin")),
        br#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(st_del_k1, 401, "revoked k1 JWT after file deletion must be 401: {text_del_k1}");
    let (st_del_bare, text_del_bare) = http_post_gzip_headers(
        &coord_b.addr,
        "/api/v1/query",
        &[("X-ClickHouse-User", "x")],
        br#"{"query":"SELECT 1"}"#,
    );
    assert_eq!(st_del_bare, 401, "bare X-ClickHouse-User after file deletion must be 401: {text_del_bare}");
    assert_eq!(
        coord_b.body_decompression_count(),
        before_deleted_b,
        "peer B must decode 0 bodies for rejected requests after file deletion"
    );

    let (st_metrics, metrics_body) = http_call(&coord_b.addr, "GET", "/metrics", "", "");
    assert_eq!(st_metrics, 200, "GET /metrics on coord B failed: {metrics_body}");
    assert!(
        metrics_body.contains("trajectdb_coordinator_oidc_sync_failures_total "),
        "missing coordinator OIDC sync failure metric: {metrics_body}"
    );
    let exported_failures: u64 = metrics_body
        .lines()
        .find_map(|l| l.strip_prefix("trajectdb_coordinator_oidc_sync_failures_total "))
        .and_then(|v| v.trim().parse().ok())
        .unwrap_or(0);
    assert!(
        exported_failures >= 2,
        "expected exported oidc_sync_failures >= 2, got {exported_failures} in:\n{metrics_body}"
    );

    coord_b.stop();
    coord_a.stop();
    shard.stop();
}

/// A stale lower-epoch Raft `/topology` snapshot (for example from a lagging Raft follower)
/// carrying an older OIDC key must never roll back a coordinator that has already applied or
/// committed a newer OIDC rotation at a higher catalog epoch.
#[test]
fn coordinator_oidc_raft_sync_ignores_stale_lower_epoch_snapshots() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::{Duration, Instant};
    use trajectdb::cluster::coordinator::{spawn_coordinator_with_config, CoordinatorConfig};
    use trajectdb::cluster::raft_net::{ClusterCatalogCommand, ClusterCatalogStateMachine};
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
    let shard_url = format!("http://{}", shard.addr);

    // Mock Raft HTTP endpoint that captures every committed snapshot and can subsequently serve
    // a stale lower-epoch snapshot (simulating a lagging Raft follower).
    let current_catalog = Arc::new(Mutex::new(ClusterCatalogStateMachine::default()));
    let stale_snapshot: Arc<Mutex<Option<Vec<u8>>>> = Arc::new(Mutex::new(None));
    let serve_stale = Arc::new(AtomicBool::new(false));
    let stale_serves = Arc::new(AtomicUsize::new(0));

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let raft_http_url = format!("http://{}", listener.local_addr().unwrap());
    let stop_raft = Arc::new(AtomicBool::new(false));

    let stop_bg = Arc::clone(&stop_raft);
    let current_bg = Arc::clone(&current_catalog);
    let stale_bg = Arc::clone(&stale_snapshot);
    let serve_stale_bg = Arc::clone(&serve_stale);
    let stale_serves_bg = Arc::clone(&stale_serves);
    let raft_thread = std::thread::spawn(move || {
        while !stop_bg.load(Ordering::Acquire) {
            match listener.accept() {
                Ok((mut stream, _)) => {
                    let _ = stream.set_nonblocking(false);
                    let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
                    let mut buf = vec![0u8; 64 * 1024];
                    let mut filled = 0usize;
                    let header_end = loop {
                        let Ok(n) = stream.read(&mut buf[filled..]) else {
                            break None;
                        };
                        if n == 0 {
                            break None;
                        }
                        filled += n;
                        if let Some(pos) = buf[..filled].windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    };
                    let Some(hend) = header_end else {
                        continue;
                    };
                    let head = String::from_utf8_lossy(&buf[..hend]).into_owned();
                    let first = head.lines().next().unwrap_or("");
                    let mut parts = first.split_whitespace();
                    let method = parts.next().unwrap_or("");
                    let path = parts.next().unwrap_or("");
                    let cl: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.trim()
                                .eq_ignore_ascii_case("content-length")
                                .then(|| v.trim().parse::<usize>().ok())
                                .flatten()
                        })
                        .unwrap_or(0);
                    let mut body = buf[hend..filled].to_vec();
                    while body.len() < cl {
                        let mut chunk = vec![0u8; cl - body.len()];
                        match stream.read(&mut chunk) {
                            Ok(0) | Err(_) => break,
                            Ok(n) => body.extend_from_slice(&chunk[..n]),
                        }
                    }
                    let (code, resp_body) = if method == "POST" && path == "/propose" {
                        match ClusterCatalogCommand::from_bytes(&body) {
                            Ok(cmd) => {
                                let mut sm = current_bg.lock().unwrap();
                                sm.apply(&cmd);
                                let reply = ClusterCatalogStateMachine::proposal_json(sm.epoch);
                                (200, reply.to_canonical_string())
                            }
                            Err(e) => (400, format!(r#"{{"error":"{e}"}}"#)),
                        }
                    } else if path == "/topology" {
                        if serve_stale_bg.load(Ordering::Acquire)
                            && let Some(bytes) = stale_bg.lock().unwrap().clone()
                        {
                            stale_serves_bg.fetch_add(1, Ordering::AcqRel);
                            (200, String::from_utf8(bytes).unwrap())
                        } else {
                            let sm = current_bg.lock().unwrap();
                            (200, String::from_utf8(sm.to_snapshot_bytes()).unwrap())
                        }
                    } else {
                        (404, r#"{"error":"not found"}"#.into())
                    };
                    let resp = format!(
                        "HTTP/1.1 {code} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
                        resp_body.len()
                    );
                    let _ = stream.write_all(resp.as_bytes());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });

    let spawn_peer = || {
        let mut ring = ConsistentHashRing::new(64);
        ring.add_shard(0, vec![shard_url.clone()]);
        let verifier = Arc::new(OidcVerifier::new(Some(startup.clone())));
        let mut cfg = CoordinatorConfig::new("127.0.0.1:0");
        cfg.workers = 4;
        cfg.raft_http_endpoints = vec![raft_http_url.clone()];
        cfg.oidc_enabled = true;
        cfg.oidc_verifier = Some(Arc::clone(&verifier));
        cfg.oidc_startup_config = Some(startup.clone());
        (spawn_coordinator_with_config(ring, cfg).unwrap(), verifier)
    };

    let (coord_a, verifier_a) = spawn_peer();
    let (coord_b, verifier_b) = spawn_peer();

    // Epoch 1: publish settings holding k1 into Raft, and snapshot that epoch-1 topology as stale.
    let k1_body = startup.to_public_json().to_canonical_string();
    let (st1, body1) = http_call(
        &coord_a.addr,
        "POST",
        "/api/v1/security/oidc",
        &k1.mint("platform_admin"),
        &k1_body,
    );
    assert_eq!(st1, 200, "epoch-1 POST failed: {body1}");
    let epoch1_bytes = current_catalog.lock().unwrap().to_snapshot_bytes();
    assert_eq!(current_catalog.lock().unwrap().epoch, 1);
    *stale_snapshot.lock().unwrap() = Some(epoch1_bytes);

    // Epoch 2: rotate k1 -> k2 via Coordinator A and wait for Coordinator B to sync epoch 2.
    let k2_body = rsa_settings(&[&k2], &["platform_admin"])
        .to_public_json()
        .to_canonical_string();
    let (st2, body2) = http_call(
        &coord_a.addr,
        "POST",
        "/api/v1/security/oidc",
        &k1.mint("platform_admin"),
        &k2_body,
    );
    assert_eq!(st2, 200, "epoch-2 rotation POST failed: {body2}");
    assert_eq!(current_catalog.lock().unwrap().epoch, 2);

    let sync_deadline = Instant::now() + Duration::from_secs(10);
    while verifier_b.verify_jwt(&k1.mint("platform_admin")).is_ok() {
        assert!(
            Instant::now() < sync_deadline,
            "peer B did not sync epoch-2 k2 rotation"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
    assert!(verifier_b.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);

    // Now switch /topology to serve the stale epoch-1 snapshot (containing revoked k1) and
    // trigger both explicit syncs and background poll ticks on both coordinators.
    serve_stale.store(true, Ordering::Release);
    assert!(!coord_a.sync_oidc_settings_now().unwrap());
    assert!(!coord_b.sync_oidc_settings_now().unwrap());
    let poll_deadline = Instant::now() + Duration::from_secs(5);
    while stale_serves.load(Ordering::Acquire) < 4 {
        assert!(
            Instant::now() < poll_deadline,
            "expected coordinators to observe stale /topology snapshots"
        );
        std::thread::sleep(Duration::from_millis(30));
    }

    // Neither coordinator may roll back to revoked k1, and stale snapshots must not count as errors.
    assert!(verifier_a.verify_jwt(&k1.mint("platform_admin")).is_err());
    assert!(verifier_a.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);
    assert!(verifier_b.verify_jwt(&k1.mint("platform_admin")).is_err());
    assert!(verifier_b.verify_jwt(&k2.mint("platform_admin")).unwrap().is_admin);
    assert_eq!(coord_a.state().oidc_sync_failures(), 0);
    assert_eq!(coord_b.state().oidc_sync_failures(), 0);

    coord_b.stop();
    coord_a.stop();
    stop_raft.store(true, Ordering::Release);
    raft_thread.join().unwrap();
    shard.stop();
}
