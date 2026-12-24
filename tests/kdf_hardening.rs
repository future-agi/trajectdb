//! Standard password-KDF hardening & backward-compatibility coverage:
//! 1. Two `LocalKmsProvider` instances built from the same secret on two fresh data dirs get
//!    independent 16-byte OS-RNG salts and cannot unwrap each other's DEKs.
//! 2. `CREATE/ROTATE ENCRYPTION KEY ... FROM SECRET` on two fresh DBs produces distinct key bytes
//!    (random 16-byte OS-RNG salt per key/rotation, `PBKDF2-HMAC-SHA256 >= 600,000` rounds).
//! 3. `AppleKeychainKmsProvider::new_portable` and `new_portable_persisted` use
//!    `PBKDF2-HMAC-SHA256 >= 600,000` rounds with random 16-byte salts, persist KDF metadata
//!    (`TAKC2`), reject cross-install unwrap, and upgrade legacy pre-fix persisted files on open.
//! 4. Edge `set_encryption_passphrase`, `traject_edge_set_encryption_passphrase` and the
//!    flight-recorder `EdgeEncryptionKey::from_passphrase` use `PBKDF2-HMAC-SHA256` with at least
//!    600,000 rounds (lower requests are raised to it) and `MIN_KDF_SALT_LEN >= 16`.
//! 5. Legacy pre-fix `kms/envelopes.json` (fixed-salt HKDF, no `"kdf"` metadata) and legacy
//!    `FROM SECRET` named keys still open and decrypt cleanly across restarts.

use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use hkdf::Hkdf;
use sha2::Sha256;

use trajectdb::codec::base64::{base64_decode, base64_encode, hex_encode};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::{
    CipherSuite, KeyRing, derive_key_from_secret, derive_key_hardened_passphrase,
    encrypt_aead_with_kid, encrypt_aead_with_suite, hkdf_sha512_derive_256,
};
use trajectdb::crypto::blake3::{
    PASSWORD_KDF_ID_PBKDF2_SHA256, PASSWORD_KDF_MIN_SALT_LEN, PBKDF2_SHA256_MIN_ITERATIONS,
    pbkdf2_hmac_sha256,
};
use trajectdb::crypto::xchacha20::{
    DEFAULT_KDF_ROUNDS, MIN_KDF_SALT_LEN, derive_edge_key_from_passphrase,
    derive_edge_key_from_passphrase_legacy_blake3,
};
use trajectdb::edge::{
    EDGE_ENCRYPTED_FLAG_KDF_BLOCK, EDGE_ENCRYPTED_HEADER_BYTES, EDGE_KDF_BLOCK_FIXED_BYTES,
    EDGE_KDF_ID_PBKDF2_SHA256, EDGE_KDF_MAX_ROUNDS, TrajectEdgeDb,
};
use trajectdb::edge_flight_recorder::EdgeEncryptionKey;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::query::executor::NAMED_KEY_SECRET_KDF_ITERATIONS;
use trajectdb::security::enterprise::{
    AppleKeychainKmsProvider, KmsEnvelopeManager, KmsProvider, LocalKmsProvider,
};
use trajectdb::{DbError, Span, SpanId, SpanKind, SpanStatus, TraceId};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tra153-{tag}-{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

#[test]
fn local_kms_same_secret_two_fresh_dirs_cannot_unwrap_each_others_dek() {
    let dir_a = temp_dir("local-a");
    let dir_b = temp_dir("local-b");
    let secret = "hunter2";

    let kms_a = Arc::new(LocalKmsProvider::from_secret(secret));
    let kms_b = Arc::new(LocalKmsProvider::from_secret(secret));

    let kdf_a = kms_a.kdf_params().expect("LocalKmsProvider must record KDF params");
    let kdf_b = kms_b.kdf_params().expect("LocalKmsProvider must record KDF params");
    assert_eq!(kdf_a.algorithm, PASSWORD_KDF_ID_PBKDF2_SHA256);
    assert!(kdf_a.iterations >= PBKDF2_SHA256_MIN_ITERATIONS);
    assert!(kdf_a.salt.len() >= PASSWORD_KDF_MIN_SALT_LEN);
    assert_ne!(kdf_a.salt, kdf_b.salt, "fresh LocalKmsProvider salts must be unique");

    let env_a_path = dir_a.join("kms").join("envelopes.json");
    let env_b_path = dir_b.join("kms").join("envelopes.json");
    let mgr_a = KmsEnvelopeManager::open(kms_a.clone(), "k1", &env_a_path, Duration::from_secs(60))
        .unwrap();
    let _mgr_b = KmsEnvelopeManager::open(kms_b.clone(), "k1", &env_b_path, Duration::from_secs(60))
        .unwrap();

    // Extract wrapped DEK ciphertext from dir_a/kms/envelopes.json and verify dir_b's provider cannot unwrap it.
    let doc_a = json::parse(&fs::read_to_string(&env_a_path).unwrap()).unwrap();
    assert!(
        doc_a.get("kdf").and_then(|v| v.as_object()).is_some(),
        "envelopes.json must persist KDF metadata"
    );
    let wrapped_a_b64 = doc_a
        .get("envelopes")
        .and_then(|v| v.as_array())
        .and_then(|arr| arr.first())
        .and_then(|e| e.get("wrapped_b64"))
        .and_then(|v| v.as_str())
        .unwrap();
    let wrapped_a = base64_decode(wrapped_a_b64).unwrap();
    assert!(
        kms_b.decrypt_data_key("k1", &wrapped_a).is_err(),
        "LocalKmsProvider on fresh dir B must NOT unwrap dir A's DEK even with the same secret"
    );

    // Reopening dir_a with a fresh LocalKmsProvider::from_secret(secret) binds stored KDF metadata & succeeds!
    let (kid_a, dek_a) = mgr_a.active_dek().unwrap();
    let kms_a_reopen = Arc::new(LocalKmsProvider::from_secret(secret));
    let mgr_a_reopen = KmsEnvelopeManager::open(
        kms_a_reopen,
        "k1",
        &env_a_path,
        Duration::from_secs(60),
    )
    .unwrap();
    assert_eq!(mgr_a_reopen.get_dek(kid_a).unwrap(), dek_a);

    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

#[test]
fn create_and_rotate_encryption_key_from_secret_produces_distinct_keys_per_db() {
    let dir_a = temp_dir("named-a");
    let dir_b = temp_dir("named-b");
    let master = [0x42u8; 32];

    let kr_a = KeyRing::new(1, master);
    let kr_b = KeyRing::new(1, master);
    let mut cfg_a = DbConfig::new(&dir_a);
    cfg_a.key_ring = Some(kr_a.clone());
    let db_a = TrajectDb::open(cfg_a).unwrap();
    let mut cfg_b = DbConfig::new(&dir_b);
    cfg_b.key_ring = Some(kr_b.clone());
    let db_b = TrajectDb::open(cfg_b).unwrap();

    db_a.query("CREATE ENCRYPTION KEY 'pii' FROM SECRET 'hunter2'")
        .unwrap();
    db_b.query("CREATE ENCRYPTION KEY 'pii' FROM SECRET 'hunter2'")
        .unwrap();

    // Encrypt the exact same plaintext with named key 'pii' on DB A and verify DB B's 'pii' key cannot decrypt it!
    let sealed_a = kr_a.encrypt_named("pii", b"aad", b"sensitive-pii-value").unwrap();
    assert!(
        kr_b.decrypt_named("pii", b"aad", &sealed_a).is_err(),
        "CREATE ENCRYPTION KEY 'pii' FROM SECRET 'hunter2' on two fresh DBs must yield distinct key bytes"
    );

    // ROTATE with the exact same passphrase must also yield a distinct key version (fresh 16B salt).
    let fp1 = kr_a.named_key_public_fingerprint("pii").unwrap();
    let sealed_v1 = kr_a.encrypt_named("pii", b"aad", b"v1").unwrap();
    db_a.query("ROTATE ENCRYPTION KEY 'pii' FROM SECRET 'hunter2'")
        .unwrap();
    let fp2 = kr_a.named_key_public_fingerprint("pii").unwrap();
    let sealed_v2 = kr_a.encrypt_named("pii", b"aad", b"v2").unwrap();
    assert_eq!(kr_a.decrypt_named("pii", b"aad", &sealed_v1).unwrap(), b"v1");
    assert_eq!(kr_a.decrypt_named("pii", b"aad", &sealed_v2).unwrap(), b"v2");
    assert_ne!(fp1, fp2, "ROTATE FROM SECRET with identical passphrase must use a fresh random salt");

    drop(db_a);
    drop(db_b);
    let _ = fs::remove_dir_all(&dir_a);
    let _ = fs::remove_dir_all(&dir_b);
}

/// FROM SECRET key versions keep their KDF id, iteration count and random salt in the sealed
/// named-key vault, per version, across a restart. Random (CSPRNG) keys record none.
#[test]
fn from_secret_named_keys_store_kdf_id_params_and_salt_per_version() {
    let dir = temp_dir("named-kdf-meta");
    let master = [0x37u8; 32];
    let (salt_v1, salt_v2) = {
        let kr = KeyRing::new(1, master);
        let mut cfg = DbConfig::new(&dir);
        cfg.key_ring = Some(kr.clone());
        let db = TrajectDb::open(cfg).unwrap();
        db.query("CREATE ENCRYPTION KEY 'pii' FROM SECRET 'hunter2'").unwrap();
        db.query("ROTATE ENCRYPTION KEY 'pii' FROM SECRET 'hunter2'").unwrap();
        db.query("CREATE ENCRYPTION KEY 'rnd'").unwrap();

        let v1 = kr.named_key_kdf("pii", 1).unwrap().expect("v1 must record its KDF");
        let v2 = kr.named_key_kdf("pii", 2).unwrap().expect("v2 must record its KDF");
        for kdf in [&v1, &v2] {
            assert_eq!(kdf.algorithm, PASSWORD_KDF_ID_PBKDF2_SHA256);
            assert_eq!(kdf.iterations, NAMED_KEY_SECRET_KDF_ITERATIONS);
            assert!(kdf.iterations >= PBKDF2_SHA256_MIN_ITERATIONS);
            assert!(kdf.salt.len() >= PASSWORD_KDF_MIN_SALT_LEN);
        }
        assert_ne!(v1.salt, v2.salt, "each FROM SECRET version needs its own salt");
        assert!(kr.named_key_kdf("rnd", 1).unwrap().is_none());
        // The record matches the stored key: re-deriving with it reproduces the active
        // version 2, which sealed this envelope.
        let sealed = kr.encrypt_named("pii", b"aad", b"x").unwrap();
        drop(db);
        let probe = KeyRing::new(1, master);
        probe.register_named_key("pii", [0x01u8; 32]).unwrap();
        let probe_kid = probe
            .rotate_named_key(
                "pii",
                pbkdf2_hmac_sha256(b"hunter2", &v2.salt, v2.iterations),
            )
            .unwrap();
        assert_eq!(probe_kid, 2);
        assert_eq!(probe.decrypt_named("pii", b"aad", &sealed).unwrap(), b"x");
        (v1.salt, v2.salt)
    };

    // Reopen with a fresh ring: the vault round-trips the records.
    let kr2 = KeyRing::new(1, master);
    let mut cfg2 = DbConfig::new(&dir);
    cfg2.key_ring = Some(kr2.clone());
    let db2 = TrajectDb::open(cfg2).unwrap();
    assert_eq!(kr2.named_key_kdf("pii", 1).unwrap().unwrap().salt, salt_v1);
    assert_eq!(kr2.named_key_kdf("pii", 2).unwrap().unwrap().salt, salt_v2);
    assert!(kr2.named_key_kdf("rnd", 1).unwrap().is_none());
    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn apple_keychain_portable_kdf_metadata_isolation_and_legacy_upgrade() {
    let dir = temp_dir("apple-kc");
    let store_a = dir.join("store_a.bin");
    let store_b = dir.join("store_b.bin");

    // 1. Two in-memory portable instances use PBKDF2 >= 600,000 rounds & distinct 16B salts.
    let mem_a = AppleKeychainKmsProvider::new_portable("com.trajectdb.test", "hunter2").unwrap();
    let mem_b = AppleKeychainKmsProvider::new_portable("com.trajectdb.test", "hunter2").unwrap();
    let ka = mem_a.kdf_params().unwrap();
    let kb = mem_b.kdf_params().unwrap();
    assert_eq!(ka.algorithm, PASSWORD_KDF_ID_PBKDF2_SHA256);
    assert!(ka.iterations >= PBKDF2_SHA256_MIN_ITERATIONS);
    assert!(ka.salt.len() >= PASSWORD_KDF_MIN_SALT_LEN);
    assert_ne!(ka.salt, kb.salt);

    // 2. Persisted store writes TAKC2 header + reopens cleanly with same secret, fails with wrong secret.
    let p_a = AppleKeychainKmsProvider::new_portable_persisted(
        "com.trajectdb.persist",
        "hunter2",
        &store_a,
    )
    .unwrap();
    let (dek_a, wrapped_a) = p_a.generate_data_key("dek-1").unwrap();
    let raw_a = fs::read(&store_a).unwrap();
    assert!(raw_a.starts_with(b"TAKC2"), "persisted store must start with TAKC2 KDF header");

    let p_b = AppleKeychainKmsProvider::new_portable_persisted(
        "com.trajectdb.persist",
        "hunter2",
        &store_b,
    )
    .unwrap();
    let _ = p_b.generate_data_key("dek-1").unwrap();
    assert_ne!(p_a.kdf_params().unwrap().salt, p_b.kdf_params().unwrap().salt);
    assert!(p_b.decrypt_data_key("dek-1", &wrapped_a).is_err());

    let p_a_reopen = AppleKeychainKmsProvider::new_portable_persisted(
        "com.trajectdb.persist",
        "hunter2",
        &store_a,
    )
    .unwrap();
    assert_eq!(p_a_reopen.decrypt_data_key("dek-1", &wrapped_a).unwrap(), dek_a);
    assert!(
        AppleKeychainKmsProvider::new_portable_persisted(
            "com.trajectdb.persist",
            "wrong-secret",
            &store_a,
        )
        .is_err()
    );

    // 3. Legacy pre-fix persisted store (no TAKC2 header, fixed-salt HKDF) opens & upgrades to TAKC2!
    let legacy_path = dir.join("legacy_store.bin");
    let legacy_kek_item = [0x7Au8; 32];
    let mut legacy_seed = derive_key_from_secret("legacy-apple-secret");
    let legacy_root = hkdf_sha512_derive_256(
        &legacy_seed,
        b"trajectdb-apple-keychain-portable-v1",
        b"com.trajectdb.legacy",
    );
    legacy_seed.fill(0);
    let mut items_map = BTreeMap::new();
    items_map.insert("legacy-key".into(), JsonValue::String(hex_encode(&legacy_kek_item)));
    let pt = JsonValue::Object(items_map).to_canonical_string().into_bytes();
    let legacy_sealed = encrypt_aead_with_suite(
        1,
        CipherSuite::AppleDataProtectionHybrid,
        &legacy_root,
        b"apple-keychain-store:com.trajectdb.legacy",
        &pt,
    )
    .unwrap();
    fs::write(&legacy_path, &legacy_sealed).unwrap();

    let upgraded = AppleKeychainKmsProvider::new_portable_persisted(
        "com.trajectdb.legacy",
        "legacy-apple-secret",
        &legacy_path,
    )
    .unwrap();
    assert!(
        fs::read(&legacy_path).unwrap().starts_with(b"TAKC2"),
        "opening a legacy Apple Keychain store must upgrade it on disk to TAKC2 PBKDF2"
    );
    let (dek_leg, wrap_leg) = upgraded.generate_data_key("legacy-key").unwrap();
    assert_eq!(upgraded.decrypt_data_key("legacy-key", &wrap_leg).unwrap(), dek_leg);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn all_paths_enforce_minimum_kdf_parameters_and_edge_uses_pbkdf2() {
    const {
        assert!(PBKDF2_SHA256_MIN_ITERATIONS >= 600_000);
        assert!(PASSWORD_KDF_MIN_SALT_LEN >= 16);
        assert!(NAMED_KEY_SECRET_KDF_ITERATIONS >= 600_000);
        assert!(DEFAULT_KDF_ROUNDS >= 600_000);
        assert!(MIN_KDF_SALT_LEN >= 16);
    }

    // Edge derive_edge_key_from_passphrase must match standard RFC 2898 PBKDF2-HMAC-SHA256 at
    // the 600,000-round minimum. A caller cannot ask for fewer rounds: the old 1,000-round floor
    // and a request one round short of the minimum both derive the minimum-round key.
    let salt16 = b"0123456789abcdef";
    let k_std = pbkdf2_hmac_sha256(b"edge-secret", salt16, PBKDF2_SHA256_MIN_ITERATIONS);
    assert_eq!(derive_edge_key_from_passphrase(b"edge-secret", salt16, 0), k_std);
    for weak_rounds in [1_000, PBKDF2_SHA256_MIN_ITERATIONS - 1] {
        assert_eq!(
            derive_edge_key_from_passphrase(b"edge-secret", salt16, weak_rounds),
            k_std,
            "edge passphrase KDF must raise {weak_rounds} rounds to the 600,000-round minimum"
        );
    }

    // Flight-recorder clip keys: EdgeEncryptionKey::from_passphrase applies the same minimum.
    let clip_key = EdgeEncryptionKey::from_passphrase(b"edge-secret", salt16, 1_000).unwrap();
    assert_eq!(
        clip_key,
        EdgeEncryptionKey::from_bytes(k_std),
        "EdgeEncryptionKey::from_passphrase must not derive with fewer than 600,000 rounds"
    );
    assert!(EdgeEncryptionKey::from_passphrase(b"edge-secret", b"8bytes!!", 0).is_err());

    // Edge set_encryption_passphrase rejects < 16-byte salts (e.g. 8-byte salt) and accepts >= 16 bytes.
    let mut edb = TrajectEdgeDb::new();
    assert!(
        edb.set_encryption_passphrase("strong-passphrase", b"12345678")
            .is_err(),
        "edge set_encryption_passphrase must reject salts shorter than 16 bytes"
    );
    edb.set_encryption_passphrase("strong-passphrase", salt16)
        .expect("edge set_encryption_passphrase must succeed with 16-byte salt");
    assert!(edb.is_encrypted());

    // The key set_encryption_passphrase activates (also reached through the C ABI
    // traject_edge_set_encryption_passphrase and the JNI wrapper) is the 600,000-round
    // PBKDF2 key: the saved file opens with it and not with a 4,096-round key.
    let dir = temp_dir("edge-min-rounds");
    let path = dir.join("passphrase.tedge");
    edb.save_snapshot(&path).unwrap();
    let set_key = pbkdf2_hmac_sha256(b"strong-passphrase", salt16, PBKDF2_SHA256_MIN_ITERATIONS);
    let reopened = TrajectEdgeDb::open_encrypted(&path, set_key)
        .expect("set_encryption_passphrase must derive with 600,000 PBKDF2 rounds");
    assert!(reopened.is_encrypted());
    let weak_key = pbkdf2_hmac_sha256(b"strong-passphrase", salt16, 4_096);
    assert!(TrajectEdgeDb::open_encrypted(&path, weak_key).is_err());
    drop(reopened);
    let _ = fs::remove_dir_all(&dir);
}

/// Documented migration path for edge files encrypted with a passphrase by a build that used
/// iterated BLAKE3 (with an 8-byte salt those builds accepted): the new PBKDF2 derivation does
/// not open them, the legacy helper does, and `set_encryption_passphrase` re-keys them.
#[test]
fn legacy_blake3_edge_passphrase_file_reopens_and_rekeys_to_pbkdf2() {
    let dir = temp_dir("edge-legacy");
    let path = dir.join("legacy.tedge");
    let legacy_salt = b"8bytes!!";
    let legacy_key = derive_edge_key_from_passphrase_legacy_blake3(b"old-pass", legacy_salt, 0);
    let mut old = TrajectEdgeDb::new();
    old.set_encryption_key(legacy_key).unwrap();
    old.save_snapshot(&path).unwrap();
    drop(old);

    let pbkdf2_same_inputs =
        derive_edge_key_from_passphrase(b"old-pass", legacy_salt, DEFAULT_KDF_ROUNDS);
    assert!(TrajectEdgeDb::open_encrypted(&path, pbkdf2_same_inputs).is_err());

    // The legacy helper keeps the old 1,000-round floor, not the new 600,000-round PBKDF2
    // minimum, so a file sealed with an explicit low round count still re-derives.
    let legacy_1k = derive_edge_key_from_passphrase_legacy_blake3(b"old-pass", legacy_salt, 1_000);
    assert_eq!(
        derive_edge_key_from_passphrase_legacy_blake3(b"old-pass", legacy_salt, 1),
        legacy_1k
    );
    assert_ne!(
        derive_edge_key_from_passphrase_legacy_blake3(b"old-pass", legacy_salt, 2_000),
        legacy_1k
    );

    let mut reopened = TrajectEdgeDb::open_encrypted(&path, legacy_key)
        .expect("legacy BLAKE3-derived key must still open pre-fix edge data");
    let new_salt = b"0123456789abcdef";
    reopened.set_encryption_passphrase("old-pass", new_salt).unwrap();
    let path2 = dir.join("rekeyed.tedge");
    reopened.save_snapshot(&path2).unwrap();
    drop(reopened);

    assert!(TrajectEdgeDb::open_encrypted(&path2, legacy_key).is_err());
    let rekeyed = derive_edge_key_from_passphrase(b"old-pass", new_salt, DEFAULT_KDF_ROUNDS);
    let migrated = TrajectEdgeDb::open_encrypted(&path2, rekeyed)
        .expect("re-keyed edge data must open with the PBKDF2 key");
    assert!(migrated.is_encrypted());
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn legacy_pre_fix_local_kms_and_from_secret_data_dir_reopens_and_decrypts() {
    let dir = temp_dir("legacy-reopen");
    let kms_dir = dir.join("kms");
    fs::create_dir_all(&kms_dir).unwrap();

    // Construct a legacy pre-fix `kms/envelopes.json` exactly as written before the fix:
    // master key derived via fixed-salt HKDF `derive_key_from_secret("legacy-local-secret")`,
    // NO `"kdf"` field in `envelopes.json`.
    let legacy_secret = "legacy-local-secret";
    let legacy_master = derive_key_from_secret(legacy_secret);
    let hk = Hkdf::<Sha256>::new(Some(b"trajectdb-local-kms-kek-v1"), &legacy_master);
    let mut info = Vec::new();
    info.extend_from_slice(&1u32.to_le_bytes());
    info.extend_from_slice(b"legacy-key-id");
    let mut legacy_kek = [0u8; 32];
    hk.expand(&info, &mut legacy_kek).unwrap();

    let dek_v1 = [0x33u8; 32];
    let wrapped_v1 = encrypt_aead_with_kid(1, &legacy_kek, b"legacy-key-id", &dek_v1).unwrap();
    let legacy_env_json = format!(
        r#"{{"active_kid":1,"envelopes":[{{"created_ns":1,"key_id":"legacy-key-id","kid":1,"provider":"local","wrapped_b64":"{}"}}]}}"#,
        base64_encode(&wrapped_v1)
    );
    fs::write(kms_dir.join("envelopes.json"), legacy_env_json).unwrap();

    // Seed a span + legacy FROM SECRET named key under that legacy DEK, then close & reopen!
    let tid = TraceId::new_random();
    {
        let mut cfg = DbConfig::new(&dir);
        cfg.kms_provider = Some(Arc::new(LocalKmsProvider::from_secret(legacy_secret)));
        cfg.kms_key_id = Some("legacy-key-id".into());
        let db = TrajectDb::open(cfg).expect("legacy local KMS data dir must open cleanly");

        let now = now_unix_nanos();
        db.ingest_spans(vec![Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            name: "legacy-kms-span".into(),
            start_ns: now,
            end_ns: now + 10,
            status: SpanStatus::Ok,
            ..Span::default()
        }])
        .unwrap();

        // Register a legacy FROM SECRET key (derived with old name-salted helper) as it existed pre-fix.
        let legacy_named = derive_key_hardened_passphrase(
            "old-pass",
            b"trajectdb-named-key:legacy_pii",
            8,
        );
        db.create_named_encryption_key_with_cipher(
            "legacy_pii",
            legacy_named,
            CipherSuite::Aes256Gcm,
        )
        .unwrap();
        db.query("CREATE TABLE t_leg (id Int64, s String ENCRYPTED WITH KEY 'legacy_pii') ENGINE = MergeTree ORDER BY id")
            .unwrap();
        db.query("INSERT INTO t_leg VALUES (1, 'legacy-secret-row')").unwrap();
        db.custom_tables().flush_table("t_leg").unwrap();

        // Rotate KMS DEK -> writes kid=2 with PBKDF2-HMAC-SHA256 + persists `"kdf"` metadata while retaining legacy kid=1!
        db.rotate_kms_key("test-admin").unwrap();
        db.flush().unwrap();
    }

    // Reopen after restart -> BOTH legacy kid=1 data AND legacy named key data decrypt cleanly!
    let mut cfg2 = DbConfig::new(&dir);
    cfg2.kms_provider = Some(Arc::new(LocalKmsProvider::from_secret(legacy_secret)));
    cfg2.kms_key_id = Some("legacy-key-id".into());
    let db2 = TrajectDb::open(cfg2).expect("reopen after legacy->PBKDF2 upgrade must succeed");
    let spans_q = db2.query("SELECT name FROM spans").unwrap();
    assert_eq!(spans_q.rows.len(), 1);
    assert_eq!(spans_q.rows[0][0].as_str(), Some("legacy-kms-span"));

    let leg_q = db2.query("SELECT s FROM t_leg").unwrap();
    assert_eq!(leg_q.rows.len(), 1);
    assert_eq!(leg_q.rows[0][0].as_str(), Some("legacy-secret-row"));

    let env_doc = json::parse(&fs::read_to_string(kms_dir.join("envelopes.json")).unwrap()).unwrap();
    let kdf_obj = env_doc.get("kdf").expect("kdf metadata in envelopes.json");
    assert_eq!(
        kdf_obj.get("algorithm").and_then(|v| v.as_str()),
        Some(PASSWORD_KDF_ID_PBKDF2_SHA256)
    );
    assert!(
        kdf_obj.get("iterations").and_then(|v| v.as_u64()).unwrap()
            >= PBKDF2_SHA256_MIN_ITERATIONS as u64
    );

    drop(db2);
    let _ = fs::remove_dir_all(&dir);
}

/// Edge format level 1 (the default) keeps the `TEDE` layout earlier releases read: version 1,
/// flags 0 and a 32-byte header, with no KDF parameters in the file. Passphrase-only open and
/// generated salts are refused at this level, because the file would hold no salt.
#[test]
fn edge_level1_passphrase_snapshot_keeps_previous_release_layout() {
    let salt16 = b"0123456789abcdef";
    let mut edb = TrajectEdgeDb::new();
    assert_eq!(edb.edge_format_level(), 1);
    let blob = edb.put_blob(b"level-one-payload").unwrap();
    edb.set_encryption_passphrase("strong-passphrase", salt16).unwrap();
    assert!(edb.encryption_kdf_params().is_none());

    let bytes = edb.to_bytes().unwrap();
    assert_eq!(&bytes[0..4], b"TEDE");
    assert_eq!(&bytes[4..6], &1u16.to_le_bytes());
    assert_eq!(&bytes[6..8], &[0u8, 0u8], "level 1 must not set any TEDE flag");
    assert!(matches!(
        TrajectEdgeDb::from_snapshot_bytes_with_passphrase(&bytes, "strong-passphrase"),
        Err(DbError::InvalidArgument(_))
    ));
    let key = pbkdf2_hmac_sha256(b"strong-passphrase", salt16, PBKDF2_SHA256_MIN_ITERATIONS);
    let reopened = TrajectEdgeDb::from_snapshot_bytes_with_key(&bytes, Some(key)).unwrap();
    assert_eq!(reopened.get_blob(&blob).unwrap(), b"level-one-payload");
    assert_eq!(reopened.edge_format_level(), 1);
    assert!(reopened.encryption_kdf_params().is_none());

    assert!(matches!(
        TrajectEdgeDb::new().set_encryption_passphrase_with_generated_salt("strong-passphrase"),
        Err(DbError::InvalidArgument(_))
    ));
    for level in [0u8, 3] {
        assert!(matches!(
            TrajectEdgeDb::new().set_edge_format_level(level),
            Err(DbError::InvalidArgument(_))
        ));
    }
}

/// At edge format level 2 the snapshot carries a KDF block with the KDF id, round count and a
/// salt the SDK generated, so the passphrase alone opens it. Reopened handles keep writing the
/// block; a raw key replaces the KDF parameters and its snapshots carry no block.
#[test]
fn edge_level2_generated_salt_opens_with_passphrase_only() {
    let dir = temp_dir("edge-kdf-block");
    let path = dir.join("kdf-block.tedge");
    let mut edb = TrajectEdgeDb::new();
    edb.set_edge_format_level(2).unwrap();
    let blob = edb.put_blob(b"level-two-payload").unwrap();
    edb.set_encryption_passphrase_with_generated_salt("strong-passphrase")
        .unwrap();
    let params = edb
        .encryption_kdf_params()
        .cloned()
        .expect("level 2 records the KDF parameters");
    assert_eq!(params.kdf_id, EDGE_KDF_ID_PBKDF2_SHA256);
    assert_eq!(params.rounds, DEFAULT_KDF_ROUNDS);
    assert_eq!(params.salt.len(), MIN_KDF_SALT_LEN);
    edb.save_snapshot(&path).unwrap();

    let raw = fs::read(&path).unwrap();
    assert_eq!(&raw[0..4], b"TEDE");
    assert_eq!(&raw[6..8], &EDGE_ENCRYPTED_FLAG_KDF_BLOCK.to_le_bytes());
    let block = &raw[EDGE_ENCRYPTED_HEADER_BYTES..];
    assert_eq!(&block[0..4], b"TKDF");
    assert_eq!(
        &block[EDGE_KDF_BLOCK_FIXED_BYTES..EDGE_KDF_BLOCK_FIXED_BYTES + params.salt.len()],
        params.salt.as_slice()
    );

    let reopened = TrajectEdgeDb::open_with_passphrase(&path, "strong-passphrase").unwrap();
    assert_eq!(reopened.get_blob(&blob).unwrap(), b"level-two-payload");
    assert_eq!(reopened.edge_format_level(), 2);
    assert_eq!(reopened.encryption_kdf_params(), Some(&params));
    let resaved = reopened.to_bytes().unwrap();
    assert_eq!(&resaved[6..8], &EDGE_ENCRYPTED_FLAG_KDF_BLOCK.to_le_bytes());
    TrajectEdgeDb::from_snapshot_bytes_with_passphrase(&resaved, "strong-passphrase")
        .expect("a re-saved level-2 snapshot still opens with the passphrase");

    // The raw key derived from the recorded salt opens the file as well.
    let key = pbkdf2_hmac_sha256(b"strong-passphrase", &params.salt, params.rounds);
    TrajectEdgeDb::open_encrypted(&path, key).expect("raw key opens a level-2 snapshot");
    assert!(matches!(
        TrajectEdgeDb::open_with_passphrase(&path, "wrong-passphrase"),
        Err(DbError::Corruption(_))
    ));

    let mut other = TrajectEdgeDb::new();
    other.set_edge_format_level(2).unwrap();
    other
        .set_encryption_passphrase_with_generated_salt("strong-passphrase")
        .unwrap();
    assert_ne!(
        other.encryption_kdf_params().unwrap().salt,
        params.salt,
        "each generated salt must be fresh"
    );

    let mut rekeyed = TrajectEdgeDb::open_with_passphrase(&path, "strong-passphrase").unwrap();
    rekeyed.set_encryption_key([0x5a; 32]).unwrap();
    assert!(rekeyed.encryption_kdf_params().is_none());
    assert_eq!(&rekeyed.to_bytes().unwrap()[6..8], &[0u8, 0u8]);
    let _ = fs::remove_dir_all(&dir);
}

/// The KDF id, salt length and round count in a KDF block are bounds-checked before any key
/// derivation, so a crafted file cannot make the reader run billions of rounds. The block is
/// part of the AEAD additional data: an in-bounds change fails authentication even with the
/// correct raw key, so no separate MAC is needed.
#[test]
fn edge_kdf_block_is_bounded_before_derivation_and_authenticated() {
    let salt = [0x11u8; 16];
    let mut edb = TrajectEdgeDb::new();
    edb.set_edge_format_level(2).unwrap();
    edb.set_encryption_passphrase("strong-passphrase", &salt).unwrap();
    assert_eq!(edb.encryption_kdf_params().unwrap().salt, salt.to_vec());
    let good = edb.to_bytes().unwrap();
    let key = pbkdf2_hmac_sha256(b"strong-passphrase", &salt, PBKDF2_SHA256_MIN_ITERATIONS);

    let rounds_at = EDGE_ENCRYPTED_HEADER_BYTES + 8;
    let with_rounds = |rounds: u32| {
        let mut bytes = good.clone();
        bytes[rounds_at..rounds_at + 4].copy_from_slice(&rounds.to_le_bytes());
        bytes
    };
    for rounds in [
        u32::MAX,
        EDGE_KDF_MAX_ROUNDS + 1,
        PBKDF2_SHA256_MIN_ITERATIONS - 1,
        0,
    ] {
        let bytes = with_rounds(rounds);
        assert!(
            matches!(
                TrajectEdgeDb::from_snapshot_bytes_with_passphrase(&bytes, "strong-passphrase"),
                Err(DbError::Corruption(_))
            ),
            "round count {rounds} must be refused before derivation"
        );
        assert!(matches!(
            TrajectEdgeDb::from_snapshot_bytes_with_key(&bytes, Some(key)),
            Err(DbError::Corruption(_))
        ));
    }
    let salt_len_at = EDGE_ENCRYPTED_HEADER_BYTES + 6;
    for len in [0u8, 8, 15, 33, 255] {
        let mut bytes = good.clone();
        bytes[salt_len_at] = len;
        assert!(
            matches!(
                TrajectEdgeDb::from_snapshot_bytes_with_passphrase(&bytes, "strong-passphrase"),
                Err(DbError::Corruption(_))
            ),
            "salt length {len} must be refused before derivation"
        );
    }
    let mut unknown_kdf = good.clone();
    unknown_kdf[EDGE_ENCRYPTED_HEADER_BYTES + 5] = 2;
    assert!(matches!(
        TrajectEdgeDb::from_snapshot_bytes_with_passphrase(&unknown_kdf, "strong-passphrase"),
        Err(DbError::Corruption(_))
    ));

    let changed_rounds = with_rounds(PBKDF2_SHA256_MIN_ITERATIONS + 1);
    assert!(matches!(
        TrajectEdgeDb::from_snapshot_bytes_with_key(&changed_rounds, Some(key)),
        Err(DbError::Corruption(_))
    ));
    let mut changed_salt = good.clone();
    changed_salt[EDGE_ENCRYPTED_HEADER_BYTES + EDGE_KDF_BLOCK_FIXED_BYTES] ^= 0x01;
    assert!(matches!(
        TrajectEdgeDb::from_snapshot_bytes_with_key(&changed_salt, Some(key)),
        Err(DbError::Corruption(_))
    ));

    TrajectEdgeDb::from_snapshot_bytes_with_key(&good, Some(key)).unwrap();
    TrajectEdgeDb::from_snapshot_bytes_with_passphrase(&good, "strong-passphrase").unwrap();

    let mut long_salt = TrajectEdgeDb::new();
    long_salt.set_edge_format_level(2).unwrap();
    assert!(matches!(
        long_salt.set_encryption_passphrase("strong-passphrase", &[7u8; 33]),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(!long_salt.is_encrypted());

    // A file cut short after the KDF block is refused by the passphrase open's own size check.
    let block_end = EDGE_ENCRYPTED_HEADER_BYTES + EDGE_KDF_BLOCK_FIXED_BYTES + salt.len();
    for len in [block_end, block_end + 15] {
        assert!(
            matches!(
                TrajectEdgeDb::from_snapshot_bytes_with_passphrase(&good[..len], "strong-passphrase"),
                Err(DbError::Corruption(_))
            ),
            "a snapshot of {len} bytes has no room for the tag and must be refused"
        );
    }
}

/// Lowering the format level to 1 while the active key came from a level-2 passphrase would
/// write files with no salt, so the next save could not be opened again. It is refused and the
/// handle keeps writing the KDF block. After rotating to a raw key, level 1 is accepted.
#[test]
fn edge_level_downgrade_refused_while_passphrase_kdf_block_is_active() {
    let mut edb = TrajectEdgeDb::new();
    edb.set_edge_format_level(2).unwrap();
    let blob = edb.put_blob(b"downgrade-payload").unwrap();
    edb.set_encryption_passphrase_with_generated_salt("strong-passphrase")
        .unwrap();
    assert!(matches!(
        edb.set_edge_format_level(1),
        Err(DbError::InvalidArgument(_))
    ));
    assert_eq!(edb.edge_format_level(), 2);
    let bytes = edb.to_bytes().unwrap();
    assert_eq!(&bytes[6..8], &EDGE_ENCRYPTED_FLAG_KDF_BLOCK.to_le_bytes());
    let reopened = TrajectEdgeDb::from_snapshot_bytes_with_passphrase(&bytes, "strong-passphrase")
        .expect("the KDF block is still written after a refused downgrade");
    assert_eq!(reopened.get_blob(&blob).unwrap(), b"downgrade-payload");

    let mut opened = TrajectEdgeDb::from_snapshot_bytes_with_passphrase(&bytes, "strong-passphrase")
        .unwrap();
    assert!(matches!(
        opened.set_edge_format_level(1),
        Err(DbError::InvalidArgument(_))
    ));
    opened.rotate_encryption_key([0x6b; 32]).unwrap();
    opened.set_edge_format_level(1).unwrap();
    assert_eq!(&opened.to_bytes().unwrap()[6..8], &[0u8, 0u8]);
    edb.set_edge_format_level(2).unwrap();
}
