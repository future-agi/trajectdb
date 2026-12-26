//! End-to-End Verification Suite for D:
//! Multi-Cipher Cryptographic Agility (`TAE3`), Memory-Hard KDFs, Nonce-Misuse Resistance (SIV),
//! HashiCorp Vault Enterprise Transit + KV v2, Zero-Single-Point-of-Trust Quorum Split-Key KMS,
//! Apple Data Protection Class-Key Hybrid & Keychain KMS, Encrypted `.tsst` Metadata, and
//! Encrypted Secondary-Index Scrubbing.

use std::collections::{BTreeMap, HashMap};
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use trajectdb::codec::base64::{base64_decode, base64_encode};
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::crypto::aead::{
    blake3_kdf_derive_256, decrypt_aead, derive_key_from_secret, derive_key_hardened_passphrase,
    derive_key_with_salt, encrypt_aead_with_suite, encrypt_siv_with_salt, envelope_cipher_suite,
    envelope_kdf_suite, envelope_key_id, generate_random_key, hkdf_sha512_derive_256,
    is_aead_envelope, CipherSuite, KdfSuite, KeyRing,
};
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::security::enterprise::{
    AppleKeychainKmsProvider, DataProtectionClass, DataProtectionClassManager, KmsEnvelopeManager,
    KmsProvider, LocalKmsProvider, QuorumSplitKmsProvider, VaultKv2KmsProvider,
    VaultTransitKmsProvider,
};
use trajectdb::storage::eval_lsm::EvalLsmStore;
use trajectdb::storage::scrubber::scrub_directory_with_keyring;
use trajectdb::{DbConfig, TrajectDb};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v180_5d_{prefix}_{}",
            SpanId::new_random().to_hex()
        ));
        fs::create_dir_all(&dir).expect("create temp test dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && needle.len() <= haystack.len()
        && haystack.windows(needle.len()).any(|w| w == needle)
}

// ============================================================================
// Mock HashiCorp Vault Enterprise HTTP Server (Transit + Derived Context +
// Datakey + Rotate + KV v2 + X-Vault-Namespace)
// ============================================================================

struct MockVaultEnterpriseState {
    expected_token: String,
    expected_namespace: String,
    transit_version: AtomicU32,
    transit_keys: Mutex<HashMap<u32, [u8; 32]>>,
    kv2_versions: Mutex<HashMap<String, Vec<BTreeMap<String, JsonValue>>>>,
    encrypt_calls: AtomicUsize,
    decrypt_calls: AtomicUsize,
    datakey_calls: AtomicUsize,
    rotate_calls: AtomicUsize,
    kv2_read_calls: AtomicUsize,
    kv2_write_calls: AtomicUsize,
}

struct MockVaultEnterpriseServer {
    addr: String,
    state: Arc<MockVaultEnterpriseState>,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockVaultEnterpriseServer {
    fn spawn(token: &str, namespace: &str) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock vault");
        listener
            .set_nonblocking(true)
            .expect("set nonblocking mock vault");
        let addr = listener.local_addr().unwrap().to_string();

        let mut tkeys = HashMap::new();
        tkeys.insert(1, derive_key_from_secret("vault-enterprise-transit-v1"));
        let state = Arc::new(MockVaultEnterpriseState {
            expected_token: token.to_string(),
            expected_namespace: namespace.to_string(),
            transit_version: AtomicU32::new(1),
            transit_keys: Mutex::new(tkeys),
            kv2_versions: Mutex::new(HashMap::new()),
            encrypt_calls: AtomicUsize::new(0),
            decrypt_calls: AtomicUsize::new(0),
            datakey_calls: AtomicUsize::new(0),
            rotate_calls: AtomicUsize::new(0),
            kv2_read_calls: AtomicUsize::new(0),
            kv2_write_calls: AtomicUsize::new(0),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let st_bg = state.clone();
        let stop_bg = stop.clone();

        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        handle_mock_vault_conn(&mut stream, &st_bg);
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Self {
            addr,
            state,
            stop,
            handle: Some(handle),
        }
    }

    fn url(&self) -> String {
        format!("http://{}", self.addr)
    }

    fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for MockVaultEnterpriseServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn send_http_json(stream: &mut std::net::TcpStream, status: u16, reason: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn handle_mock_vault_conn(stream: &mut std::net::TcpStream, st: &MockVaultEnterpriseState) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos;
                    break;
                }
            }
            Err(_) => return,
        }
    }
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    let mut content_len = 0usize;
    let mut token = String::new();
    let mut namespace = String::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "content-length" {
                content_len = vt.parse().unwrap_or(0);
            } else if kl == "x-vault-token" {
                token = vt.to_string();
            } else if kl == "x-vault-namespace" {
                namespace = vt.to_string();
            }
        }
    }
    let mut body = raw[header_end + 4..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
        }
    }
    body.truncate(content_len);

    if token != st.expected_token {
        send_http_json(stream, 403, "Forbidden", r#"{"errors":["permission denied: bad token"]}"#);
        return;
    }
    if !st.expected_namespace.is_empty() && namespace != st.expected_namespace {
        send_http_json(
            stream,
            403,
            "Forbidden",
            r#"{"errors":["permission denied: missing or wrong X-Vault-Namespace"]}"#,
        );
        return;
    }

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };

    // 1. Transit encrypt: POST /v1/transit/encrypt/<key>
    if method == "POST"
        && let Some(key_name) = path.strip_prefix("/v1/transit/encrypt/")
    {
        st.encrypt_calls.fetch_add(1, Ordering::Relaxed);
        let parsed = match json::parse(&String::from_utf8_lossy(&body)) {
            Ok(v) => v,
            Err(_) => {
                send_http_json(stream, 400, "Bad Request", r#"{"errors":["bad json"]}"#);
                return;
            }
        };
        let pt_b64 = parsed.get("plaintext").and_then(|v| v.as_str()).unwrap_or("");
        let pt = match base64_decode(pt_b64) {
            Ok(v) => v,
            Err(_) => {
                send_http_json(stream, 400, "Bad Request", r#"{"errors":["bad base64"]}"#);
                return;
            }
        };
        let ctx_b64 = parsed.get("context").and_then(|v| v.as_str()).unwrap_or("");
        let ver = st.transit_version.load(Ordering::Relaxed);
        let k = *st.transit_keys.lock().unwrap().get(&ver).unwrap();
        let aad = format!("vault:{key_name}:{ctx_b64}");
        let sealed = encrypt_aead_with_suite(ver, CipherSuite::Aes256Gcm, &k, aad.as_bytes(), &pt)
            .unwrap();
        let ct = format!("vault:v{ver}:{}", base64_encode(&sealed));
        let resp = format!(r#"{{"data":{{"ciphertext":"{ct}"}}}}"#);
        send_http_json(stream, 200, "OK", &resp);
        return;
    }

    // 2. Transit decrypt: POST /v1/transit/decrypt/<key>
    if method == "POST"
        && let Some(key_name) = path.strip_prefix("/v1/transit/decrypt/")
    {
        st.decrypt_calls.fetch_add(1, Ordering::Relaxed);
        let parsed = match json::parse(&String::from_utf8_lossy(&body)) {
            Ok(v) => v,
            Err(_) => {
                send_http_json(stream, 400, "Bad Request", r#"{"errors":["bad json"]}"#);
                return;
            }
        };
        let ct_str = parsed
            .get("ciphertext")
            .and_then(|v| v.as_str())
            .unwrap_or("");
        let ctx_b64 = parsed.get("context").and_then(|v| v.as_str()).unwrap_or("");
        let Some(rest) = ct_str.strip_prefix("vault:v") else {
            send_http_json(stream, 400, "Bad Request", r#"{"errors":["invalid ciphertext prefix"]}"#);
            return;
        };
        let Some((ver_s, b64_part)) = rest.split_once(':') else {
            send_http_json(stream, 400, "Bad Request", r#"{"errors":["invalid ciphertext format"]}"#);
            return;
        };
        let Ok(ver) = ver_s.parse::<u32>() else {
            send_http_json(stream, 400, "Bad Request", r#"{"errors":["invalid version"]}"#);
            return;
        };
        let Some(&k) = st.transit_keys.lock().unwrap().get(&ver) else {
            send_http_json(stream, 400, "Bad Request", r#"{"errors":["unknown version"]}"#);
            return;
        };
        let sealed = match base64_decode(b64_part) {
            Ok(v) => v,
            Err(_) => {
                send_http_json(stream, 400, "Bad Request", r#"{"errors":["invalid b64"]}"#);
                return;
            }
        };
        let aad = format!("vault:{key_name}:{ctx_b64}");
        match decrypt_aead(&k, aad.as_bytes(), &sealed) {
            Ok(pt) => {
                let resp = format!(r#"{{"data":{{"plaintext":"{}"}}}}"#, base64_encode(&pt));
                send_http_json(stream, 200, "OK", &resp);
            }
            Err(_) => {
                send_http_json(
                    stream,
                    400,
                    "Bad Request",
                    r#"{"errors":["ciphertext verification failed (wrong context or tampered)"]}"#,
                );
            }
        }
        return;
    }

    // 3. Transit datakey/plaintext: POST /v1/transit/datakey/plaintext/<key>
    if method == "POST"
        && let Some(key_name) = path.strip_prefix("/v1/transit/datakey/plaintext/")
    {
        st.datakey_calls.fetch_add(1, Ordering::Relaxed);
        let parsed = json::parse(&String::from_utf8_lossy(&body)).unwrap_or(JsonValue::Null);
        let ctx_b64 = parsed.get("context").and_then(|v| v.as_str()).unwrap_or("");
        let dek = generate_random_key().unwrap();
        let ver = st.transit_version.load(Ordering::Relaxed);
        let k = *st.transit_keys.lock().unwrap().get(&ver).unwrap();
        let aad = format!("vault:{key_name}:{ctx_b64}");
        let sealed = encrypt_aead_with_suite(ver, CipherSuite::Aes256Gcm, &k, aad.as_bytes(), &dek)
            .unwrap();
        let ct = format!("vault:v{ver}:{}", base64_encode(&sealed));
        let pt_b64 = base64_encode(&dek);
        let resp = format!(r#"{{"data":{{"ciphertext":"{ct}","plaintext":"{pt_b64}"}}}}"#);
        send_http_json(stream, 200, "OK", &resp);
        return;
    }

    // 4. Transit key rotation: POST /v1/transit/keys/<key>/rotate
    if method == "POST" && path.starts_with("/v1/transit/keys/") && path.ends_with("/rotate") {
        st.rotate_calls.fetch_add(1, Ordering::Relaxed);
        let next_ver = st.transit_version.fetch_add(1, Ordering::SeqCst) + 1;
        let next_key = generate_random_key().unwrap();
        st.transit_keys.lock().unwrap().insert(next_ver, next_key);
        send_http_json(
            stream,
            200,
            "OK",
            &format!(r#"{{"data":{{"latest_version":{next_ver}}}}}"#),
        );
        return;
    }

    // 5. Vault KV v2 Secrets Engine: GET/POST /v1/secret/data/<secret_path>[?version=N]
    if let Some(secret_path) = path.strip_prefix("/v1/secret/data/") {
        if method == "POST" {
            st.kv2_write_calls.fetch_add(1, Ordering::Relaxed);
            let parsed = match json::parse(&String::from_utf8_lossy(&body)) {
                Ok(v) => v,
                Err(_) => {
                    send_http_json(stream, 400, "Bad Request", r#"{"errors":["bad kv2 json"]}"#);
                    return;
                }
            };
            let Some(data_obj) = parsed.get("data").and_then(|v| v.as_object()) else {
                send_http_json(stream, 400, "Bad Request", r#"{"errors":["missing data"]}"#);
                return;
            };
            let mut map = st.kv2_versions.lock().unwrap();
            let versions = map.entry(secret_path.to_string()).or_default();
            versions.push(data_obj.clone());
            let ver = versions.len() as u32;
            send_http_json(stream, 200, "OK", &format!(r#"{{"data":{{"version":{ver}}}}}"#));
            return;
        } else if method == "GET" {
            st.kv2_read_calls.fetch_add(1, Ordering::Relaxed);
            let req_ver: Option<usize> = query.and_then(|q| {
                q.split('&')
                    .find_map(|kv| kv.strip_prefix("version=").and_then(|v| v.parse().ok()))
            });
            let map = st.kv2_versions.lock().unwrap();
            let Some(versions) = map.get(secret_path) else {
                send_http_json(stream, 404, "Not Found", r#"{"errors":[]}"#);
                return;
            };
            if versions.is_empty() {
                send_http_json(stream, 404, "Not Found", r#"{"errors":[]}"#);
                return;
            }
            let ver_idx = match req_ver {
                Some(v) if v >= 1 && v <= versions.len() => v - 1,
                Some(_) => {
                    send_http_json(stream, 404, "Not Found", r#"{"errors":["version not found"]}"#);
                    return;
                }
                None => versions.len() - 1,
            };
            let ver_num = (ver_idx + 1) as i64;
            let mut meta = BTreeMap::new();
            meta.insert("version".into(), JsonValue::Int(ver_num));
            let mut outer_data = BTreeMap::new();
            outer_data.insert("data".into(), JsonValue::Object(versions[ver_idx].clone()));
            outer_data.insert("metadata".into(), JsonValue::Object(meta));
            let mut root = BTreeMap::new();
            root.insert("data".into(), JsonValue::Object(outer_data));
            send_http_json(stream, 200, "OK", &JsonValue::Object(root).to_canonical_string());
            return;
        }
    }

    send_http_json(stream, 404, "Not Found", r#"{"errors":["unknown endpoint"]}"#);
}

// ============================================================================
// Test 1: All 5 CipherSuites, Multi-Cipher Coexistence & Exhaustive Tamper Tests
// ============================================================================

#[test]
fn test_1_all_five_cipher_suites_coexistence_and_exhaustive_tamper_rejection() {
    // 1A. Verify all CipherSuite aliases, canonical names, and IDs 1..=5
    let alias_cases = [
        ("AES256_GCM", CipherSuite::Aes256Gcm, 1u8),
        ("AES-256-GCM", CipherSuite::Aes256Gcm, 1u8),
        ("AES256GCM", CipherSuite::Aes256Gcm, 1u8),
        ("XCHACHA20_POLY1305", CipherSuite::XChaCha20Poly1305, 2u8),
        ("xchacha20", CipherSuite::XChaCha20Poly1305, 2u8),
        ("CASCADE", CipherSuite::CascadeAes256GcmXChaCha20, 3u8),
        ("CASCADE_AES_XCHACHA", CipherSuite::CascadeAes256GcmXChaCha20, 3u8),
        ("HYBRID_CASCADE", CipherSuite::CascadeAes256GcmXChaCha20, 3u8),
        ("SIV", CipherSuite::SivXChaCha20Blake3, 4u8),
        ("SIV_XCHACHA20_BLAKE3", CipherSuite::SivXChaCha20Blake3, 4u8),
        ("NMR", CipherSuite::SivXChaCha20Blake3, 4u8),
        ("APPLE_HYBRID", CipherSuite::AppleDataProtectionHybrid, 5u8),
        ("APPLE_DATA_PROTECTION", CipherSuite::AppleDataProtectionHybrid, 5u8),
        ("SECURE_ENCLAVE_HYBRID", CipherSuite::AppleDataProtectionHybrid, 5u8),
    ];
    for (alias, expected, id) in alias_cases {
        let parsed = CipherSuite::parse(alias).expect(alias);
        assert_eq!(parsed, expected);
        assert_eq!(parsed.cipher_id(), id);
        assert_eq!(CipherSuite::from_cipher_id(id), Some(expected));
        assert_eq!(CipherSuite::parse(parsed.as_str()).unwrap(), expected);
    }
    assert!(CipherSuite::parse("RC4_MD5").is_err());
    assert_eq!(CipherSuite::from_cipher_id(0), None);
    assert_eq!(
        CipherSuite::from_cipher_id(6),
        Some(CipherSuite::PqHybridMlKem768XChaCha20)
    );
    assert_eq!(CipherSuite::from_cipher_id(7), None);

    let all_suites = [
        CipherSuite::Aes256Gcm,
        CipherSuite::XChaCha20Poly1305,
        CipherSuite::CascadeAes256GcmXChaCha20,
        CipherSuite::SivXChaCha20Blake3,
        CipherSuite::AppleDataProtectionHybrid,
    ];

    let master_key = generate_random_key().unwrap();
    let wrong_key = generate_random_key().unwrap();
    let aad = b"tenant=production:table=spans:seg=77";
    let pt = b"TOP_SECRET_AGENT_TRAJECTORY_PAYLOAD_V180_AGILITY";

    // 1B. Roundtrip + EVERY SINGLE BYTE 1-bit tamper rejection across all 5 TAE3 suites!
    for suite in all_suites {
        let sealed = encrypt_aead_with_suite(7, suite, &master_key, aad, pt).unwrap();
        assert_eq!(&sealed[0..4], b"TAE3", "suite {:?} must emit TAE3", suite);
        assert!(is_aead_envelope(&sealed));
        assert_eq!(envelope_key_id(&sealed), Some(7));
        assert_eq!(envelope_cipher_suite(&sealed), Some(suite));
        assert_eq!(envelope_kdf_suite(&sealed), Some(suite.default_kdf()));
        assert!(!contains_subslice(&sealed, pt), "plaintext must never appear in ciphertext");

        let dec = decrypt_aead(&master_key, aad, &sealed).unwrap();
        assert_eq!(dec, pt);

        // Empty plaintext boundary
        let empty = encrypt_aead_with_suite(7, suite, &master_key, aad, b"").unwrap();
        assert_eq!(decrypt_aead(&master_key, aad, &empty).unwrap(), b"");
        assert!(decrypt_aead(&master_key, aad, &empty[..empty.len() - 1]).is_err());

        // Wrong key and wrong AAD MUST fail closed
        assert!(decrypt_aead(&wrong_key, aad, &sealed).is_err());
        assert!(decrypt_aead(&master_key, b"tenant=other:table=spans:seg=77", &sealed).is_err());

        // Exhaustive 1-bit flip across EVERY byte (magic, cipher_id, kdf_id, flags, kid, nonce_len,
        // nonce/SIV, wrapped DEK, ciphertext, Poly1305/GCM tags)!
        for byte_idx in 0..sealed.len() {
            let mut tampered = sealed.clone();
            tampered[byte_idx] ^= 0x01;
            assert!(
                decrypt_aead(&master_key, aad, &tampered).is_err(),
                "suite {:?} FAILED to reject 1-bit flip at byte {byte_idx}/{}",
                suite,
                sealed.len()
            );
        }

        // Explicit cipher-downgrade malformed input: rewrite cipher_id byte to Aes256Gcm (1) or XChaCha20 (2)
        for target_id in 1u8..=5u8 {
            if target_id != suite.cipher_id() {
                let mut downgraded = sealed.clone();
                downgraded[4] = target_id;
                assert!(
                    decrypt_aead(&master_key, aad, &downgraded).is_err(),
                    "suite {:?} MUST reject cipher_id downgrade to {target_id}",
                    suite
                );
            }
        }

        // Explicit KDF-downgrade malformed input: rewrite kdf_id byte to HkdfSha256 (1)
        let mut kdf_down = sealed.clone();
        kdf_down[5] = KdfSuite::HkdfSha256.kdf_id();
        assert!(
            decrypt_aead(&master_key, aad, &kdf_down).is_err(),
            "suite {:?} MUST reject KDF downgrade to HKDF-SHA256",
            suite
        );
    }

    // 1C. Live multi-cipher coexistence inside ONE KeyRing + key rotation + named keys!
    let k1 = generate_random_key().unwrap();
    let k2 = generate_random_key().unwrap();
    let kr = KeyRing::new(1, k1);
    assert_eq!(kr.cipher_suite(), CipherSuite::Aes256Gcm);

    let mut sealed_by_suite = Vec::new();
    for (idx, &suite) in all_suites.iter().enumerate() {
        kr.set_cipher_suite(suite).unwrap();
        assert_eq!(kr.cipher_suite(), suite);
        if idx == 3 {
            kr.rotate(2, k2).unwrap();
        }
        let msg = format!("live-migration-payload-{idx}-{}", suite.as_str());
        let env = kr.encrypt(b"live-table", msg.as_bytes()).unwrap();
        if suite == CipherSuite::Aes256Gcm {
            assert_eq!(&env[0..4], b"TAE2", "default Aes256Gcm preserves TAE2 wire compat");
        } else {
            assert_eq!(&env[0..4], b"TAE3", "non-default suite emits TAE3");
        }
        assert_eq!(envelope_cipher_suite(&env), Some(suite));
        sealed_by_suite.push((suite, msg, env));
    }

    // Every historical envelope across ALL 5 suites & BOTH kids decrypts transparently!
    for (suite, msg, env) in &sealed_by_suite {
        let dec = kr.decrypt(b"live-table", env).unwrap();
        assert_eq!(dec, msg.as_bytes(), "decrypt failed for {:?}", suite);
    }

    // Named keys with per-key CipherSuites + sealed vault export/import persistence!
    kr.register_named_key_with_cipher(
        "pii_cascade",
        generate_random_key().unwrap(),
        CipherSuite::CascadeAes256GcmXChaCha20,
    )
    .unwrap();
    kr.register_named_key_with_cipher(
        "apple_medical",
        generate_random_key().unwrap(),
        CipherSuite::AppleDataProtectionHybrid,
    )
    .unwrap();
    assert_eq!(
        kr.named_key_cipher("pii_cascade").unwrap(),
        CipherSuite::CascadeAes256GcmXChaCha20
    );
    assert_eq!(
        kr.named_key_cipher("apple_medical").unwrap(),
        CipherSuite::AppleDataProtectionHybrid
    );

    let ct_pii = kr.encrypt_named("pii_cascade", b"col:ssn", b"123-45-6789").unwrap();
    let ct_med = kr.encrypt_named("apple_medical", b"col:dx", b"classified-dx").unwrap();
    assert_eq!(
        envelope_cipher_suite(&ct_pii),
        Some(CipherSuite::CascadeAes256GcmXChaCha20)
    );
    assert_eq!(
        envelope_cipher_suite(&ct_med),
        Some(CipherSuite::AppleDataProtectionHybrid)
    );

    let vault_blob = kr.export_named_keys_sealed().unwrap();
    let kr_reopened = KeyRing::new(1, k1).with_cipher_suite(CipherSuite::AppleDataProtectionHybrid);
    kr_reopened.rotate(2, k2).unwrap();
    assert_eq!(kr_reopened.import_named_keys_sealed(&vault_blob).unwrap(), 2);
    assert_eq!(
        kr_reopened.named_key_cipher("pii_cascade").unwrap(),
        CipherSuite::CascadeAes256GcmXChaCha20
    );
    assert_eq!(
        kr_reopened.decrypt_named("pii_cascade", b"col:ssn", &ct_pii).unwrap(),
        b"123-45-6789"
    );
    assert_eq!(
        kr_reopened.decrypt_named("apple_medical", b"col:dx", &ct_med).unwrap(),
        b"classified-dx"
    );
}

// ============================================================================
// Test 2: Nonce-Misuse Resistance Proof on `SivXChaCha20Blake3`
// ============================================================================

#[test]
fn test_2_siv_xchacha20_blake3_nonce_misuse_resistance() {
    let key = generate_random_key().unwrap();
    let aad = b"vm-snapshot-rollback:wal:lsn=42";
    let pt1 = b"CRITICAL_SECRET_MSG_ALPHA_000001";
    let pt2 = b"CRITICAL_SECRET_MSG_BRAVO_000002";
    let zero_salt = [0u8; 16];

    // Simulate catastrophic CSPRNG failure / VM snapshot rollback (identical all-zero salt!)
    let env1 = encrypt_siv_with_salt(1, &key, aad, pt1, zero_salt).unwrap();
    let env2 = encrypt_siv_with_salt(1, &key, aad, pt2, zero_salt).unwrap();

    assert_eq!(envelope_cipher_suite(&env1), Some(CipherSuite::SivXChaCha20Blake3));
    assert_eq!(envelope_cipher_suite(&env2), Some(CipherSuite::SivXChaCha20Blake3));

    // Extract 192-bit (24-byte) SIV nonces at header offset [13..37]
    let siv1 = &env1[13..37];
    let siv2 = &env2[13..37];
    assert_ne!(
        siv1, siv2,
        "SIV MUST derive distinct 192-bit nonces for distinct plaintexts even with all-zero RNG salt!"
    );

    // Prove zero XOR plaintext leakage: ct1 XOR ct2 != pt1 XOR pt2!
    let body1 = &env1[37..37 + 16 + pt1.len()];
    let body2 = &env2[37..37 + 16 + pt2.len()];
    let pt_xor: Vec<u8> = pt1.iter().zip(pt2.iter()).map(|(a, b)| a ^ b).collect();
    let ct_xor: Vec<u8> = body1[16..]
        .iter()
        .zip(body2[16..].iter())
        .map(|(a, b)| a ^ b)
        .collect();
    assert_ne!(
        ct_xor, pt_xor,
        "catastrophic keystream reuse detected! SIV must eliminate XOR plaintext leakage"
    );

    // Deterministic under identical (key, aad, pt, zero_salt), distinct if AAD changes!
    let env1_repeat = encrypt_siv_with_salt(1, &key, aad, pt1, zero_salt).unwrap();
    assert_eq!(&env1[13..37], &env1_repeat[13..37]);
    let env1_diff_aad = encrypt_siv_with_salt(1, &key, b"other-aad", pt1, zero_salt).unwrap();
    assert_ne!(&env1[13..37], &env1_diff_aad[13..37]);

    // Normal CSPRNG SIV encryptions of IDENTICAL plaintext produce randomized distinct nonces (IND-CPA)
    let rnd1 = encrypt_aead_with_suite(1, CipherSuite::SivXChaCha20Blake3, &key, aad, pt1).unwrap();
    let rnd2 = encrypt_aead_with_suite(1, CipherSuite::SivXChaCha20Blake3, &key, aad, pt1).unwrap();
    assert_ne!(&rnd1[13..37], &rnd2[13..37]);

    // Both deterministic-zero-salt and CSPRNG envelopes decrypt cleanly
    assert_eq!(decrypt_aead(&key, aad, &env1).unwrap(), pt1);
    assert_eq!(decrypt_aead(&key, aad, &env2).unwrap(), pt2);
    assert_eq!(decrypt_aead(&key, aad, &rnd1).unwrap(), pt1);
    assert_eq!(decrypt_aead(&key, aad, &rnd2).unwrap(), pt1);

    // Tampering with the SIV nonce fails closed!
    let mut bad_siv = env1.clone();
    bad_siv[20] ^= 0x80;
    assert!(decrypt_aead(&key, aad, &bad_siv).is_err());
}

// ============================================================================
// Test 3: Memory-Hard `derive_key_hardened_passphrase`, HKDF-SHA512 & BLAKE3-KDF
// ============================================================================

#[test]
fn test_3_hardened_memory_hard_kdf_and_hkdf_sha512() {
    let salt_a = b"trajectdb-prod-salt-alpha-123456";
    let salt_b = b"trajectdb-prod-salt-bravo-123456";

    let k1 = derive_key_hardened_passphrase("correct-horse-battery-staple", salt_a, 2);
    let k1_again = derive_key_hardened_passphrase("correct-horse-battery-staple", salt_a, 2);
    assert_eq!(k1, k1_again, "hardened passphrase KDF must be deterministic");
    assert_ne!(k1, [0u8; 32]);

    let k_diff_salt = derive_key_hardened_passphrase("correct-horse-battery-staple", salt_b, 2);
    assert_ne!(k1, k_diff_salt, "salt change must produce distinct key");

    let k_diff_pw = derive_key_hardened_passphrase("correct-horse-battery-staplE", salt_a, 2);
    assert_ne!(k1, k_diff_pw, "passphrase change must produce distinct key");

    let k_diff_iter = derive_key_hardened_passphrase("correct-horse-battery-staple", salt_a, 4);
    assert_ne!(k1, k_diff_iter, "iteration count change must produce distinct key");

    // HKDF-SHA512 vs BLAKE3-KDF vs HKDF-SHA256 domain separation
    let master = derive_key_with_salt("root-secret", salt_a);
    let hk512_a = hkdf_sha512_derive_256(&master, salt_a, b"domain-a");
    let hk512_b = hkdf_sha512_derive_256(&master, salt_a, b"domain-b");
    let b3_a = blake3_kdf_derive_256(&master, salt_a, b"domain-a");
    let b3_b = blake3_kdf_derive_256(&master, salt_b, b"domain-a");

    assert_eq!(hk512_a, hkdf_sha512_derive_256(&master, salt_a, b"domain-a"));
    assert_ne!(hk512_a, hk512_b);
    assert_ne!(hk512_a, b3_a);
    assert_ne!(b3_a, b3_b);
    assert_ne!(hk512_a, master);
}

// ============================================================================
// Test 4: Live HTTP Mock HashiCorp Vault Enterprise (Transit + KV v2)
// ============================================================================

#[test]
fn test_4_hashicorp_vault_enterprise_transit_and_kv2() {
    let vault = MockVaultEnterpriseServer::spawn("hvs.enterprise-root-tok", "admin/prod-us");
    let url = vault.url();

    // 4A. Vault Transit Enterprise: namespace enforcement, derived context, datakey/plaintext, rotate!
    let no_ns = VaultTransitKmsProvider::new(&url, "hvs.enterprise-root-tok").unwrap();
    assert!(
        no_ns.generate_data_key("trajectdb-master").is_err(),
        "missing X-Vault-Namespace MUST fail closed"
    );

    let tenant_a = VaultTransitKmsProvider::new(&url, "hvs.enterprise-root-tok")
        .unwrap()
        .with_namespace(Some("admin/prod-us".into()))
        .with_derived_context(b"tenant=acme-corp");

    let tenant_b = VaultTransitKmsProvider::new(&url, "hvs.enterprise-root-tok")
        .unwrap()
        .with_namespace(Some("admin/prod-us".into()))
        .with_derived_context(b"tenant=evil-corp");

    // Vault Transit `/v1/transit/datakey/plaintext/<key_id>`
    let (wrapped_v1, dek_v1) = tenant_a.generate_data_key("trajectdb-master").unwrap();
    assert!(
        std::str::from_utf8(&wrapped_v1)
            .unwrap()
            .starts_with("vault:v1:"),
        "v1 datakey must be wrapped under vault:v1"
    );
    assert_eq!(vault.state.datakey_calls.load(Ordering::Relaxed), 1);

    // Tenant A unwraps exact DEK; Tenant B with different context FAILS CLOSED!
    let unwrapped_v1 = tenant_a
        .decrypt_data_key("trajectdb-master", &wrapped_v1)
        .unwrap();
    assert_eq!(unwrapped_v1, dek_v1);
    assert!(
        tenant_b
            .decrypt_data_key("trajectdb-master", &wrapped_v1)
            .is_err(),
        "wrong derived context MUST fail closed in Vault Transit"
    );

    // Remote key rotation via `POST /v1/transit/keys/<key_id>/rotate` (v1 -> v2)
    tenant_a.rotate_remote_key("trajectdb-master").unwrap();
    assert_eq!(vault.state.rotate_calls.load(Ordering::Relaxed), 1);

    let (wrapped_v2, dek_v2) = tenant_a.generate_data_key("trajectdb-master").unwrap();
    assert!(
        std::str::from_utf8(&wrapped_v2)
            .unwrap()
            .starts_with("vault:v2:"),
        "post-rotation datakey must be wrapped under vault:v2"
    );
    assert_ne!(dek_v1, dek_v2);

    // BOTH v1 and v2 DEKs unwrap cleanly after remote rotation!
    assert_eq!(
        tenant_a
            .decrypt_data_key("trajectdb-master", &wrapped_v1)
            .unwrap(),
        dek_v1
    );
    assert_eq!(
        tenant_a
            .decrypt_data_key("trajectdb-master", &wrapped_v2)
            .unwrap(),
        dek_v2
    );

    // Also verify `KmsProvider` trait path with `with_remote_datakey(true)` and `encrypt`/`decrypt`
    let trait_provider: Arc<dyn KmsProvider> = Arc::new(tenant_a.clone().with_remote_datakey(true));
    let (pt_dek, ct_dek) = trait_provider.generate_data_key("trajectdb-master").unwrap();
    assert_eq!(
        trait_provider.decrypt_data_key("trajectdb-master", &ct_dek).unwrap(),
        pt_dek
    );

    // 4B. HashiCorp Vault KV v2 Secrets Engine (`VaultKv2KmsProvider`)
    let kv2_bad_ns = VaultKv2KmsProvider::new(&url, "hvs.enterprise-root-tok", "trajectdb/master")
        .unwrap();
    assert!(kv2_bad_ns.generate_data_key("db-primary").is_err());

    let kv2 = VaultKv2KmsProvider::new(&url, "hvs.enterprise-root-tok", "trajectdb/master")
        .unwrap()
        .with_namespace(Some("admin/prod-us".into()));

    // First generate_data_key auto-initializes KV v2 secret v1 on 404
    let (kv_dek1, kv_wrap1) = kv2.generate_data_key("db-primary").unwrap();
    assert_eq!(envelope_key_id(&kv_wrap1), Some(1));
    assert_eq!(kv2.decrypt_data_key("db-primary", &kv_wrap1).unwrap(), kv_dek1);

    // Rotate master key in Vault KV v2 (v1 -> v2)
    let k2 = generate_random_key().unwrap();
    let ver2 = kv2.write_master_key(&k2).unwrap();
    assert_eq!(ver2, 2);

    let (kv_dek2, kv_wrap2) = kv2.generate_data_key("db-primary").unwrap();
    assert_eq!(envelope_key_id(&kv_wrap2), Some(2));
    assert_ne!(kv_dek1, kv_dek2);

    // BOTH v1 (via ?version=1) and v2 (via ?version=2) unwrap cleanly!
    assert_eq!(kv2.decrypt_data_key("db-primary", &kv_wrap1).unwrap(), kv_dek1);
    assert_eq!(kv2.decrypt_data_key("db-primary", &kv_wrap2).unwrap(), kv_dek2);
    assert!(vault.state.kv2_write_calls.load(Ordering::Relaxed) >= 2);
    assert!(vault.state.kv2_read_calls.load(Ordering::Relaxed) >= 4);

    // Verify VaultKv2KmsProvider works cleanly inside KmsEnvelopeManager!
    let dir = TempDirGuard::new("vault_kv2_mgr");
    let mgr = KmsEnvelopeManager::open(
        Arc::new(kv2),
        "db-primary",
        dir.path().join("kv2_envelopes.json"),
        Duration::from_secs(60),
    )
    .unwrap();
    let (kid1, d1) = mgr.active_dek().unwrap();
    assert_eq!(kid1, 1);
    mgr.invalidate_cache().unwrap();
    assert_eq!(mgr.get_dek(1).unwrap(), d1);

    vault.stop();
}

// ============================================================================
// Test 5: Zero-Single-Point-of-Trust `QuorumSplitKmsProvider` + Live TrajectDb
// ============================================================================

#[test]
fn test_5_quorum_split_kms_provider_with_trajectdb_and_single_provider_impossibility() {
    let dir = TempDirGuard::new("quorum_split");
    let vault = MockVaultEnterpriseServer::spawn("hvs.quorum-token", "security/quorum");

    let vault_kms: Arc<dyn KmsProvider> = Arc::new(
        VaultTransitKmsProvider::new(&vault.url(), "hvs.quorum-token")
            .unwrap()
            .with_namespace(Some("security/quorum".into())),
    );
    let local_kms: Arc<dyn KmsProvider> =
        Arc::new(LocalKmsProvider::from_secret("hardware-hsm-local-share-root"));

    // Reject < 2 providers
    assert!(QuorumSplitKmsProvider::new(vec![local_kms.clone()]).is_err());

    let quorum_kms = Arc::new(
        QuorumSplitKmsProvider::new(vec![vault_kms.clone(), local_kms.clone()]).unwrap(),
    );
    assert_eq!(quorum_kms.quorum_size(), 2);
    assert_eq!(quorum_kms.provider_names(), vec!["vault_transit", "local"]);

    // 5A. Prove neither provider ALONE can unwrap the quorum-wrapped DEK, AND tampering fails!
    let (dek, wrapped_quorum) = quorum_kms.generate_data_key("quorum-db-key").unwrap();
    assert_eq!(
        quorum_kms
            .decrypt_data_key("quorum-db-key", &wrapped_quorum)
            .unwrap(),
        dek
    );
    assert!(vault_kms.decrypt_data_key("quorum-db-key", &wrapped_quorum).is_err());
    assert!(local_kms.decrypt_data_key("quorum-db-key", &wrapped_quorum).is_err());

    // Tamper MAC in TQSK1 envelope -> fails closed!
    let mut bad_mac = wrapped_quorum.clone();
    let last_hex = bad_mac.len() - 3;
    bad_mac[last_hex] = if bad_mac[last_hex] == b'a' { b'b' } else { b'a' };
    assert!(quorum_kms.decrypt_data_key("quorum-db-key", &bad_mac).is_err());

    // Quorum with bad Vault token (1 of 2 providers unavailable/unauthorized) MUST fail closed!
    let bad_vault: Arc<dyn KmsProvider> = Arc::new(
        VaultTransitKmsProvider::new(&vault.url(), "wrong-token")
            .unwrap()
            .with_namespace(Some("security/quorum".into())),
    );
    let broken_quorum = QuorumSplitKmsProvider::new(vec![bad_vault, local_kms.clone()]).unwrap();
    assert!(
        broken_quorum
            .decrypt_data_key("quorum-db-key", &wrapped_quorum)
            .is_err(),
        "quorum unwrap MUST fail closed when ANY 1 provider fails"
    );

    // 5B. Full end-to-end TrajectDb encrypted operation + live rotation + cold restart!
    let db_dir = dir.path().join("quorum_db");
    let t1 = TraceId::new_random();
    let t2 = TraceId::new_random();
    {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.kms_provider = Some(quorum_kms.clone());
        cfg.kms_key_id = Some("quorum-db-key".into());
        let db = TrajectDb::open(cfg).unwrap();
        db.ingest_span(Span {
            trace_id: t1,
            span_id: SpanId::new_random(),
            user_id: "quorum_user".into(),
            name: "quorum_span_epoch1".into(),
            kind: SpanKind::Llm,
            start_ns: 1_740_200_000_000_000_000,
            end_ns: 1_740_200_000_100_000_000,
            status: SpanStatus::Ok,
            ..Span::default()
        })
        .unwrap();
        db.flush().unwrap();

        // Live KMS key rotation under 2-of-2 QuorumSplitKmsProvider!
        let rot = db.rotate_kms_key("quorum_admin").unwrap();
        assert_eq!(rot.provider, "quorum_split");
        assert_eq!(rot.old_kid, 1);
        assert_eq!(rot.new_kid, 2);

        db.ingest_span(Span {
            trace_id: t2,
            span_id: SpanId::new_random(),
            user_id: "quorum_user".into(),
            name: "quorum_span_epoch2".into(),
            kind: SpanKind::Tool,
            start_ns: 1_740_200_001_000_000_000,
            end_ns: 1_740_200_001_100_000_000,
            status: SpanStatus::Ok,
            ..Span::default()
        })
        .unwrap();
        db.flush().unwrap();
    }

    // Reopen cold from disk with fresh QuorumSplitKmsProvider -> BOTH epochs decrypt bit-exact!
    {
        let fresh_quorum: Arc<dyn KmsProvider> =
            Arc::new(QuorumSplitKmsProvider::new(vec![vault_kms.clone(), local_kms.clone()]).unwrap());
        let mut cfg2 = DbConfig::new(&db_dir);
        cfg2.kms_provider = Some(fresh_quorum);
        cfg2.kms_key_id = Some("quorum-db-key".into());
        let db2 = TrajectDb::open(cfg2).unwrap();
        let qr = db2
            .query("SELECT name FROM spans ORDER BY start_ns ASC")
            .unwrap();
        assert_eq!(qr.rows.len(), 2);
        assert_eq!(qr.rows[0][0].as_str(), Some("quorum_span_epoch1"));
        assert_eq!(qr.rows[1][0].as_str(), Some("quorum_span_epoch2"));
    }

    // Stop Vault -> cold reopen with ONLY local KMS alive MUST fail closed!
    vault.stop();
    {
        let dead_quorum: Arc<dyn KmsProvider> =
            Arc::new(QuorumSplitKmsProvider::new(vec![vault_kms, local_kms]).unwrap());
        let mut cfg3 = DbConfig::new(&db_dir);
        cfg3.kms_provider = Some(dead_quorum);
        cfg3.kms_key_id = Some("quorum-db-key".into());
        assert!(
            TrajectDb::open(cfg3).is_err(),
            "TrajectDb MUST fail closed when Vault share of quorum is unreachable"
        );
    }
}

// ============================================================================
// Test 6: Apple `DataProtectionClassManager` & `AppleKeychainKmsProvider`
// ============================================================================

#[test]
fn test_6_apple_data_protection_class_manager_lock_unlock_and_shred() {
    let dir = TempDirGuard::new("apple_dp");
    let kc_path = dir.path().join("apple_keychain.tae3");
    let dp_state = dir.path().join("dp_classes.json");

    // Reject shell/flag input validation in Apple Keychain service/key identifiers
    assert!(AppleKeychainKmsProvider::new_portable("-evil-flag", "secret").is_err());
    assert!(AppleKeychainKmsProvider::new_portable("svc;rm -rf /", "secret").is_err());

    let apple_kms = Arc::new(
        AppleKeychainKmsProvider::new_portable_persisted(
            "com.trajectdb.secure_enclave",
            "apple-device-uid-root-secret",
            &kc_path,
        )
        .unwrap(),
    );
    assert_eq!(apple_kms.provider_name(), "apple_keychain");
    assert_eq!(apple_kms.backend_name(), "portable_software");

    let mgr = DataProtectionClassManager::open(apple_kms.clone(), "trajectdb.dp", &dp_state).unwrap();
    assert!(mgr.is_unlocked(DataProtectionClass::Complete).unwrap());
    assert!(mgr.is_unlocked(DataProtectionClass::CompleteUnlessOpen).unwrap());
    assert!(mgr.is_unlocked(DataProtectionClass::CompleteUntilFirstAuth).unwrap());

    // 1. Encrypt under Class A (`Complete`) -> uses AppleDataProtectionHybrid (`TAE3`)
    let secret_a = b"BIOMETRIC_PRIVATE_AGENT_MEMORY_CLASS_A";
    let sealed_a = mgr
        .encrypt(DataProtectionClass::Complete, b"doc:1", secret_a)
        .unwrap();
    assert_eq!(
        envelope_cipher_suite(&sealed_a),
        Some(CipherSuite::AppleDataProtectionHybrid)
    );
    assert_eq!(
        mgr.decrypt(DataProtectionClass::Complete, b"doc:1", &sealed_a)
            .unwrap(),
        secret_a
    );

    // Grab a live Class A KeyRing handle AND an isolated Class B session handle!
    let live_class_a_ring = mgr.class_keyring(DataProtectionClass::Complete).unwrap();
    let class_b_session = mgr
        .open_class_session(DataProtectionClass::CompleteUnlessOpen)
        .unwrap();
    let sealed_b_session = class_b_session.encrypt(b"stream:b", b"in-flight-video").unwrap();
    let sealed_c = mgr
        .encrypt(DataProtectionClass::CompleteUntilFirstAuth, b"bg:1", b"background-index")
        .unwrap();

    // 2. Lock Class A (`Complete`) -> RAM keys immediately volatile-zeroized!
    // BOTH manager AND previously cloned Class A KeyRing handle MUST fail closed!
    mgr.lock_class(DataProtectionClass::Complete).unwrap();
    assert!(!mgr.is_unlocked(DataProtectionClass::Complete).unwrap());
    assert!(
        mgr.decrypt(DataProtectionClass::Complete, b"doc:1", &sealed_a)
            .is_err(),
        "locked Class A decrypt MUST fail closed"
    );
    assert!(
        mgr.encrypt(DataProtectionClass::Complete, b"doc:2", b"new-write")
            .is_err(),
        "locked Class A encrypt MUST fail closed"
    );
    assert!(
        live_class_a_ring.decrypt(b"NSFileProtectionComplete:doc:1", &sealed_a).is_err(),
        "previously cloned Class A KeyRing handle MUST also fail closed after lock_class!"
    );

    // 3. Lock Class B (`CompleteUnlessOpen`): new manager ops fail closed, open session completes!
    mgr.lock_class(DataProtectionClass::CompleteUnlessOpen).unwrap();
    assert!(
        mgr.encrypt(DataProtectionClass::CompleteUnlessOpen, b"new", b"blocked")
            .is_err()
    );
    assert_eq!(
        class_b_session.decrypt(b"stream:b", &sealed_b_session).unwrap(),
        b"in-flight-video"
    );

    // Class C (`CompleteUntilFirstAuth`) remains unlocked!
    assert_eq!(
        mgr.decrypt(DataProtectionClass::CompleteUntilFirstAuth, b"bg:1", &sealed_c)
            .unwrap(),
        b"background-index"
    );

    // 4. Unlock Class A -> decrypt succeeds again (and live handle seamlessly resumes)!
    mgr.unlock_class(DataProtectionClass::Complete).unwrap();
    assert!(mgr.is_unlocked(DataProtectionClass::Complete).unwrap());
    assert_eq!(
        mgr.decrypt(DataProtectionClass::Complete, b"doc:1", &sealed_a)
            .unwrap(),
        secret_a
    );

    // 5. Cold boot reopen from disk starts LOCKED until explicitly unlocked!
    let apple_kms_cold = Arc::new(
        AppleKeychainKmsProvider::new_portable_persisted(
            "com.trajectdb.secure_enclave",
            "apple-device-uid-root-secret",
            &kc_path,
        )
        .unwrap(),
    );
    let mgr_cold =
        DataProtectionClassManager::open(apple_kms_cold.clone(), "trajectdb.dp", &dp_state)
            .unwrap();
    assert!(!mgr_cold.is_unlocked(DataProtectionClass::Complete).unwrap());
    assert!(!mgr_cold.is_unlocked(DataProtectionClass::CompleteUntilFirstAuth).unwrap());
    assert!(
        mgr_cold
            .decrypt(DataProtectionClass::Complete, b"doc:1", &sealed_a)
            .is_err()
    );
    mgr_cold.unlock_class(DataProtectionClass::Complete).unwrap();
    assert_eq!(
        mgr_cold
            .decrypt(DataProtectionClass::Complete, b"doc:1", &sealed_a)
            .unwrap(),
        secret_a
    );

    // 6. Cryptographic shred of Class A -> PERMANENTLY IRRECOVERABLE (RAM + disk)!
    mgr_cold.shred_class(DataProtectionClass::Complete).unwrap();
    assert!(mgr_cold.is_shredded(DataProtectionClass::Complete).unwrap());
    assert!(
        mgr_cold
            .decrypt(DataProtectionClass::Complete, b"doc:1", &sealed_a)
            .is_err()
    );
    assert!(
        mgr_cold.unlock_class(DataProtectionClass::Complete).is_err(),
        "shredded Class A MUST refuse unlock permanently"
    );

    // Even a brand-new cold reopen cannot recover shredded Class A!
    let mgr_after_shred =
        DataProtectionClassManager::open(apple_kms_cold, "trajectdb.dp", &dp_state).unwrap();
    assert!(mgr_after_shred.is_shredded(DataProtectionClass::Complete).unwrap());
    assert!(mgr_after_shred.unlock_class(DataProtectionClass::Complete).is_err());
    // While Class C survived untouched!
    mgr_after_shred
        .unlock_class(DataProtectionClass::CompleteUntilFirstAuth)
        .unwrap();
    assert_eq!(
        mgr_after_shred
            .decrypt(DataProtectionClass::CompleteUntilFirstAuth, b"bg:1", &sealed_c)
            .unwrap(),
        b"background-index"
    );
}

// ============================================================================
// Test 7: Encrypted `.tsst` `meta_buf` (Zero Score-Name Leaks) &
//         Encrypted Secondary Index Scrubbing (`fulltext.tidx` + `vectors.thnsw`)
// ============================================================================

#[test]
fn test_7_encrypted_tsst_metadata_and_scrubber_encrypted_secondary_indexes() {
    let dir = TempDirGuard::new("tsst_meta_and_scrub");
    let db_dir = dir.path().join("enc_db");

    let master_key = generate_random_key().unwrap();
    let wrong_key = generate_random_key().unwrap();
    // Use agile TAE3 Cascade cipher suite on the whole DB KeyRing to prove full-stack TAE3 agility!
    let kr = KeyRing::new(1, master_key).with_cipher_suite(CipherSuite::CascadeAes256GcmXChaCha20);
    let wrong_kr = KeyRing::new(1, wrong_key);

    let score_name_canary = "CANARY_SECRET_METRIC_ZETA_99887766";
    let text_canary = "HYPER_CONFIDENTIAL_BM25_CANARY_TOKEN_443322";
    let tid = TraceId::new_random();

    // 7A. Ingest span (with text + vector embedding) + score with secret metric name, then flush!
    {
        let mut cfg = DbConfig::new(&db_dir);
        cfg.key_ring = Some(kr.clone());
        let db = TrajectDb::open(cfg).unwrap();

        let mut sp = Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            user_id: "alice".into(),
            name: "encrypted_rag_span".into(),
            kind: SpanKind::Llm,
            start_ns: 1_740_300_000_000_000_000,
            end_ns: 1_740_300_000_500_000_000,
            status: SpanStatus::Ok,
            embedding: Some(vec![0.6, 0.8, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0]),
            ..Span::default()
        };
        sp.attributes.insert(
            "prompt".into(),
            JsonValue::String(format!("secret prompt containing {text_canary}")),
        );
        db.ingest_span(sp).unwrap();

        let score = EvalScore {
            score_id: "sc_canary_001".into(),
            trace_id: tid,
            span_id: None,
            name: score_name_canary.into(),
            value_num: Some(0.97),
            value_bool: Some(true),
            value_cat: None,
            source: ScoreSource::LlmJudge,
            evaluator_version: "v3".into(),
            rationale: "confidential evaluation rationale".into(),
            experiment_id: String::new(),
            dataset_item_id: String::new(),
            created_ns: 1_740_300_001_000_000_000,
            version_ns: 1_740_300_001_000_000_000,
        };
        db.put_score(score).unwrap();
        db.flush().unwrap();
    }

    // 7B. Forensic check on EVERY `.tsst` file on disk: ZERO plaintext score metric name canary!
    let lsm_dir = db_dir.join("eval_lsm");
    let mut tsst_count = 0usize;
    for entry in fs::read_dir(&lsm_dir).unwrap().flatten() {
        let p = entry.path();
        if p.extension().and_then(|s| s.to_str()) == Some("tsst") {
            tsst_count += 1;
            let raw = fs::read(&p).unwrap();
            assert!(&raw[0..4] == b"TSST");
            // Check meta_buf slice starts with a valid AEAD envelope (`TAE3` Cascade)!
            let meta_len = u32::from_le_bytes(raw[4..8].try_into().unwrap()) as usize;
            let meta_slice = &raw[8..8 + meta_len];
            assert!(
                is_aead_envelope(meta_slice),
                ".tsst meta_buf MUST be sealed inside an AEAD envelope"
            );
            assert_eq!(
                envelope_cipher_suite(meta_slice),
                Some(CipherSuite::CascadeAes256GcmXChaCha20)
            );
            assert!(
                !contains_subslice(&raw, score_name_canary.as_bytes()),
                "FORENSIC LEAK: plaintext score metric name found in .tsst {:?}!",
                p
            );
            assert!(
                !contains_subslice(&raw, score_name_canary.to_ascii_lowercase().as_bytes()),
                "FORENSIC LEAK: lowercased score metric name found in .tsst {:?}!",
                p
            );
        }
    }
    assert!(tsst_count >= 1, "expected at least one flushed .tsst file");

    // EvalLsmStore open with no key or wrong key MUST fail closed; right key restores score!
    assert!(EvalLsmStore::open(&lsm_dir, 4 * 1024 * 1024).is_err());
    assert!(EvalLsmStore::open_with_keyring(&lsm_dir, 4 * 1024 * 1024, Some(wrong_kr.clone())).is_err());
    {
        let lsm_ok = EvalLsmStore::open_with_keyring(&lsm_dir, 4 * 1024 * 1024, Some(kr.clone()))
            .unwrap();
        let scores = lsm_ok.scores_for_trace(&tid).unwrap();
        assert_eq!(scores.len(), 1);
        assert_eq!(scores[0].name, score_name_canary);
    }

    // Verify backward compatibility: unencrypted EvalLsmStore still opens & reads cleanly!
    {
        let plain_lsm_dir = dir.path().join("plain_lsm");
        {
            let mut plain_lsm = EvalLsmStore::open(&plain_lsm_dir, 4 * 1024 * 1024).unwrap();
            plain_lsm
                .put_score(&EvalScore {
                    score_id: "plain_1".into(),
                    trace_id: tid,
                    span_id: None,
                    name: "plain_metric".into(),
                    value_num: Some(0.5),
                    value_bool: None,
                    value_cat: None,
                    source: ScoreSource::Human,
                    evaluator_version: "v1".into(),
                    rationale: String::new(),
                    experiment_id: String::new(),
                    dataset_item_id: String::new(),
                    created_ns: 1_740_300_002_000_000_000,
                    version_ns: 1_740_300_002_000_000_000,
                })
                .unwrap();
            plain_lsm.flush().unwrap();
        }
        let plain_reopen = EvalLsmStore::open(&plain_lsm_dir, 4 * 1024 * 1024).unwrap();
        let sc = plain_reopen.scores_for_trace(&tid).unwrap();
        assert_eq!(sc.len(), 1);
        assert_eq!(sc[0].name, "plain_metric");
    }

    // 7C. Scrubber on encrypted `fulltext.tidx` & `vectors.thnsw`!
    let tidx_path = db_dir.join("indexes/fulltext.tidx");
    let thnsw_path = db_dir.join("indexes/vectors.thnsw");
    assert!(tidx_path.exists(), "indexes/fulltext.tidx must exist");
    assert!(thnsw_path.exists(), "indexes/vectors.thnsw must exist");
    assert_eq!(
        envelope_cipher_suite(&fs::read(&tidx_path).unwrap()),
        Some(CipherSuite::CascadeAes256GcmXChaCha20)
    );
    assert_eq!(
        envelope_cipher_suite(&fs::read(&thnsw_path).unwrap()),
        Some(CipherSuite::CascadeAes256GcmXChaCha20)
    );

    // Clean scrub with correct KeyRing -> HEALTHY with both secondary indexes checked!
    let rep_ok = scrub_directory_with_keyring(&db_dir, Some(kr.clone()));
    assert!(
        rep_ok.is_healthy(),
        "clean encrypted scrub must have 0 corruptions, got {:?}",
        rep_ok.corruptions_found
    );
    assert_eq!(rep_ok.indexes_checked, 2);
    assert!(rep_ok.eval_ssts_checked >= 1);

    // Scrub WITHOUT KeyRing -> MUST flag both encrypted secondary indexes!
    let rep_nokey = scrub_directory_with_keyring(&db_dir, None);
    assert!(!rep_nokey.is_healthy());
    assert!(
        rep_nokey.corruptions_found.iter().any(|c| c.contains("fulltext.tidx")),
        "missing key must flag fulltext.tidx: {:?}",
        rep_nokey.corruptions_found
    );
    assert!(
        rep_nokey.corruptions_found.iter().any(|c| c.contains("vectors.thnsw")),
        "missing key must flag vectors.thnsw: {:?}",
        rep_nokey.corruptions_found
    );

    // Scrub with WRONG KeyRing -> MUST flag both encrypted secondary indexes!
    let rep_wrong = scrub_directory_with_keyring(&db_dir, Some(wrong_kr));
    assert!(!rep_wrong.is_healthy());
    assert!(
        rep_wrong.corruptions_found.iter().any(|c| c.contains("fulltext.tidx")),
        "wrong key must flag fulltext.tidx: {:?}",
        rep_wrong.corruptions_found
    );
    assert!(
        rep_wrong.corruptions_found.iter().any(|c| c.contains("vectors.thnsw")),
        "wrong key must flag vectors.thnsw: {:?}",
        rep_wrong.corruptions_found
    );

    // 1-bit tamper in encrypted `fulltext.tidx` -> scrubber catches it!
    let orig_tidx = fs::read(&tidx_path).unwrap();
    let mut bad_tidx = orig_tidx.clone();
    let flip_ft = bad_tidx.len() - 5;
    bad_tidx[flip_ft] ^= 0x01;
    fs::write(&tidx_path, &bad_tidx).unwrap();
    let rep_bad_ft = scrub_directory_with_keyring(&db_dir, Some(kr.clone()));
    assert!(
        rep_bad_ft
            .corruptions_found
            .iter()
            .any(|c| c.contains("fulltext.tidx")),
        "1-bit tamper in encrypted fulltext.tidx MUST be caught: {:?}",
        rep_bad_ft.corruptions_found
    );
    // Restore fulltext.tidx, then flip 1 bit in encrypted `vectors.thnsw` -> scrubber catches it!
    fs::write(&tidx_path, &orig_tidx).unwrap();
    let mut bad_hnsw = fs::read(&thnsw_path).unwrap();
    let flip_hnsw = bad_hnsw.len() - 5;
    bad_hnsw[flip_hnsw] ^= 0x01;
    fs::write(&thnsw_path, &bad_hnsw).unwrap();
    let rep_bad_hnsw = scrub_directory_with_keyring(&db_dir, Some(kr));
    assert!(
        rep_bad_hnsw
            .corruptions_found
            .iter()
            .any(|c| c.contains("vectors.thnsw")),
        "1-bit tamper in encrypted vectors.thnsw MUST be caught: {:?}",
        rep_bad_hnsw.corruptions_found
    );
}
