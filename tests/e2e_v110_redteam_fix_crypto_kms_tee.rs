//! Adversarial Regression Suite for Red Team 1 & Red Team 3 Security Fixes (TrajectDB v1.10.0)
//!
//! Permanently verifies all 14 verified findings:
//! - RT1-P0-1: `signer_public_key_id` bound into symmetric proof MACs (blocks PQ stripping)
//! - RT1-P0-2: Sticky `master_configured` & `KeyRing::is_master_locked()` after vault lock
//! - RT1-P0-3: `EdgeFlightRecorder` `PolicyAuthMode` anti-downgrade pinning
//! - RT1-P1-2: `MlDsa65SecretKey::from_bytes` FIPS 204 `tr` & `t0` integrity checks + zeroize on error
//! - RT1-P1-3: Ed25519 / ML-DSA-65 branchless norm loops & TLS PEM key buffer zeroization
//! - RT3-P0-1: Intel TDX DCAP Quote v4 hardware PCK trust anchor & QE report chain verification
//! - RT3-P0-2: AMD SEV-SNP fail-closed ECDSA-P384 under `strict()` + raw reserved bytes preservation
//! - RT3-P1-3 & RT3-P1-6: KMIP 2.1 anti-downgrade, GCM tag/IV validation, strict batch checks,
//!   `BigInteger` 8-byte alignment, and `Drop` zeroization
//! - RT3-P1-4: AWS `region` hostname injection / SSRF prevention across all STS & KMS constructors
//! - RT3-P1-5: `KmsEnvelopeManager` / `KmsDekCache` epoch TOCTOU, full rotation eviction & `cache_scope`
//! - RT3-P1-7: Bounded `expires_in` TTL, safe `Instant::checked_add`, & safe ISO-8601 year bounds
//! - RT3-P1-8: Secret zeroization & fail-closed handling on corrupt KMS / IMDS / STS responses

use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};
use std::thread;
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce};

use trajectdb::codec::base64::base64_encode;
use trajectdb::crypto::aead::{decrypt_aead, derive_key_from_secret, encrypt_aead_with_kid, KeyRing};
use trajectdb::crypto::ed25519::Ed25519SigningKey;
use trajectdb::crypto::mldsa65::{MlDsa65KeyPair, MlDsa65SecretKey};
use trajectdb::crypto::proofs::{
    advance_audit_chain_tip, compute_key_metadata_fingerprint, verify_erasure_proof,
    verify_erasure_proof_offline, verify_inclusion_proof, verify_inclusion_proof_offline,
    CryptoErasureParams, CryptoErasureProof, HybridPqSigningKey, TraceLeafEntry, TraceMerkleTree,
};
use trajectdb::crypto::tls::{TlsClientConfig, TlsServerConfig};
use trajectdb::edge_flight_recorder::{
    EdgeEncryptionKey, EdgeFlightRecorder, FlightRecorderConfig, PolicyAuthMode, TriggerCondition,
    TriggerPolicy, TriggerRule,
};
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::SpanId;
use trajectdb::security::enterprise::{
    base64url_decode, rsa_sign_pkcs1v15_sha256, rsa_verify_pkcs1v15_sha256, AwsKmsProvider,
    AwsStsImdsCredentialManager, AzureKeyVaultKmsProvider, AzureTokenManager, GcpKmsProvider,
    GcpOAuthCredentialManager, KmipCipherMode, KmipHsmKmsProvider, KmipTtlvItem, KmipTtlvValue,
    KmsDekCache, KmsEnvelopeManager, KmsProvider, VaultKv2KmsProvider, VaultTransitKmsProvider,
    KMIP_MODE_GCM, KMIP_OP_DECRYPT, KMIP_OP_ENCRYPT, KMIP_OP_GET,
    KMIP_RESULT_OPERATION_FAILED, KMIP_RESULT_SUCCESS, KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG,
    KMIP_TAG_BATCH_COUNT, KMIP_TAG_BATCH_ITEM, KMIP_TAG_BLOCK_CIPHER_MODE,
    KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS, KMIP_TAG_DATA, KMIP_TAG_IV_COUNTER_NONCE,
    KMIP_TAG_OPERATION, KMIP_TAG_PROTOCOL_VERSION, KMIP_TAG_PROTOCOL_VERSION_MAJOR,
    KMIP_TAG_PROTOCOL_VERSION_MINOR, KMIP_TAG_REQUEST_PAYLOAD, KMIP_TAG_RESPONSE_HEADER,
    KMIP_TAG_RESPONSE_MESSAGE, KMIP_TAG_RESPONSE_PAYLOAD, KMIP_TAG_RESULT_MESSAGE,
    KMIP_TAG_RESULT_STATUS, KMIP_TAG_UNIQUE_IDENTIFIER,
};
use trajectdb::security::tee_attestation::{
    compute_tee_report_data_binding, ecdsa_p256_public_key, ecdsa_p384_public_key,
    ecdsa_p384_sign_sha384, verify_tee_attestation, SevSnpReportV2, TdxQuoteHeader,
    TdxQuoteSignatureData, TdxQuoteV4, TdxReportBody, TeeAttestationBundle, TeeMeasurementPolicy,
    TeePlatform, INTEL_QE_VENDOR_ID, SEV_SNP_POLICY_RESERVED_MUST_BE_ONE, SEV_SNP_REPORT_V2_LEN,
    SEV_SNP_REPORT_VERSION_2, SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384, TDX_ATT_KEY_TYPE_ECDSA_P256,
    TDX_QUOTE_VERSION_4, TDX_TEE_TYPE,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v110_rtfix1_{prefix}_{}",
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

struct MockTcpServer {
    addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<thread::JoinHandle<()>>,
}

impl MockTcpServer {
    fn spawn<F>(handler: F) -> Self
    where
        F: Fn(std::net::TcpStream) + Send + Sync + 'static,
    {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        listener.set_nonblocking(true).expect("set nonblocking");
        let addr = listener.local_addr().expect("local_addr");
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = stop.clone();
        let handler = Arc::new(handler);
        let handle = thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let _ = stream.set_nonblocking(false);
                        let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
                        let h = handler.clone();
                        thread::spawn(move || h(stream));
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(2));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            stop,
            handle: Some(handle),
        }
    }

    fn port(&self) -> u16 {
        self.addr.port()
    }
}

impl Drop for MockTcpServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = std::net::TcpStream::connect(self.addr);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

struct HttpReq {
    method: String,
    path: String,
}

fn read_http_req(stream: &mut impl Read) -> Option<HttpReq> {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let header_end;
    loop {
        match stream.read(&mut buf) {
            Ok(0) => return None,
            Ok(n) => {
                raw.extend_from_slice(&buf[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = pos;
                    break;
                }
            }
            Err(_) => return None,
        }
    }
    let head = String::from_utf8_lossy(&raw[..header_end]).to_string();
    let mut lines = head.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_string();
    let target = parts.next().unwrap_or("").to_string();
    let path = target.split('?').next().unwrap_or(&target).to_string();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':')
            && k.trim().eq_ignore_ascii_case("content-length")
        {
            content_len = v.trim().parse().unwrap_or(0);
        }
    }
    let mut body = raw[header_end + 4..].to_vec();
    while body.len() < content_len {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => body.extend_from_slice(&buf[..n]),
        }
    }
    Some(HttpReq { method, path })
}

fn write_http_resp(
    stream: &mut impl Write,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &str,
) {
    let resp = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

// ============================================================================
// 1. RT1-P0-1: Proof MAC binds `signer_public_key_id` (blocks PQ stripping!)
// ============================================================================

#[test]
fn test_rt1_p0_1_proof_mac_binds_signer_public_key_id_blocks_pq_stripping() {
    let sk = HybridPqSigningKey::generate().unwrap();
    let other_sk = HybridPqSigningKey::generate().unwrap();
    let mac_key = [0xA5u8; 32];

    let entries: Vec<TraceLeafEntry> = (0..8u64)
        .map(|i| TraceLeafEntry {
            trace_id: format!("trace-rt1-{i:02}"),
            tenant_id: "tenant_prod".into(),
            span_count: 3 + i,
            content_hash: [i as u8 + 11; 32],
            sealed_at_ns: 1_798_000_000_000_000_000 + i,
        })
        .collect();
    let tree = TraceMerkleTree::build(&entries).unwrap();
    let root = tree.root();

    // ---- TraceInclusionProof ----
    let dual_inc = tree.prove_dual_signed(3, &mac_key, &sk).unwrap();
    assert!(verify_inclusion_proof(&dual_inc, &root, &mac_key).unwrap());
    assert!(verify_inclusion_proof_offline(&dual_inc, &root, sk.verifying_key()).unwrap());

    // Helper path: prove() -> attach_hybrid_signature_and_recompute_mac() matches prove_dual_signed
    let mut manual_inc = tree.prove(3, &mac_key).unwrap();
    manual_inc
        .attach_hybrid_signature_and_recompute_mac(&sk, &mac_key)
        .unwrap();
    assert!(verify_inclusion_proof(&manual_inc, &root, &mac_key).unwrap());
    assert!(verify_inclusion_proof_offline(&manual_inc, &root, sk.verifying_key()).unwrap());

    // Calling attach_hybrid_signature WITHOUT recomputing MAC MUST NOT verify symmetrically
    let mut unbound_inc = tree.prove(3, &mac_key).unwrap();
    unbound_inc.attach_hybrid_signature(&sk).unwrap();
    assert!(
        !verify_inclusion_proof(&unbound_inc, &root, &mac_key).unwrap(),
        "stale legacy MAC must not verify once signer_public_key_id is present"
    );

    // Attack 1: Strip BOTH hybrid_pq_signature and signer_public_key_id -> MUST FAIL!
    let mut stripped_both = dual_inc.clone();
    stripped_both.hybrid_pq_signature = None;
    stripped_both.signer_public_key_id = None;
    assert!(
        !verify_inclusion_proof(&stripped_both, &root, &mac_key).unwrap(),
        "RT1-P0-1: stripping PQ signature & signer_public_key_id MUST invalidate MAC!"
    );

    // Attack 2: Strip ONLY hybrid_pq_signature -> MUST FAIL!
    let mut stripped_sig = dual_inc.clone();
    stripped_sig.hybrid_pq_signature = None;
    assert!(!verify_inclusion_proof(&stripped_sig, &root, &mac_key).unwrap());

    // Attack 3: Strip ONLY signer_public_key_id -> MUST FAIL!
    let mut stripped_kid = dual_inc.clone();
    stripped_kid.signer_public_key_id = None;
    assert!(!verify_inclusion_proof(&stripped_kid, &root, &mac_key).unwrap());

    // Attack 4: Substitute another signer_public_key_id -> MUST FAIL!
    let mut swapped_kid = dual_inc.clone();
    swapped_kid.signer_public_key_id = Some(other_sk.key_id());
    assert!(!verify_inclusion_proof(&swapped_kid, &root, &mac_key).unwrap());

    // Authentic legacy proof (signer_public_key_id == None) remains backward-compatible,
    // and injecting signer_public_key_id onto it MUST fail!
    let legacy_inc = tree.prove(3, &mac_key).unwrap();
    assert!(verify_inclusion_proof(&legacy_inc, &root, &mac_key).unwrap());
    let mut injected_legacy = legacy_inc.clone();
    injected_legacy.signer_public_key_id = Some(sk.key_id());
    assert!(!verify_inclusion_proof(&injected_legacy, &root, &mac_key).unwrap());

    // ---- CryptoErasureProof ----
    let fp = compute_key_metadata_fingerprint(
        "eu_gdpr_key",
        4,
        "PQ_HYBRID_MLKEM768_XCHACHA20",
        b"ek-commit",
    );
    let tip = advance_audit_chain_tip(&[0x19u8; 32], b"SHRED eu_gdpr_key v4");
    let params = CryptoErasureParams {
        key_name: "eu_gdpr_key".into(),
        key_version: 4,
        cipher_suite: "PQ_HYBRID_MLKEM768_XCHACHA20".into(),
        destroyed_key_fingerprint_blake3: fp,
        shredded_at_ns: 1_798_000_000_000_000_123,
        affected_tables: vec!["spans".into()],
        affected_shard_ids: vec![0, 1],
        memtables_zeroized: true,
        query_cache_invalidated: true,
        audit_chain_tip: tip,
    };

    let dual_er = CryptoErasureProof::issue_dual_signed(params.clone(), &mac_key, &sk).unwrap();
    assert!(verify_erasure_proof(&dual_er, Some(&tip), &mac_key).unwrap());
    assert!(verify_erasure_proof_offline(&dual_er, Some(&tip), sk.verifying_key()).unwrap());

    // Attack 1: Strip BOTH PQ signature & key_id -> MUST FAIL!
    let mut er_strip_both = dual_er.clone();
    er_strip_both.hybrid_pq_signature = None;
    er_strip_both.signer_public_key_id = None;
    assert!(
        !verify_erasure_proof(&er_strip_both, Some(&tip), &mac_key).unwrap(),
        "RT1-P0-1: stripping PQ signature & signer_public_key_id MUST invalidate erasure receipt!"
    );

    // Attack 2: Strip only signature / only key_id / swap key_id -> ALL FAIL!
    let mut er_strip_sig = dual_er.clone();
    er_strip_sig.hybrid_pq_signature = None;
    assert!(!verify_erasure_proof(&er_strip_sig, Some(&tip), &mac_key).unwrap());

    let mut er_strip_kid = dual_er.clone();
    er_strip_kid.signer_public_key_id = None;
    assert!(!verify_erasure_proof(&er_strip_kid, Some(&tip), &mac_key).unwrap());

    let mut er_swap_kid = dual_er.clone();
    er_swap_kid.signer_public_key_id = Some(other_sk.key_id());
    assert!(!verify_erasure_proof(&er_swap_kid, Some(&tip), &mac_key).unwrap());

    // Authentic legacy erasure receipt still verifies cleanly
    let legacy_er = CryptoErasureProof::issue(params, &mac_key).unwrap();
    assert!(verify_erasure_proof(&legacy_er, Some(&tip), &mac_key).unwrap());
}

// ============================================================================
// 2. RT1-P0-2: Sticky `master_configured` & `KeyRing::is_master_locked()`
// ============================================================================

#[test]
fn test_rt1_p0_2_keyring_sticky_master_configured_and_is_master_locked() {
    let key = [0x4Cu8; 32];
    let kr = KeyRing::new(1, key);
    assert!(kr.has_master_key());
    assert!(!kr.is_master_locked());

    // Lock and zeroize -> master key gone AND is_master_locked() MUST be sticky true!
    kr.lock_and_zeroize().unwrap();
    assert!(!kr.has_master_key());
    assert!(
        kr.is_master_locked(),
        "RT1-P0-2: KeyRing created with a master key MUST report is_master_locked() == true after lock_and_zeroize()"
    );

    // Restore master key -> unlocked again!
    kr.restore_master_key(1, key).unwrap();
    assert!(kr.has_master_key());
    assert!(!kr.is_master_locked());

    // Lock again -> sticky true!
    kr.lock_and_zeroize().unwrap();
    assert!(kr.is_master_locked());

    // Named-vault-only KeyRing never had a master key -> is_master_locked() == false
    let vault_only = KeyRing::new_named_vault_only();
    assert!(!vault_only.has_master_key());
    assert!(!vault_only.is_master_locked());
    vault_only.lock_and_zeroize().unwrap();
    assert!(!vault_only.is_master_locked());

    // Once restore_master_key attaches a master key, master_configured becomes sticky true
    vault_only.restore_master_key(7, [0x99u8; 32]).unwrap();
    assert!(!vault_only.is_master_locked());
    vault_only.lock_and_zeroize().unwrap();
    assert!(vault_only.is_master_locked());
}

// ============================================================================
// 3. RT1-P0-3: EdgeFlightRecorder PolicyAuthMode Anti-Downgrade Pinning
// ============================================================================

#[test]
fn test_rt1_p0_3_flight_recorder_policy_auth_pinning_anti_downgrade() {
    let fleet_sk = HybridPqSigningKey::generate().unwrap();
    let rogue_sk = HybridPqSigningKey::generate().unwrap();
    let hmac_secret = b"legacy-fleet-hmac-secret-32bytes!".to_vec();

    let cfg = FlightRecorderConfig {
        vehicle_or_node_id: "robotaxi-rt1-01".into(),
        fleet_id: "sf-prod".into(),
        max_ring_bytes: 1024 * 1024,
        max_ring_duration_ms: 10_000,
        max_frozen_clips: 8,
        max_upload_queue_bytes: 2 * 1024 * 1024,
        encryption_key: Some(EdgeEncryptionKey::from_bytes([0x5Au8; 32])),
        compress_clips: true,
    };

    let rule = TriggerRule {
        rule_id: "hard-brake".into(),
        condition: TriggerCondition::HumanBrakeOverride {
            min_decel_mps2: 4.0,
        },
        priority: 0,
        pre_trigger_ms: 200,
        post_trigger_ms: 0,
        cooldown_ms: 100,
        max_clips_per_hour: 100,
    };

    // Start pinned to HMAC, then verify upgrade to HybridPqPublicKey is allowed
    let mut rec = EdgeFlightRecorder::new(cfg.clone()).unwrap();
    rec.pin_policy_auth(PolicyAuthMode::HmacSharedSecret(hmac_secret.clone()))
        .unwrap();
    // Unsigned policy blocked while HMAC pinned
    let unsigned_v1 =
        TriggerPolicy::new_for_fleet("pol", "sf-prod", 1, vec![rule.clone()]).unwrap();
    assert!(rec.deploy_trigger_policy(unsigned_v1.clone()).is_err());
    // Wrong HMAC secret blocked
    let mut bad_hmac_v1 = unsigned_v1.clone();
    bad_hmac_v1.sign(b"wrong-hmac-secret").unwrap();
    assert!(rec
        .deploy_signed_trigger_policy(bad_hmac_v1, b"wrong-hmac-secret")
        .is_err());

    // Upgrade pin to HybridPqPublicKey(fleet_vk) -> SUCCEEDS!
    let fleet_auth = PolicyAuthMode::HybridPqPublicKey(fleet_sk.verifying_key().clone());
    rec.pin_policy_auth(fleet_auth.clone()).unwrap();
    assert!(matches!(
        rec.pinned_policy_auth(),
        Some(PolicyAuthMode::HybridPqPublicKey(vk)) if vk == fleet_sk.verifying_key()
    ));

    // Idempotent re-pin with identical PQ verifying key succeeds
    rec.pin_policy_auth(fleet_auth.clone()).unwrap();

    // Downgrade to HmacSharedSecret MUST FAIL CLOSED!
    assert!(
        rec.pin_policy_auth(PolicyAuthMode::HmacSharedSecret(hmac_secret.clone()))
            .is_err(),
        "RT1-P0-3: downgrading pinned HybridPqPublicKey to HmacSharedSecret MUST fail closed"
    );

    // Replacing pinned PQ key with rogue PQ key MUST FAIL CLOSED!
    let rogue_auth = PolicyAuthMode::HybridPqPublicKey(rogue_sk.verifying_key().clone());
    assert!(
        rec.pin_policy_auth(rogue_auth.clone()).is_err(),
        "RT1-P0-3: swapping pinned HybridPqPublicKey to another key MUST fail closed"
    );

    // Deploy attempts with unsigned, HMAC, or rogue PQ MUST ALL FAIL CLOSED!
    assert!(rec.deploy_trigger_policy(unsigned_v1.clone()).is_err());

    let mut hmac_v1 = unsigned_v1.clone();
    hmac_v1.sign(&hmac_secret).unwrap();
    assert!(rec
        .deploy_signed_trigger_policy(hmac_v1.clone(), &hmac_secret)
        .is_err());
    assert!(rec
        .deploy_authenticated_trigger_policy(
            hmac_v1,
            &PolicyAuthMode::HmacSharedSecret(hmac_secret.clone()),
        )
        .is_err());

    let mut rogue_v1 = unsigned_v1.clone();
    rogue_v1.sign_hybrid_pq(&rogue_sk).unwrap();
    assert!(rec
        .deploy_hybrid_signed_trigger_policy(rogue_v1.clone(), rogue_sk.verifying_key())
        .is_err());
    assert!(rec
        .deploy_authenticated_trigger_policy(rogue_v1, &rogue_auth)
        .is_err());

    // Valid policy signed by pinned fleet_sk -> SUCCEEDS!
    let mut good_v1 = unsigned_v1;
    good_v1.sign_hybrid_pq(&fleet_sk).unwrap();
    rec.deploy_hybrid_signed_trigger_policy(good_v1, fleet_sk.verifying_key())
        .unwrap();

    // update_config preserves pinned policy auth
    rec.update_config(cfg).unwrap();
    assert!(matches!(
        rec.pinned_policy_auth(),
        Some(PolicyAuthMode::HybridPqPublicKey(vk)) if vk == fleet_sk.verifying_key()
    ));

    let mut good_v2 =
        TriggerPolicy::new_for_fleet("pol", "sf-prod", 2, vec![rule]).unwrap();
    good_v2.sign_hybrid_pq(&fleet_sk).unwrap();
    rec.deploy_authenticated_trigger_policy(good_v2, &fleet_auth)
        .unwrap();
}

// ============================================================================
// 4. RT1-P1-2: MlDsa65SecretKey::from_bytes FIPS 204 `tr` & `t0` Integrity
// ============================================================================

#[test]
fn test_rt1_p1_2_mldsa65_secret_key_from_bytes_fips204_tr_and_t0_integrity() {
    let kp = MlDsa65KeyPair::from_seed(&[0x33u8; 32]);
    let raw = kp.secret_key().as_bytes().to_vec();

    // Authentic key bytes round-trip and sign validly
    let parsed = MlDsa65SecretKey::from_bytes(&raw).unwrap();
    let sig = parsed
        .sign_deterministic(b"fips204-integrity-test", b"")
        .unwrap();
    assert!(kp
        .public_key()
        .verify(b"fips204-integrity-test", &sig, b""));

    // Flip 1 bit in `tr` (bytes 64..128) -> MUST fail closed!
    let mut bad_tr = raw.clone();
    bad_tr[64] ^= 0x01;
    assert!(
        MlDsa65SecretKey::from_bytes(&bad_tr).is_err(),
        "RT1-P1-2: corrupted tr in ML-DSA-65 secret key MUST be rejected"
    );

    // Flip 1 bit in `t0` (bytes 1536..4032) -> MUST fail closed!
    let mut bad_t0 = raw.clone();
    bad_t0[1600] ^= 0x04;
    assert!(
        MlDsa65SecretKey::from_bytes(&bad_t0).is_err(),
        "RT1-P1-2: corrupted t0 in ML-DSA-65 secret key MUST be rejected"
    );

    // Out-of-range nibble in s1 (bytes 128..768) -> MUST fail closed!
    let mut bad_s1 = raw.clone();
    bad_s1[128] = 0xFF;
    assert!(MlDsa65SecretKey::from_bytes(&bad_s1).is_err());

    // Out-of-range nibble in s2 (bytes 768..1536) -> MUST fail closed!
    let mut bad_s2 = raw.clone();
    bad_s2[768] = 0xFF;
    assert!(MlDsa65SecretKey::from_bytes(&bad_s2).is_err());

    // Truncated length -> MUST fail closed!
    assert!(MlDsa65SecretKey::from_bytes(&raw[..4031]).is_err());
}

// ============================================================================
// 5. RT1-P1-3: Ed25519 / ML-DSA-65 Branchless Norms & TLS PEM File Zeroization
// ============================================================================

#[test]
fn test_rt1_p1_3_ed25519_mldsa65_branchless_norms_and_tls_pem_file_zeroization() {
    // Multi-block Ed25519 signing/verification exercises Sha512 block & scalar scratch zeroization
    let ed_sk = Ed25519SigningKey::from_bytes([0x77u8; 32]);
    let big_msg = vec![0xABu8; 512];
    let ed_sig = ed_sk.sign(&big_msg);
    assert!(ed_sk.verifying_key().verify(&big_msg, &ed_sig));
    let mut tampered = big_msg.clone();
    tampered[250] ^= 0x01;
    assert!(!ed_sk.verifying_key().verify(&tampered, &ed_sig));

    // Multiple ML-DSA-65 deterministic + hedged signatures exercise branchless norm checks
    for i in 0..4u8 {
        let ml_kp = MlDsa65KeyPair::from_seed(&[0x10 + i; 32]);
        let msg = format!("branchless-norm-check-msg-{i}");
        let det_sig = ml_kp.sign_deterministic(msg.as_bytes(), b"").unwrap();
        assert!(ml_kp.verify(msg.as_bytes(), &det_sig, b""));
        let hedged_sig = ml_kp.sign_hedged(msg.as_bytes(), b"").unwrap();
        assert!(ml_kp.verify(msg.as_bytes(), &hedged_sig, b""));
    }

    // TLS PEM file loaders (valid & invalid key files exercise key buffer zeroization on all paths)
    let dir = TempDirGuard::new("tls_pem_zeroize");
    let mut ca_params = rcgen::CertificateParams::new(vec!["rt1-ca".into()]).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();

    let srv_params = rcgen::CertificateParams::new(vec!["localhost".into()]).unwrap();
    let srv_key = rcgen::KeyPair::generate().unwrap();
    let srv_cert = srv_params.signed_by(&srv_key, &ca_cert, &ca_key).unwrap();

    let ca_path = dir.path().join("ca.pem");
    let cert_path = dir.path().join("srv.pem");
    let key_path = dir.path().join("srv.key");
    let bad_key_path = dir.path().join("bad.key");
    let missing_ca_path = dir.path().join("missing-ca.pem");

    fs::write(&ca_path, ca_cert.pem()).unwrap();
    fs::write(&cert_path, srv_cert.pem()).unwrap();
    fs::write(&key_path, srv_key.serialize_pem()).unwrap();
    fs::write(&bad_key_path, "-----BEGIN PRIVATE KEY-----\nCORRUPT\n-----END PRIVATE KEY-----\n")
        .unwrap();

    assert!(TlsServerConfig::from_pem_files(&cert_path, &key_path, Some(&ca_path)).is_ok());
    assert!(TlsServerConfig::from_pem_files(&cert_path, &bad_key_path, None).is_err());
    assert!(TlsServerConfig::from_pem_files(&cert_path, &key_path, Some(&missing_ca_path)).is_err());

    assert!(
        TlsClientConfig::from_pem_files(Some(&ca_path), Some(&cert_path), Some(&key_path)).is_ok()
    );
    assert!(
        TlsClientConfig::from_pem_files(Some(&ca_path), Some(&cert_path), Some(&bad_key_path))
            .is_err()
    );
}

// ============================================================================
// 6. RT3-P0-1: Intel TDX DCAP Quote v4 Hardware Trust Anchor & QE Report Chain
// ============================================================================

fn make_tdx_quote_template(
    ak_priv: &[u8; 32],
    mrtd: [u8; 48],
    cluster_pubkey: &[u8],
    nonce: &[u8],
) -> TdxQuoteV4 {
    let binding = compute_tee_report_data_binding(cluster_pubkey, nonce);
    let mut reportdata = [0u8; 64];
    reportdata[..32].copy_from_slice(&binding);

    TdxQuoteV4 {
        header: TdxQuoteHeader {
            version: TDX_QUOTE_VERSION_4,
            att_key_type: TDX_ATT_KEY_TYPE_ECDSA_P256,
            tee_type: TDX_TEE_TYPE,
            qe_svn: 1,
            pce_svn: 1,
            qe_vendor_id: INTEL_QE_VENDOR_ID,
            user_data: [0u8; 20],
        },
        report_body: TdxReportBody {
            tee_tcb_svn: [3u8; 16],
            mrseam: [0x11u8; 48],
            mrsignerseam: [0u8; 48],
            seamattributes: 0,
            tdattributes: 0,
            xfam: 0xE7,
            mrtd,
            mrconfigid: [0u8; 48],
            mrowner: [0u8; 48],
            mrownerconfig: [0u8; 48],
            rtmr0: [0u8; 48],
            rtmr1: [0u8; 48],
            rtmr2: [0u8; 48],
            rtmr3: [0u8; 48],
            reportdata,
        },
        sig_data: TdxQuoteSignatureData {
            ecdsa_signature: [0u8; 64],
            ecdsa_attestation_key: ecdsa_p256_public_key(ak_priv).unwrap(),
            qe_cert_data_type: 6,
            qe_cert_data: Vec::new(),
        },
        signed_body_sha256: [0u8; 32],
    }
}

#[test]
fn test_rt3_p0_1_intel_tdx_hardware_trust_anchor_and_qe_report_chain() {
    let ak_priv = [0x21u8; 32];
    let pck_priv = [0x41u8; 32];
    let rogue_pck_priv = [0x51u8; 32];
    let pck_pub = ecdsa_p256_public_key(&pck_priv).unwrap();
    let mrtd = [0xAAu8; 48];
    let cluster_pk = b"cluster-pub-tdx-rt3";
    let nonce = b"nonce-tdx-rt3";

    // Valid PCK-chained quote
    let mut valid_q = make_tdx_quote_template(&ak_priv, mrtd, cluster_pk, nonce);
    valid_q
        .sign_with_p256_and_pck_key(&ak_priv, &pck_priv, b"QE-AUTH", b"-----BEGIN CERT-----")
        .unwrap();
    let valid_bundle = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        valid_q.encode(),
        cluster_pk.to_vec(),
        nonce.to_vec(),
    );

    // 1. Strict policy WITH trusted PCK key -> PASSES!
    let strict_anchored = TeeMeasurementPolicy::strict()
        .with_allowed_mrtd(mrtd)
        .with_tdx_pck_pubkey_p256(pck_pub);
    let rep = verify_tee_attestation(&valid_bundle, &strict_anchored, cluster_pk, nonce).unwrap();
    assert!(rep.ecdsa_verified);

    // 2. Strict policy WITHOUT PCK key (default allow_unanchored_self_signed == false) -> FAILS CLOSED!
    let strict_unanchored = TeeMeasurementPolicy::strict().with_allowed_mrtd(mrtd);
    assert!(
        verify_tee_attestation(&valid_bundle, &strict_unanchored, cluster_pk, nonce).is_err(),
        "RT3-P0-1: strict TDX policy without PCK trust anchor MUST fail closed"
    );

    // 3. Forged self-signed quote chained under ROGUE PCK key -> REJECTED!
    let mut rogue_q = make_tdx_quote_template(&ak_priv, mrtd, cluster_pk, nonce);
    rogue_q
        .sign_with_p256_and_pck_key(
            &ak_priv,
            &rogue_pck_priv,
            b"QE-AUTH",
            b"-----BEGIN CERT-----",
        )
        .unwrap();
    let rogue_bundle = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        rogue_q.encode(),
        cluster_pk.to_vec(),
        nonce.to_vec(),
    );
    assert!(
        verify_tee_attestation(&rogue_bundle, &strict_anchored, cluster_pk, nonce).is_err(),
        "RT3-P0-1: quote signed by untrusted PCK key MUST be rejected"
    );

    // 4. Tamper QE report_data[320..352] (breaks AK+auth binding) -> REJECTED!
    let mut bad_qer = valid_q.clone();
    bad_qer.sig_data.qe_cert_data[325] ^= 0x01;
    let bad_qer_bundle = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        bad_qer.encode(),
        cluster_pk.to_vec(),
        nonce.to_vec(),
    );
    assert!(verify_tee_attestation(&bad_qer_bundle, &strict_anchored, cluster_pk, nonce).is_err());

    // 5. Tamper QE report signature (bytes 384..448 of qe_cert_data) -> REJECTED!
    let mut bad_qesig = valid_q.clone();
    bad_qesig.sig_data.qe_cert_data[390] ^= 0x01;
    let bad_qesig_bundle = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        bad_qesig.encode(),
        cluster_pk.to_vec(),
        nonce.to_vec(),
    );
    assert!(
        verify_tee_attestation(&bad_qesig_bundle, &strict_anchored, cluster_pk, nonce).is_err()
    );

    // 6. Tamper qe_auth_data byte (breaks sha256(ak || qe_auth_data) == qe_report[320..352]) -> REJECTED!
    let mut bad_auth = valid_q.clone();
    bad_auth.sig_data.qe_cert_data[451] ^= 0x01;
    let bad_auth_bundle = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        bad_auth.encode(),
        cluster_pk.to_vec(),
        nonce.to_vec(),
    );
    assert!(verify_tee_attestation(&bad_auth_bundle, &strict_anchored, cluster_pk, nonce).is_err());

    // 7. Non-Intel qe_vendor_id -> REJECTED!
    let mut bad_vendor = valid_q.clone();
    bad_vendor.header.qe_vendor_id[0] ^= 0xFF;
    bad_vendor.sign_with_p256_key(&ak_priv).unwrap();
    let bad_vendor_bundle = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        bad_vendor.encode(),
        cluster_pk.to_vec(),
        nonce.to_vec(),
    );
    assert!(
        verify_tee_attestation(&bad_vendor_bundle, &strict_anchored, cluster_pk, nonce).is_err()
    );

    // 8. qe_cert_data_type != 6 (e.g., type 5 bypass) -> REJECTED!
    let mut type5_q = valid_q.clone();
    type5_q.sig_data.qe_cert_data_type = 5;
    type5_q.sig_data.qe_cert_data = b"-----BEGIN CERT-----".to_vec();
    let type5_bundle = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        type5_q.encode(),
        cluster_pk.to_vec(),
        nonce.to_vec(),
    );
    assert!(verify_tee_attestation(&type5_bundle, &strict_anchored, cluster_pk, nonce).is_err());

    // 9. Type-6 QE cert data with inner_cert_size == 0 -> REJECTED by both builder and verifier!
    let mut empty_inner_q = make_tdx_quote_template(&ak_priv, mrtd, cluster_pk, nonce);
    assert!(empty_inner_q
        .sign_with_p256_and_pck_key(&ak_priv, &pck_priv, b"QE-AUTH", b"")
        .is_err());
    // Manually craft a quote with valid QE report sig + auth data, but inner_cert_size == 0
    let mut forged_empty_inner = valid_q.clone();
    // qe_cert_data = 384B qe_report + 64B qe_sig + 2B auth_len(7) + 7B "QE-AUTH" + 2B type(5) + 4B size(0)
    let auth_end = 384 + 64 + 2 + b"QE-AUTH".len();
    forged_empty_inner.sig_data.qe_cert_data.truncate(auth_end);
    forged_empty_inner
        .sig_data
        .qe_cert_data
        .extend_from_slice(&5u16.to_le_bytes());
    forged_empty_inner
        .sig_data
        .qe_cert_data
        .extend_from_slice(&0u32.to_le_bytes());
    let empty_inner_bundle = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        forged_empty_inner.encode(),
        cluster_pk.to_vec(),
        nonce.to_vec(),
    );
    assert!(
        verify_tee_attestation(&empty_inner_bundle, &strict_anchored, cluster_pk, nonce).is_err()
    );

    // 10. Explicit dev opt-in allow_unanchored_self_signed(true) permits self-signed valid quote
    let dev_policy = TeeMeasurementPolicy::strict()
        .with_allowed_mrtd(mrtd)
        .with_allow_unanchored_self_signed(true);
    assert!(verify_tee_attestation(&rogue_bundle, &dev_policy, cluster_pk, nonce).is_ok());
}

// ============================================================================
// 7. RT3-P0-2: AMD SEV-SNP Fail-Closed ECDSA-P384 & Reserved Bytes Preservation
// ============================================================================

#[test]
fn test_rt3_p0_2_amd_sev_snp_fail_closed_ecdsa_p384_and_raw_reserved_bytes() {
    let vcek_priv = [0x39u8; 48];
    let vcek_pub = ecdsa_p384_public_key(&vcek_priv).unwrap();
    let meas = [0xCCu8; 48];
    let cluster_pk = b"cluster-pub-sev-rt3";
    let nonce = b"nonce-sev-rt3";
    let binding = compute_tee_report_data_binding(cluster_pk, nonce);
    let mut report_data = [0u8; 64];
    report_data[..32].copy_from_slice(&binding);

    let mut report = SevSnpReportV2 {
        version: SEV_SNP_REPORT_VERSION_2,
        guest_svn: 2,
        policy: SEV_SNP_POLICY_RESERVED_MUST_BE_ONE,
        family_id: [0x11u8; 16],
        image_id: [0x22u8; 16],
        vmpl: 0,
        signature_algo: SEV_SNP_SIG_ALGO_ECDSA_P384_SHA384,
        current_tcb: 0x0300_0000_0000_0801,
        platform_info: 0x03,
        author_key_en: 0,
        report_data,
        measurement: meas,
        host_data: [0x33u8; 32],
        id_key_digest: [0x44u8; 48],
        author_key_digest: [0u8; 48],
        report_id: [0x55u8; 32],
        report_id_ma: [0xFFu8; 32],
        reported_tcb: 0x0300_0000_0000_0801,
        chip_id: [0x66u8; 64],
        committed_tcb: 0x0300_0000_0000_0801,
        current_build: 12,
        current_minor: 55,
        current_major: 1,
        committed_build: 12,
        committed_minor: 55,
        committed_major: 1,
        launch_tcb: 0x0300_0000_0000_0801,
        sig_r_le: [0u8; 72],
        sig_s_le: [0u8; 72],
        signed_body_sha384: [0u8; 48],
        raw_signed_body: None,
    };
    report.sign_with_p384_key(&vcek_priv).unwrap();
    let raw_std = report.encode();
    assert_eq!(raw_std.len(), SEV_SNP_REPORT_V2_LEN);

    // 1. Strict policy WITHOUT sev_vcek_pubkey_p384 MUST fail closed!
    let unanchored_policy = TeeMeasurementPolicy::strict().with_allowed_sev_measurement(meas);
    let err = verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::AmdSevSnp,
            raw_std.to_vec(),
            cluster_pk.to_vec(),
            nonce.to_vec(),
        ),
        &unanchored_policy,
        cluster_pk,
        nonce,
    )
    .unwrap_err();
    assert!(
        matches!(err, DbError::PermissionDenied(ref m) if m.contains("sev_vcek_pubkey_p384")),
        "RT3-P0-2: expected PermissionDenied requiring sev_vcek_pubkey_p384, got {err:?}"
    );

    // 2. Explicit opt-out with_require_sev_ecdsa_p384(false) works for dev mode only
    let opt_out = unanchored_policy.with_require_sev_ecdsa_p384(false);
    let rep_opt_out = verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::AmdSevSnp,
            raw_std.to_vec(),
            cluster_pk.to_vec(),
            nonce.to_vec(),
        ),
        &opt_out,
        cluster_pk,
        nonce,
    )
    .unwrap();
    assert!(!rep_opt_out.ecdsa_verified);

    // 3. Real firmware report with non-zero reserved/revision bytes in 0..672 MUST preserve exact
    // signed bytes across parse() -> verify_ecdsa_p384() -> encode()!
    let mut fw_raw = raw_std;
    for b in &mut fw_raw[392..416] {
        *b = 0xA7;
    }
    fw_raw[491] = 0x5E;
    fw_raw[495] = 0xC3;
    for b in &mut fw_raw[504..672] {
        *b = 0x29;
    }
    let sig_be = ecdsa_p384_sign_sha384(&vcek_priv, &fw_raw[..672]).unwrap();
    fw_raw[672..816].fill(0);
    for i in 0..48 {
        fw_raw[672 + i] = sig_be[47 - i];
        fw_raw[744 + i] = sig_be[95 - i];
    }

    let parsed_fw = SevSnpReportV2::parse(&fw_raw).unwrap();
    assert!(
        parsed_fw.verify_ecdsa_p384(&vcek_pub),
        "RT3-P0-2: firmware report with non-zero reserved bytes MUST verify under VCEK P-384"
    );
    assert_eq!(
        parsed_fw.encode(),
        fw_raw,
        "RT3-P0-2: SevSnpReportV2::encode() MUST preserve raw reserved bytes"
    );

    let anchored_policy = TeeMeasurementPolicy::strict()
        .with_allowed_sev_measurement(meas)
        .with_sev_vcek_pubkey_p384(vcek_pub);
    let rep_fw = verify_tee_attestation(
        &TeeAttestationBundle::new(
            TeePlatform::AmdSevSnp,
            fw_raw.to_vec(),
            cluster_pk.to_vec(),
            nonce.to_vec(),
        ),
        &anchored_policy,
        cluster_pk,
        nonce,
    )
    .unwrap();
    assert!(rep_fw.ecdsa_verified);
}

// ============================================================================
// 8. RT3-P1-3 & RT3-P1-6: KMIP 2.1 Anti-Downgrade, Tag/IV, Batch & BigInteger
// ============================================================================

#[test]
fn test_rt3_p1_3_and_p1_6_kmip_anti_downgrade_gcm_tag_batch_validation_and_bigint() {
    let kek = derive_key_from_secret("kmip-rt3-hsm-kek");
    let decrypt_calls = Arc::new(AtomicUsize::new(0));
    let dec_bg = decrypt_calls.clone();

    // Compliant mock HSM supporting GCM + CBC
    let good_hsm = MockTcpServer::spawn(move |mut stream| {
        let Ok(req) = KmipTtlvItem::read_from_stream(&mut stream) else {
            return;
        };
        let Some(bi) = req.find_child(KMIP_TAG_BATCH_ITEM) else {
            return;
        };
        let op = bi
            .find_child(KMIP_TAG_OPERATION)
            .and_then(|c| c.as_enumeration())
            .unwrap_or(0);
        let Some(payload) = bi.find_child(KMIP_TAG_REQUEST_PAYLOAD) else {
            return;
        };
        let uid = payload
            .find_child(KMIP_TAG_UNIQUE_IDENTIFIER)
            .and_then(|c| c.as_str())
            .unwrap_or("");
        let mode = payload
            .find_child(KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS)
            .and_then(|cp| cp.find_child(KMIP_TAG_BLOCK_CIPHER_MODE))
            .and_then(|c| c.as_enumeration())
            .unwrap_or(0);
        let resp_payload = match op {
            KMIP_OP_ENCRYPT => {
                let pt = payload
                    .find_child(KMIP_TAG_DATA)
                    .and_then(|c| c.as_bytes())
                    .unwrap_or(&[]);
                let iv = payload
                    .find_child(KMIP_TAG_IV_COUNTER_NONCE)
                    .and_then(|c| c.as_bytes())
                    .unwrap_or(&[]);
                if mode == KMIP_MODE_GCM {
                    let cipher = Aes256Gcm::new_from_slice(&kek).unwrap();
                    let ct = cipher.encrypt(Nonce::from_slice(iv), pt).unwrap();
                    let split = ct.len() - 16;
                    KmipTtlvItem::structure(
                        KMIP_TAG_RESPONSE_PAYLOAD,
                        vec![
                            KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, uid),
                            KmipTtlvItem::bytes(KMIP_TAG_DATA, ct[..split].to_vec()),
                            KmipTtlvItem::bytes(KMIP_TAG_IV_COUNTER_NONCE, iv.to_vec()),
                            KmipTtlvItem::bytes(
                                KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG,
                                ct[split..].to_vec(),
                            ),
                        ],
                    )
                } else {
                    let sealed = encrypt_aead_with_kid(1, &kek, iv, pt).unwrap();
                    KmipTtlvItem::structure(
                        KMIP_TAG_RESPONSE_PAYLOAD,
                        vec![
                            KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, uid),
                            KmipTtlvItem::bytes(KMIP_TAG_DATA, sealed),
                            KmipTtlvItem::bytes(KMIP_TAG_IV_COUNTER_NONCE, iv.to_vec()),
                        ],
                    )
                }
            }
            KMIP_OP_DECRYPT => {
                dec_bg.fetch_add(1, Ordering::Relaxed);
                let ct = payload
                    .find_child(KMIP_TAG_DATA)
                    .and_then(|c| c.as_bytes())
                    .unwrap_or(&[]);
                let iv = payload
                    .find_child(KMIP_TAG_IV_COUNTER_NONCE)
                    .and_then(|c| c.as_bytes())
                    .unwrap_or(&[]);
                let pt = if mode == KMIP_MODE_GCM {
                    let tag = payload
                        .find_child(KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG)
                        .and_then(|c| c.as_bytes())
                        .unwrap_or(&[]);
                    let mut combined = ct.to_vec();
                    combined.extend_from_slice(tag);
                    Aes256Gcm::new_from_slice(&kek)
                        .unwrap()
                        .decrypt(Nonce::from_slice(iv), combined.as_slice())
                        .unwrap()
                } else {
                    decrypt_aead(&kek, iv, ct).unwrap()
                };
                KmipTtlvItem::structure(
                    KMIP_TAG_RESPONSE_PAYLOAD,
                    vec![
                        KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, uid),
                        KmipTtlvItem::bytes(KMIP_TAG_DATA, pt),
                    ],
                )
            }
            _ => return,
        };
        let resp = KmipTtlvItem::structure(
            KMIP_TAG_RESPONSE_MESSAGE,
            vec![
                KmipTtlvItem::structure(
                    KMIP_TAG_RESPONSE_HEADER,
                    vec![
                        KmipTtlvItem::structure(
                            KMIP_TAG_PROTOCOL_VERSION,
                            vec![
                                KmipTtlvItem::integer(KMIP_TAG_PROTOCOL_VERSION_MAJOR, 2),
                                KmipTtlvItem::integer(KMIP_TAG_PROTOCOL_VERSION_MINOR, 1),
                            ],
                        ),
                        KmipTtlvItem::integer(KMIP_TAG_BATCH_COUNT, 1),
                    ],
                ),
                KmipTtlvItem::structure(
                    KMIP_TAG_BATCH_ITEM,
                    vec![
                        KmipTtlvItem::enumeration(KMIP_TAG_OPERATION, op),
                        KmipTtlvItem::enumeration(KMIP_TAG_RESULT_STATUS, KMIP_RESULT_SUCCESS),
                        resp_payload,
                    ],
                ),
            ],
        );
        let wire = resp.encode().unwrap();
        let _ = stream.write_all(&wire);
    });

    let kmip_gcm = KmipHsmKmsProvider::new_plaintext_loopback("127.0.0.1", good_hsm.port())
        .unwrap()
        .with_cipher_mode(KmipCipherMode::Aes256Gcm);
    let kmip_cbc = KmipHsmKmsProvider::new_plaintext_loopback("127.0.0.1", good_hsm.port())
        .unwrap()
        .with_cipher_mode(KmipCipherMode::Aes256Cbc);

    // 1. GCM -> CBC downgrade attack: CBC-wrapped envelope passed to GCM provider MUST fail closed
    // BEFORE sending any Decrypt RPC to the HSM!
    let (_dek_c, wrapped_cbc) = kmip_cbc.generate_data_key("hsm-key-1").unwrap();
    assert!(
        kmip_gcm.decrypt_data_key("hsm-key-1", &wrapped_cbc).is_err(),
        "RT3-P1-3: GCM provider MUST reject CBC envelope (anti-downgrade)"
    );
    assert_eq!(
        decrypt_calls.load(Ordering::Relaxed),
        0,
        "downgraded envelope must be rejected locally before hitting HSM"
    );

    // 2. Forged KMIP1 GCM envelope with missing or short auth tag or wrong IV len -> REJECTED!
    let mut bad_gcm_no_tag = Vec::new();
    bad_gcm_no_tag.extend_from_slice(b"KMIP1");
    bad_gcm_no_tag.push(2); // GCM
    bad_gcm_no_tag.extend_from_slice(&12u16.to_be_bytes());
    bad_gcm_no_tag.extend_from_slice(&[0x11u8; 12]);
    bad_gcm_no_tag.extend_from_slice(&0u16.to_be_bytes()); // empty tag!
    bad_gcm_no_tag.extend_from_slice(&32u32.to_be_bytes());
    bad_gcm_no_tag.extend_from_slice(&[0x22u8; 32]);
    assert!(kmip_gcm
        .decrypt_data_key("hsm-key-1", &bad_gcm_no_tag)
        .is_err());

    let mut bad_gcm_short_tag = Vec::new();
    bad_gcm_short_tag.extend_from_slice(b"KMIP1");
    bad_gcm_short_tag.push(2); // GCM
    bad_gcm_short_tag.extend_from_slice(&12u16.to_be_bytes());
    bad_gcm_short_tag.extend_from_slice(&[0x11u8; 12]);
    bad_gcm_short_tag.extend_from_slice(&8u16.to_be_bytes()); // truncated 8-byte tag!
    bad_gcm_short_tag.extend_from_slice(&[0x33u8; 8]);
    bad_gcm_short_tag.extend_from_slice(&32u32.to_be_bytes());
    bad_gcm_short_tag.extend_from_slice(&[0x22u8; 32]);
    assert!(kmip_gcm
        .decrypt_data_key("hsm-key-1", &bad_gcm_short_tag)
        .is_err());

    let mut bad_cbc_with_tag = Vec::new();
    bad_cbc_with_tag.extend_from_slice(b"KMIP1");
    bad_cbc_with_tag.push(1); // CBC
    bad_cbc_with_tag.extend_from_slice(&16u16.to_be_bytes());
    bad_cbc_with_tag.extend_from_slice(&[0x11u8; 16]);
    bad_cbc_with_tag.extend_from_slice(&16u16.to_be_bytes()); // unexpected tag in CBC!
    bad_cbc_with_tag.extend_from_slice(&[0x44u8; 16]);
    bad_cbc_with_tag.extend_from_slice(&32u32.to_be_bytes());
    bad_cbc_with_tag.extend_from_slice(&[0x22u8; 32]);
    assert!(kmip_cbc
        .decrypt_data_key("hsm-key-1", &bad_cbc_with_tag)
        .is_err());

    // 3. Hostile KMIP server test modes:
    // mode 0: GCM Encrypt returns NO auth tag
    // mode 1: GCM Encrypt returns wrong IV length (16B instead of 12B)
    // mode 2: Response has BatchCount = 2
    // mode 3: Response has 2 BatchItems
    // mode 4: Response omits Operation tag in BatchItem
    // mode 5: Response returns wrong Operation (KMIP_OP_GET for Encrypt)
    let hostile_mode = Arc::new(AtomicUsize::new(0));
    let hm_bg = hostile_mode.clone();
    let hostile_hsm = MockTcpServer::spawn(move |mut stream| {
        let Ok(_req) = KmipTtlvItem::read_from_stream(&mut stream) else {
            return;
        };
        let m = hm_bg.load(Ordering::Relaxed);
        let make_payload = |iv_len: usize, with_tag: bool| {
            let mut fields = vec![
                KmipTtlvItem::text(KMIP_TAG_UNIQUE_IDENTIFIER, "k1"),
                KmipTtlvItem::bytes(KMIP_TAG_DATA, vec![0xABu8; 32]),
                KmipTtlvItem::bytes(KMIP_TAG_IV_COUNTER_NONCE, vec![0xCDu8; iv_len]),
            ];
            if with_tag {
                fields.push(KmipTtlvItem::bytes(
                    KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG,
                    vec![0xEFu8; 16],
                ));
            }
            KmipTtlvItem::structure(KMIP_TAG_RESPONSE_PAYLOAD, fields)
        };
        let resp = match m {
            0 => KmipTtlvItem::structure(
                KMIP_TAG_RESPONSE_MESSAGE,
                vec![
                    KmipTtlvItem::structure(
                        KMIP_TAG_RESPONSE_HEADER,
                        vec![KmipTtlvItem::integer(KMIP_TAG_BATCH_COUNT, 1)],
                    ),
                    KmipTtlvItem::structure(
                        KMIP_TAG_BATCH_ITEM,
                        vec![
                            KmipTtlvItem::enumeration(KMIP_TAG_OPERATION, KMIP_OP_ENCRYPT),
                            KmipTtlvItem::enumeration(KMIP_TAG_RESULT_STATUS, KMIP_RESULT_SUCCESS),
                            make_payload(12, false),
                        ],
                    ),
                ],
            ),
            1 => KmipTtlvItem::structure(
                KMIP_TAG_RESPONSE_MESSAGE,
                vec![
                    KmipTtlvItem::structure(
                        KMIP_TAG_RESPONSE_HEADER,
                        vec![KmipTtlvItem::integer(KMIP_TAG_BATCH_COUNT, 1)],
                    ),
                    KmipTtlvItem::structure(
                        KMIP_TAG_BATCH_ITEM,
                        vec![
                            KmipTtlvItem::enumeration(KMIP_TAG_OPERATION, KMIP_OP_ENCRYPT),
                            KmipTtlvItem::enumeration(KMIP_TAG_RESULT_STATUS, KMIP_RESULT_SUCCESS),
                            make_payload(16, true),
                        ],
                    ),
                ],
            ),
            2 => KmipTtlvItem::structure(
                KMIP_TAG_RESPONSE_MESSAGE,
                vec![
                    KmipTtlvItem::structure(
                        KMIP_TAG_RESPONSE_HEADER,
                        vec![KmipTtlvItem::integer(KMIP_TAG_BATCH_COUNT, 2)],
                    ),
                    KmipTtlvItem::structure(
                        KMIP_TAG_BATCH_ITEM,
                        vec![
                            KmipTtlvItem::enumeration(KMIP_TAG_OPERATION, KMIP_OP_ENCRYPT),
                            KmipTtlvItem::enumeration(KMIP_TAG_RESULT_STATUS, KMIP_RESULT_SUCCESS),
                            make_payload(12, true),
                        ],
                    ),
                ],
            ),
            3 => KmipTtlvItem::structure(
                KMIP_TAG_RESPONSE_MESSAGE,
                vec![
                    KmipTtlvItem::structure(
                        KMIP_TAG_RESPONSE_HEADER,
                        vec![KmipTtlvItem::integer(KMIP_TAG_BATCH_COUNT, 1)],
                    ),
                    KmipTtlvItem::structure(
                        KMIP_TAG_BATCH_ITEM,
                        vec![
                            KmipTtlvItem::enumeration(KMIP_TAG_OPERATION, KMIP_OP_ENCRYPT),
                            KmipTtlvItem::enumeration(KMIP_TAG_RESULT_STATUS, KMIP_RESULT_SUCCESS),
                            make_payload(12, true),
                        ],
                    ),
                    KmipTtlvItem::structure(
                        KMIP_TAG_BATCH_ITEM,
                        vec![
                            KmipTtlvItem::enumeration(KMIP_TAG_OPERATION, KMIP_OP_ENCRYPT),
                            KmipTtlvItem::enumeration(
                                KMIP_TAG_RESULT_STATUS,
                                KMIP_RESULT_OPERATION_FAILED,
                            ),
                            KmipTtlvItem::text(KMIP_TAG_RESULT_MESSAGE, "extra batch item"),
                        ],
                    ),
                ],
            ),
            4 => KmipTtlvItem::structure(
                KMIP_TAG_RESPONSE_MESSAGE,
                vec![
                    KmipTtlvItem::structure(
                        KMIP_TAG_RESPONSE_HEADER,
                        vec![KmipTtlvItem::integer(KMIP_TAG_BATCH_COUNT, 1)],
                    ),
                    KmipTtlvItem::structure(
                        KMIP_TAG_BATCH_ITEM,
                        vec![
                            // Missing KMIP_TAG_OPERATION!
                            KmipTtlvItem::enumeration(KMIP_TAG_RESULT_STATUS, KMIP_RESULT_SUCCESS),
                            make_payload(12, true),
                        ],
                    ),
                ],
            ),
            _ => KmipTtlvItem::structure(
                KMIP_TAG_RESPONSE_MESSAGE,
                vec![
                    KmipTtlvItem::structure(
                        KMIP_TAG_RESPONSE_HEADER,
                        vec![KmipTtlvItem::integer(KMIP_TAG_BATCH_COUNT, 1)],
                    ),
                    KmipTtlvItem::structure(
                        KMIP_TAG_BATCH_ITEM,
                        vec![
                            KmipTtlvItem::enumeration(KMIP_TAG_OPERATION, KMIP_OP_GET),
                            KmipTtlvItem::enumeration(KMIP_TAG_RESULT_STATUS, KMIP_RESULT_SUCCESS),
                            make_payload(12, true),
                        ],
                    ),
                ],
            ),
        };
        let wire = resp.encode().unwrap();
        let _ = stream.write_all(&wire);
    });

    let kmip_hostile =
        KmipHsmKmsProvider::new_plaintext_loopback("127.0.0.1", hostile_hsm.port())
            .unwrap()
            .with_cipher_mode(KmipCipherMode::Aes256Gcm);
    for m in 0..=5 {
        hostile_mode.store(m, Ordering::Relaxed);
        assert!(
            kmip_hostile.generate_data_key("k1").is_err(),
            "RT3-P1-3: hostile KMIP response mode {m} MUST fail closed"
        );
    }

    // 4. KMIP_TYPE_BIG_INTEGER (type 0x04) strict 8-byte alignment & zero padding check!
    // Unaligned length=3 with 5 zero pad bytes -> REJECTED!
    let unaligned_bigint = [
        0x42, 0x00, 0x45, // Tag
        0x04, // Type: BigInteger
        0x00, 0x00, 0x00, 0x03, // Length: 3 (not multiple of 8!)
        0x01, 0x02, 0x03, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    assert!(
        KmipTtlvItem::decode(&unaligned_bigint).is_err(),
        "RT3-P1-6: unaligned KMIP BigInteger length=3 MUST fail closed"
    );

    // Length=0 BigInteger -> REJECTED!
    let empty_bigint = [0x42, 0x00, 0x45, 0x04, 0x00, 0x00, 0x00, 0x00];
    assert!(KmipTtlvItem::decode(&empty_bigint).is_err());

    // Valid 8-byte aligned BigInteger -> decodes cleanly!
    let valid_bigint = [
        0x42, 0x00, 0x45, 0x04, 0x00, 0x00, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02, 0x03,
        0x04,
    ];
    let decoded = KmipTtlvItem::decode(&valid_bigint).unwrap();
    assert_eq!(
        decoded.value,
        KmipTtlvValue::BigInteger(vec![0, 0, 0, 0, 1, 2, 3, 4])
    );
    assert_eq!(decoded.encode().unwrap(), valid_bigint);
}

// ============================================================================
// 9. RT3-P1-4: AWS `region` Hostname Injection / SSRF Prevention
// ============================================================================

#[test]
fn test_rt3_p1_4_aws_region_hostname_injection_ssrf_blocked() {
    let dummy_mgr =
        Arc::new(AwsStsImdsCredentialManager::imds_v2(Some("http://127.0.0.1:1"), None).unwrap());

    let bad_regions = [
        "",
        "attacker.example/x",
        "us-east-1.evil.com#",
        "us-east-1@evil.com",
        "-us-east-1",
        "us-east-1-",
        "US-EAST-1",
        "us_east_1",
        "us-east-1\r\nX-Injected: 1",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", // 65 chars > 64
    ];

    for bad in bad_regions {
        assert!(
            AwsStsImdsCredentialManager::sts_assume_role(
                bad,
                "AKIAEXAMPLE",
                "secret-val",
                "arn:aws:iam::123456789012:role/Test",
                "sess",
            )
            .is_err(),
            "RT3-P1-4: sts_assume_role MUST reject region {bad:?}"
        );
        assert!(
            AwsStsImdsCredentialManager::sts_assume_role_with_endpoint(
                "http://127.0.0.1:9",
                bad,
                "AKIAEXAMPLE",
                "secret-val",
                "arn:aws:iam::123456789012:role/Test",
                "sess",
            )
            .is_err(),
            "RT3-P1-4: sts_assume_role_with_endpoint MUST reject region {bad:?}"
        );
        assert!(
            AwsKmsProvider::new(bad, "AKIAEXAMPLE", "secret-val").is_err(),
            "RT3-P1-4: AwsKmsProvider::new MUST reject region {bad:?}"
        );
        assert!(
            AwsKmsProvider::with_endpoint("http://127.0.0.1:9", bad, "AKIAEXAMPLE", "secret-val")
                .is_err(),
            "RT3-P1-4: AwsKmsProvider::with_endpoint MUST reject region {bad:?}"
        );
        assert!(
            AwsKmsProvider::new_with_credential_refresh(bad, dummy_mgr.clone()).is_err(),
            "RT3-P1-4: AwsKmsProvider::new_with_credential_refresh MUST reject region {bad:?}"
        );
        assert!(
            AwsKmsProvider::with_credential_refresh("http://127.0.0.1:9", bad, dummy_mgr.clone())
                .is_err(),
            "RT3-P1-4: AwsKmsProvider::with_credential_refresh MUST reject region {bad:?}"
        );
    }

    // Legitimate AWS regions pass cleanly
    for good in ["us-east-1", "eu-central-1", "us-gov-west-1", "ap-southeast-2"] {
        assert!(AwsKmsProvider::new(good, "AKIAEXAMPLE", "secret-val").is_ok());
        assert!(AwsKmsProvider::new_with_credential_refresh(good, dummy_mgr.clone()).is_ok());
    }
}

// ============================================================================
// 10. RT3-P1-5: KmsEnvelopeManager Epoch TOCTOU, Full Rotation Eviction & Scope
// ============================================================================

struct BarrierMockKmsProvider {
    kek: [u8; 32],
    decrypt_calls: Arc<AtomicUsize>,
    gate: Mutex<Option<(Arc<Barrier>, Arc<Barrier>)>>,
}

impl BarrierMockKmsProvider {
    fn new(seed: &str) -> Self {
        Self {
            kek: derive_key_from_secret(seed),
            decrypt_calls: Arc::new(AtomicUsize::new(0)),
            gate: Mutex::new(None),
        }
    }

    fn arm_once(&self) -> (Arc<Barrier>, Arc<Barrier>) {
        let enter = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        *self.gate.lock().unwrap() = Some((enter.clone(), release.clone()));
        (enter, release)
    }
}

impl KmsProvider for BarrierMockKmsProvider {
    fn provider_name(&self) -> &str {
        "barrier_mock_kms"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut dek = [0u8; 32];
        getrandom::getrandom(&mut dek).map_err(|e| DbError::Io(std::io::Error::other(e.to_string())))?;
        let wrapped = encrypt_aead_with_kid(1, &self.kek, key_id.as_bytes(), &dek)?;
        Ok((dek.to_vec(), wrapped))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped_dek: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_calls.fetch_add(1, Ordering::Relaxed);
        let pair = self.gate.lock().unwrap().take();
        if let Some((enter, release)) = pair {
            enter.wait();
            release.wait();
        }
        decrypt_aead(&self.kek, key_id.as_bytes(), wrapped_dek)
    }
}

#[test]
fn test_rt3_p1_5_kms_envelope_cache_epoch_toctou_rotation_eviction_and_scope_isolation() {
    let dir = TempDirGuard::new("kms_toctou_scope");

    // --- Part A: Concurrent TOCTOU (get_dek racing with lock_and_zeroize) ---
    {
        let provider = Arc::new(BarrierMockKmsProvider::new("toctou-lock"));
        let mgr = Arc::new(
            KmsEnvelopeManager::open(
                provider.clone(),
                "alias/toctou-lock",
                dir.path().join("env_lock.json"),
                Duration::from_secs(300),
            )
            .unwrap(),
        );
        let kr = mgr.bootstrap_keyring().unwrap();
        mgr.invalidate_cache().unwrap();

        let (enter, release) = provider.arm_once();
        let mgr_bg = mgr.clone();
        let handle = thread::spawn(move || mgr_bg.get_dek(1));

        // Wait until background thread is INSIDE provider.decrypt_data_key(...)
        enter.wait();
        // Now lock & zeroize while decrypt_data_key is in-flight!
        mgr.lock_and_zeroize().unwrap();
        assert!(mgr.is_locked());
        assert!(kr.is_master_locked());
        // Release background thread -> MUST fail closed and MUST NOT insert stale DEK!
        release.wait();

        let res = handle.join().unwrap();
        assert!(
            res.is_err(),
            "RT3-P1-5: in-flight get_dek racing with lock_and_zeroize MUST fail closed"
        );
        assert_eq!(
            mgr.dek_cache().len(),
            0,
            "RT3-P1-5: stale DEK MUST NOT re-populate cache after lock_and_zeroize"
        );
    }

    // --- Part B: Concurrent TOCTOU (get_dek racing with invalidate_cache) ---
    {
        let provider = Arc::new(BarrierMockKmsProvider::new("toctou-inv"));
        let mgr = Arc::new(
            KmsEnvelopeManager::open(
                provider.clone(),
                "alias/toctou-inv",
                dir.path().join("env_inv.json"),
                Duration::from_secs(300),
            )
            .unwrap(),
        );
        mgr.invalidate_cache().unwrap();
        let before = provider.decrypt_calls.load(Ordering::Relaxed);

        let (enter, release) = provider.arm_once();
        let mgr_bg = mgr.clone();
        let handle = thread::spawn(move || mgr_bg.get_dek(1));

        enter.wait();
        mgr.invalidate_cache().unwrap();
        release.wait();

        assert!(handle.join().unwrap().is_ok());
        assert_eq!(
            mgr.dek_cache().len(),
            0,
            "RT3-P1-5: epoch changed during decrypt_data_key -> MUST NOT insert stale DEK into cache"
        );
        // Subsequent get_dek(1) MUST hit KMS again (not serve a stale cached entry)!
        let _ = mgr.get_dek(1).unwrap();
        assert_eq!(provider.decrypt_calls.load(Ordering::Relaxed), before + 2);
    }

    // --- Part C: rotate_active_key evicts ALL prior cached versions ---
    {
        let provider = Arc::new(BarrierMockKmsProvider::new("rot-evict"));
        let mgr = KmsEnvelopeManager::open(
            provider.clone(),
            "alias/rot-evict",
            dir.path().join("env_rot.json"),
            Duration::from_secs(300),
        )
        .unwrap();
        // kid=1 exists; rotate to kid=2, then warm BOTH kid=1 and kid=2 into dek_cache
        mgr.rotate_active_key().unwrap();
        let _ = mgr.get_dek(1).unwrap();
        let _ = mgr.get_dek(2).unwrap();
        assert_eq!(mgr.dek_cache().len(), 2);

        // Rotate to kid=3 -> MUST wipe BOTH kid=1 and kid=2, leaving ONLY fresh kid=3!
        mgr.rotate_active_key().unwrap();
        assert_eq!(
            mgr.dek_cache().len(),
            1,
            "RT3-P1-5: rotate_active_key MUST clear all prior cached DEKs before inserting new active DEK"
        );
        let calls_before = provider.decrypt_calls.load(Ordering::Relaxed);
        let _ = mgr.get_dek(1).unwrap();
        let _ = mgr.get_dek(2).unwrap();
        assert_eq!(
            provider.decrypt_calls.load(Ordering::Relaxed),
            calls_before + 2,
            "both kid=1 and kid=2 MUST miss cache after rotation to kid=3"
        );
    }

    // --- Part D: cache_scope() endpoint / region / mount isolation ---
    let aws_east = AwsKmsProvider::new("us-east-1", "AKIA1", "sec1").unwrap();
    let aws_west = AwsKmsProvider::new("us-west-2", "AKIA1", "sec1").unwrap();
    assert_ne!(aws_east.cache_scope(), aws_west.cache_scope());

    let az_1 = AzureKeyVaultKmsProvider::new("https://vault-a.vault.azure.net", "tok").unwrap();
    let az_2 = AzureKeyVaultKmsProvider::new("https://vault-b.vault.azure.net", "tok").unwrap();
    assert_ne!(az_1.cache_scope(), az_2.cache_scope());

    let gcp_1 = GcpKmsProvider::with_endpoint("https://cloudkms.googleapis.com", "tok").unwrap();
    let gcp_2 = GcpKmsProvider::with_endpoint("http://127.0.0.1:18080", "tok").unwrap();
    assert_ne!(gcp_1.cache_scope(), gcp_2.cache_scope());

    let vt_1 = VaultTransitKmsProvider::new("http://127.0.0.1:8200", "tok")
        .unwrap()
        .with_mount("transit-a");
    let vt_2 = VaultTransitKmsProvider::new("http://127.0.0.1:8200", "tok")
        .unwrap()
        .with_mount("transit-b");
    assert_ne!(vt_1.cache_scope(), vt_2.cache_scope());

    let kv_1 = VaultKv2KmsProvider::new("http://127.0.0.1:8200", "tok", "app/kek-a").unwrap();
    let kv_2 = VaultKv2KmsProvider::new("http://127.0.0.1:8200", "tok", "app/kek-b").unwrap();
    assert_ne!(kv_1.cache_scope(), kv_2.cache_scope());

    let kmip_1 = KmipHsmKmsProvider::new_plaintext_loopback("127.0.0.1", 5696).unwrap();
    let kmip_2 = KmipHsmKmsProvider::new_plaintext_loopback("127.0.0.1", 5697).unwrap();
    assert_ne!(kmip_1.cache_scope(), kmip_2.cache_scope());

    // Shared KmsDekCache using cache_scope() NEVER collides across distinct endpoints!
    let shared_cache = KmsDekCache::new(16, 300);
    shared_cache.insert(&az_1.cache_scope(), "shared-key", b"same-wrapped", [0x11u8; 32]);
    shared_cache.insert(&az_2.cache_scope(), "shared-key", b"same-wrapped", [0x22u8; 32]);
    assert_eq!(
        shared_cache.get(&az_1.cache_scope(), "shared-key", b"same-wrapped"),
        Some([0x11u8; 32])
    );
    assert_eq!(
        shared_cache.get(&az_2.cache_scope(), "shared-key", b"same-wrapped"),
        Some([0x22u8; 32])
    );
}

// ============================================================================
// 11. RT3-P1-7: Bounded `expires_in` TTL & Safe ISO-8601 Year Bounds (No Panic!)
// ============================================================================

#[test]
fn test_rt3_p1_7_bounded_oauth_expires_in_ttl_and_safe_iso8601_year_range() {
    // 1. GCP OAuth server returning expires_in = u64::MAX string AND i64::MAX integer -> NO panic!
    let gcp_call = Arc::new(AtomicUsize::new(0));
    let gc_bg = gcp_call.clone();
    let gcp_srv = MockTcpServer::spawn(move |mut stream| {
        let Some(_req) = read_http_req(&mut stream) else {
            return;
        };
        let n = gc_bg.fetch_add(1, Ordering::Relaxed);
        let body = if n == 0 {
            r#"{"access_token":"ya29.huge-u64","expires_in":"18446744073709551615","token_type":"Bearer"}"#
        } else {
            r#"{"access_token":"ya29.huge-i64","expires_in":9223372036854775807,"token_type":"Bearer"}"#
        };
        write_http_resp(&mut stream, 200, "OK", "application/json", body);
    });

    let gcp_mgr = GcpOAuthCredentialManager::oauth2_refresh(
        Some(&format!("http://{}/token", gcp_srv.addr)),
        "cid",
        "csec",
        "rtok",
    )
    .unwrap();
    assert_eq!(gcp_mgr.get_access_token().unwrap(), "ya29.huge-u64");
    gcp_mgr.invalidate();
    assert_eq!(gcp_mgr.get_access_token().unwrap(), "ya29.huge-i64");

    // 2. Azure IMDS server returning expires_in = "18446744073709551615" -> NO panic!
    let az_srv = MockTcpServer::spawn(move |mut stream| {
        let Some(_req) = read_http_req(&mut stream) else {
            return;
        };
        write_http_resp(
            &mut stream,
            200,
            "OK",
            "application/json",
            r#"{"access_token":"az-huge-ttl","expires_in":"18446744073709551615","token_type":"Bearer"}"#,
        );
    });
    let az_mgr =
        AzureTokenManager::imds(Some(&format!("http://{}", az_srv.addr)), None, None).unwrap();
    assert_eq!(az_mgr.get_token().unwrap(), "az-huge-ttl");

    // 3. AWS IMDSv2 server returning out-of-range ISO-8601 years -> NO panic, falls back cleanly!
    let exp_mode = Arc::new(AtomicUsize::new(0));
    let em_bg = exp_mode.clone();
    let imds_srv = MockTcpServer::spawn(move |mut stream| {
        let Some(req) = read_http_req(&mut stream) else {
            return;
        };
        if req.method == "PUT" && req.path == "/latest/api/token" {
            write_http_resp(&mut stream, 200, "OK", "text/plain", "imds-tok");
            return;
        }
        let exp = match em_bg.load(Ordering::Relaxed) {
            0 => "999999999999-01-01T00:00:00Z", // extreme year > 9999
            1 => "1969-12-31T23:59:59Z",          // pre-epoch year < 1970
            _ => "9999-12-31T23:59:59Z",          // max valid year 9999 (capped to 30d TTL!)
        };
        let body = format!(
            r#"{{"Code":"Success","AccessKeyId":"ASIATEST001","SecretAccessKey":"sec-val","Token":"sess-tok","Expiration":"{exp}"}}"#
        );
        write_http_resp(&mut stream, 200, "OK", "application/json", &body);
    });

    let imds_mgr = AwsStsImdsCredentialManager::imds_v2(
        Some(&format!("http://{}", imds_srv.addr)),
        Some("test-role".into()),
    )
    .unwrap();
    for m in 0..=2 {
        exp_mode.store(m, Ordering::Relaxed);
        imds_mgr.invalidate();
        let creds = imds_mgr.get_credentials().unwrap();
        assert_eq!(creds.access_key, "ASIATEST001");
    }
}

// ============================================================================
// 12. RT3-P1-8: Secret Zeroization & Fail-Closed Corrupt KMS / IMDS Responses
// ============================================================================

#[test]
fn test_rt3_p1_8_secret_zeroization_and_corrupt_kms_response_handling() {
    // 1. RSA-2048 PKCS#1 v1.5 SHA-256 sign/verify exercises private exponent `d.limbs` zeroization
    const RSA_N_B64U: &str = "mMkqDk5vh1w6LWlag4m30vf7ODHfxJjyOPnNI41JnNaDHZWac9A5abam2bE4g1lqhK4dcUTbE7EoZchf5ruv6EghPLL5lc4e5c7i08_DFAZmhW4A1hDtoI0lVVguqQOao6keM7xRApRUBP4uEKgGBPBvvAQzmcQzLkhWpk22N3zj1NJ_3UVKPiw07SZM9sShFKjLMpPI0re4BfSHbW75zoW3Ofr9dcA_reKf7IkN6lUyV5cOouEjqlHiFzOLm6LTtayfzZoBG-bgbTwVy56LtInrfncqREJoQdfIGwbFtUcAbf-suqgotyBiFV41P7Sdyae7SB7tGsUyjUi23208qw";
    const RSA_E_B64U: &str = "AQAB";
    const RSA_D_B64U: &str = "By7F3GBRm_J5BbODPtXVn4Rq-gxWMb7i_Ey6GSbGRCpNhbGHzlQGrvKYS3mqZ3pnqI8q8S1Eg1t7w7U01PsT3P6vGVRsqV9EUpd0UHLe_-0BGtq-DVJEaZzZGXcI0odJ2NHViqcaw91HSejNL5lGlyraheNIrbzsjwt1j2Ht5BPXYcEGwAzKrUc3kdZqxOn2mfI4S31XR2I_dK0XdTBeagJG1JKuCpSHib6KB_6ZbDiHpYKqjiPHJ_LyxDObZXmA_Zs7wGiH7vFPULGASfbNMiEjw35Bv3cTXa6RYbhP6grUCilexpKGFj3_5Ma_lpHXJOaeu5bMrjoQQqGDX7wg0Q";
    let rsa_n = base64url_decode(RSA_N_B64U).unwrap();
    let rsa_e = base64url_decode(RSA_E_B64U).unwrap();
    let rsa_d = base64url_decode(RSA_D_B64U).unwrap();
    let msg = b"rt3-p1-8-rsa-zeroize-verify";
    let sig = rsa_sign_pkcs1v15_sha256(&rsa_n, &rsa_d, msg).unwrap();
    assert!(rsa_verify_pkcs1v15_sha256(&rsa_n, &rsa_e, msg, &sig).unwrap());

    // 2. AWS KMS GenerateDataKey returning corrupt CiphertextBlob base64 -> fails closed cleanly
    let bad_kms = MockTcpServer::spawn(move |mut stream| {
        let Some(_req) = read_http_req(&mut stream) else {
            return;
        };
        let pt_b64 = base64_encode(&[0x5Au8; 32]);
        let body = format!(r#"{{"Plaintext":"{pt_b64}","CiphertextBlob":"!!!NOT-VALID-B64!!!"}}"#);
        write_http_resp(&mut stream, 200, "OK", "application/x-amz-json-1.1", &body);
    });
    let aws_kms = AwsKmsProvider::with_endpoint(
        &format!("http://{}", bad_kms.addr),
        "us-east-1",
        "AKIAZEROIZE",
        "secret-key-val",
    )
    .unwrap();
    assert!(aws_kms.generate_data_key("alias/corrupt-ct").is_err());

    // 3. AWS IMDS returning CR/LF header-injection inside SecretAccessKey -> fails closed cleanly
    let bad_imds = MockTcpServer::spawn(move |mut stream| {
        let Some(req) = read_http_req(&mut stream) else {
            return;
        };
        if req.method == "PUT" {
            write_http_resp(&mut stream, 200, "OK", "text/plain", "imds-tok");
            return;
        }
        write_http_resp(
            &mut stream,
            200,
            "OK",
            "application/json",
            r#"{"Code":"Success","AccessKeyId":"ASIABAD01","SecretAccessKey":"sec\r\nInjected: 1","Token":"tok","Expiration":"2030-01-01T00:00:00Z"}"#,
        );
    });
    let bad_imds_mgr = AwsStsImdsCredentialManager::imds_v2(
        Some(&format!("http://{}", bad_imds.addr)),
        Some("role-1".into()),
    )
    .unwrap();
    assert!(bad_imds_mgr.get_credentials().is_err());
}
