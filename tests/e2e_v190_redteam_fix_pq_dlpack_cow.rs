//! Adversarial Red-Team Regression Suite for v1.9.0 Fixer 1:
//! Post-Quantum Crypto, Verifiable Proofs, DLPack Unsafe FFI / Python Bridge,
//! CoW Branching & Compactor Pinning.
//!
//! Every test targets a verified P0/P1 red-team finding (RT1-P0-1, RT1-P1-1..4,
//! RT2-01..05, RT2-07, RT2-09..13) and proves the vulnerability is closed fail-closed.

use std::collections::{BTreeMap, HashMap};
use std::fs::{self, OpenOptions};
use std::io::{Seek, SeekFrom, Write};
use std::mem::offset_of;
use std::path::PathBuf;
use std::process::Command;
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use arrow_array::array::{BinaryArray, UInt64Array};
use arrow_array::RecordBatch;
use arrow_schema::{DataType, Field, Schema};

use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::{
    decrypt_aead, derive_key_from_secret, encrypt_aead_with_kid, encrypt_aead_with_suite,
    envelope_cipher_suite, envelope_key_id, generate_random_key, CipherSuite, KeyRing,
};
use trajectdb::crypto::proofs::{
    advance_audit_chain_tip, commit_merkle_root, compute_key_metadata_fingerprint,
    verify_erasure_proof, verify_inclusion_proof, verify_inclusion_proof_merkle_only,
    CryptoErasureParams, CryptoErasureProof, TraceInclusionProof, TraceLeafEntry, TraceMerkleTree,
    VerifiableProof, MAX_ERASURE_AFFECTED_TABLES, MAX_ERASURE_SHARD_IDS, MAX_MERKLE_SIBLINGS,
    MAX_PROOF_JSON_BYTES, MAX_PROOF_STR_LEN,
};
use trajectdb::error::DbError;
use trajectdb::model::eval::{EvalScore, ScoreSource};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};
use trajectdb::storage::branching::{
    BranchCatalog, BranchPersistMode, EvalRecord, MergeConflictPolicy, SpanRecord, MAIN_BRANCH,
    MAX_BRANCHES_PER_TENANT, MAX_BRANCH_DESCRIPTION_LEN, MAX_BRANCH_NESTING_DEPTH,
};
use trajectdb::storage::columnar_seg::ColumnarStore;
use trajectdb::storage::compactor::compact_local_unpinned_segments;
use trajectdb::storage::dlpack_feeder::{
    dlpack_deleter, dlpack_versioned_deleter, BundleTensorDesc, DLDataType, DLDevice,
    DLManagedTensor, DLTensor, NamedTensorRef, PackedRlvrBatch, PackedVlaBatch, ShmRingConfig,
    ShmRingRegion, ShmTensorConsumer, ShmTensorProducer, SlotHeader, SHM_RING_FLAG_CRC32C,
    SHM_RING_HEADER_SIZE, SHM_SLOT_HEADER_SIZE, SLOT_KIND_NAMED_BUNDLE,
};

static RT_SEQ: AtomicU64 = AtomicU64::new(0);

fn unique_ring_path(tag: &str) -> PathBuf {
    let id = RT_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "trajectdb_v190_rt1_{tag}_{}_{id}.shm",
        std::process::id()
    ))
}

fn unique_temp_dir(tag: &str) -> PathBuf {
    let id = RT_SEQ.fetch_add(1, Ordering::Relaxed);
    std::env::temp_dir().join(format!(
        "trajectdb_v190_rt1_dir_{tag}_{}_{id}",
        std::process::id()
    ))
}

struct TempFileGuard(PathBuf);
impl Drop for TempFileGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(idx: u64, trace_idx: u64, output: &str) -> SpanRecord {
    let mut tid = [0u8; 16];
    tid[8..16].copy_from_slice(&trace_idx.to_be_bytes());
    Span {
        trace_id: TraceId(tid),
        span_id: SpanId(idx.to_be_bytes()),
        name: format!("rt_span_{idx}"),
        operation_name: "chat".into(),
        kind: SpanKind::Llm,
        provider: "anthropic".into(),
        model: "claude-4".into(),
        start_ns: 1_790_000_000_000_000_000 + idx * 1_000,
        end_ns: 1_790_000_000_000_000_000 + idx * 1_000 + 500,
        status: SpanStatus::Ok,
        output_text: output.into(),
        ..Span::default()
    }
}

fn make_eval(trace_idx: u64, metric: &str, score: f64) -> EvalRecord {
    let mut tid = [0u8; 16];
    tid[8..16].copy_from_slice(&trace_idx.to_be_bytes());
    EvalScore {
        score_id: format!("rt_sc_{trace_idx}_{metric}"),
        trace_id: TraceId(tid),
        span_id: None,
        name: metric.into(),
        value_num: Some(score),
        value_bool: None,
        value_cat: None,
        source: ScoreSource::LlmJudge,
        evaluator_version: "judge-rt".into(),
        rationale: "rt".into(),
        experiment_id: "exp-rt".into(),
        dataset_item_id: format!("item_{trace_idx}"),
        created_ns: 1_790_000_000_000 + trace_idx,
        version_ns: 1_790_000_000_000 + trace_idx,
    }
}

fn make_row(k: &str, v: &str) -> BTreeMap<String, JsonValue> {
    let mut m = BTreeMap::new();
    m.insert("k".into(), JsonValue::String(k.into()));
    m.insert("v".into(), JsonValue::String(v.into()));
    m
}

fn named_aad(name: &str, aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + 4 + name.len() + aad.len());
    out.extend_from_slice(b"named:");
    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(aad);
    out
}

// =============================================================================
// 1. [RT1-P0-1] KeyRing PQ Keypair Cache TOCTOU Poisoning (Named + Master Keys)
// =============================================================================

#[test]
fn test_rt1_p0_1_pq_keypair_cache_concurrent_shred_recreate_and_lock_toctou() {
    let kr = Arc::new(
        KeyRing::new(1, generate_random_key().unwrap())
            .with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20),
    );
    let initial_named = generate_random_key().unwrap();
    kr.register_named_key_with_cipher(
        "hot_pq_key",
        initial_named,
        CipherSuite::PqHybridMlKem768XChaCha20,
    )
    .unwrap();

    // Capture a ciphertext encrypted under the initial shredded key.
    let stale_ct = kr
        .encrypt_named("hot_pq_key", b"aad:toctou", b"stale-secret")
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let mut workers = Vec::new();
    for tid in 0..4usize {
        let kr_w = Arc::clone(&kr);
        let stop_w = Arc::clone(&stop);
        workers.push(thread::spawn(move || {
            let mut i = 0usize;
            while !stop_w.load(Ordering::Relaxed) {
                let aad = format!("w{tid}:{i}");
                if let Ok(ct) = kr_w.encrypt_named("hot_pq_key", aad.as_bytes(), b"payload") {
                    let _ = kr_w.decrypt_named("hot_pq_key", aad.as_bytes(), &ct);
                }
                i += 1;
            }
        }));
    }

    // Repeatedly shred and recreate `"hot_pq_key"` at kid=1 with brand-new random keys while
    // worker threads race through off-lock `PqHybridKeyPair::from_master_key` derivation!
    for _ in 0..35 {
        let _ = kr.shred_named_key("hot_pq_key");
        let fresh = generate_random_key().unwrap();
        let _ = kr.register_named_key_with_cipher(
            "hot_pq_key",
            fresh,
            CipherSuite::PqHybridMlKem768XChaCha20,
        );
        thread::yield_now();
    }

    stop.store(true, Ordering::Release);
    for w in workers {
        w.join().unwrap();
    }

    // Settle on a brand-new final key and prove `pq_cache` was NEVER poisoned with any earlier key!
    let _ = kr.shred_named_key("hot_pq_key");
    let final_named = generate_random_key().unwrap();
    kr.register_named_key_with_cipher(
        "hot_pq_key",
        final_named,
        CipherSuite::PqHybridMlKem768XChaCha20,
    )
    .unwrap();

    let ct_final = kr
        .encrypt_named("hot_pq_key", b"aad:final", b"post-storm-plaintext")
        .unwrap();
    assert_eq!(
        kr.decrypt_named("hot_pq_key", b"aad:final", &ct_final)
            .unwrap(),
        b"post-storm-plaintext"
    );
    // Standalone decrypt using `final_named` directly MUST succeed (proving cache matches live key!).
    let bound = named_aad("hot_pq_key", b"aad:final");
    assert_eq!(
        decrypt_aead(&final_named, &bound, &ct_final).unwrap(),
        b"post-storm-plaintext"
    );
    // Ciphertext from shredded initial key MUST fail closed!
    assert!(kr.decrypt_named("hot_pq_key", b"aad:toctou", &stale_ct).is_err());

    // Now test the EXACT same TOCTOU race on the master key (`lock_and_zeroize` + `restore_master_key`)!
    let stop_m = Arc::new(AtomicBool::new(false));
    let mut m_workers = Vec::new();
    for tid in 0..4usize {
        let kr_w = Arc::clone(&kr);
        let stop_w = Arc::clone(&stop_m);
        m_workers.push(thread::spawn(move || {
            let mut i = 0usize;
            while !stop_w.load(Ordering::Relaxed) {
                let aad = format!("mw{tid}:{i}");
                if let Ok(ct) = kr_w.encrypt(aad.as_bytes(), b"master-payload") {
                    let _ = kr_w.decrypt(aad.as_bytes(), &ct);
                }
                i += 1;
            }
        }));
    }
    for _ in 0..35 {
        kr.lock_and_zeroize().unwrap();
        let next_master = generate_random_key().unwrap();
        kr.restore_master_key(1, next_master).unwrap();
        thread::yield_now();
    }
    stop_m.store(true, Ordering::Release);
    for w in m_workers {
        w.join().unwrap();
    }

    kr.lock_and_zeroize().unwrap();
    let final_master = generate_random_key().unwrap();
    kr.restore_master_key(1, final_master).unwrap();
    let master_ct = kr.encrypt(b"master:final", b"master-verified").unwrap();
    assert_eq!(
        decrypt_aead(&final_master, b"master:final", &master_ct).unwrap(),
        b"master-verified"
    );
    assert_eq!(
        kr.decrypt(b"master:final", &master_ct).unwrap(),
        b"master-verified"
    );
}

// =============================================================================
// 2. [RT1-P1-3] Named-Key Cipher Downgrade & TAE2/TAE3 `kid == 0` Rejection
// =============================================================================

#[test]
fn test_rt1_p1_3_named_key_cipher_downgrade_and_kid0_rejection() {
    let master_key = generate_random_key().unwrap();
    let kr = KeyRing::new(1, master_key).with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20);

    let suites = [
        ("named_pq", CipherSuite::PqHybridMlKem768XChaCha20),
        ("named_cascade", CipherSuite::CascadeAes256GcmXChaCha20),
        ("named_siv", CipherSuite::SivXChaCha20Blake3),
        ("named_xchacha", CipherSuite::XChaCha20Poly1305),
        ("named_apple", CipherSuite::AppleDataProtectionHybrid),
    ];

    for (name, pinned_suite) in suites {
        let raw_key = generate_random_key().unwrap();
        kr.register_named_key_with_cipher(name, raw_key, pinned_suite)
            .unwrap();
        let bound = named_aad(name, b"col:secret");

        // Craft a genuinely authenticated TAE2 AES-256-GCM envelope using the SAME raw key & AAD!
        let forged_tae2 = encrypt_aead_with_kid(1, &raw_key, &bound, b"downgraded-tae2").unwrap();
        let err_tae2 = kr
            .decrypt_named(name, b"col:secret", &forged_tae2)
            .unwrap_err();
        assert!(
            matches!(err_tae2, DbError::Corruption(ref m) if m.contains("cipher suite downgrade/mismatch")),
            "named key '{name}' pinned to {pinned_suite:?} MUST reject TAE2 downgrade, got: {err_tae2:?}"
        );

        // Craft a genuinely authenticated TAE3 envelope of a DIFFERENT suite using the SAME raw key & AAD!
        let wrong_suite = if pinned_suite == CipherSuite::XChaCha20Poly1305 {
            CipherSuite::SivXChaCha20Blake3
        } else {
            CipherSuite::XChaCha20Poly1305
        };
        let forged_tae3 =
            encrypt_aead_with_suite(1, wrong_suite, &raw_key, &bound, b"downgraded-tae3").unwrap();
        let err_tae3 = kr
            .decrypt_named(name, b"col:secret", &forged_tae3)
            .unwrap_err();
        assert!(
            matches!(err_tae3, DbError::Corruption(ref m) if m.contains("cipher suite downgrade/mismatch")),
            "named key '{name}' pinned to {pinned_suite:?} MUST reject {wrong_suite:?} envelope, got: {err_tae3:?}"
        );

        // Genuine envelope of the pinned suite decrypts cleanly!
        let genuine = kr
            .encrypt_named(name, b"col:secret", b"legit-payload")
            .unwrap();
        assert_eq!(envelope_cipher_suite(&genuine), Some(pinned_suite));
        assert_eq!(
            kr.decrypt_named(name, b"col:secret", &genuine).unwrap(),
            b"legit-payload"
        );
    }

    // `kid == 0` MUST be rejected for BOTH TAE2 and TAE3 (reserved exclusively for legacy TAE1)!
    let forged_tae2_kid0 = encrypt_aead_with_kid(0, &master_key, b"aad", b"kid0-tae2").unwrap();
    assert!(matches!(
        kr.decrypt(b"aad", &forged_tae2_kid0),
        Err(DbError::Corruption(_))
    ));
    assert!(matches!(
        decrypt_aead(&master_key, b"aad", &forged_tae2_kid0),
        Err(DbError::Corruption(_))
    ));

    for suite in [
        CipherSuite::Aes256Gcm,
        CipherSuite::XChaCha20Poly1305,
        CipherSuite::CascadeAes256GcmXChaCha20,
        CipherSuite::SivXChaCha20Blake3,
        CipherSuite::AppleDataProtectionHybrid,
        CipherSuite::PqHybridMlKem768XChaCha20,
    ] {
        let forged_tae3_kid0 =
            encrypt_aead_with_suite(0, suite, &master_key, b"aad", b"kid0-tae3").unwrap();
        assert_eq!(
            envelope_key_id(&forged_tae3_kid0),
            None,
            "parse_tae3_header MUST reject kid == 0 for {suite:?}"
        );
        assert_eq!(envelope_cipher_suite(&forged_tae3_kid0), None);
        assert!(matches!(
            kr.decrypt(b"aad", &forged_tae3_kid0),
            Err(DbError::Corruption(_))
        ));
        assert!(matches!(
            decrypt_aead(&master_key, b"aad", &forged_tae3_kid0),
            Err(DbError::Corruption(_))
        ));
    }

    // Vault seal/unseal roundtrip + corrupt vault failure hygiene
    let sealed_vault = kr.export_named_keys_sealed().unwrap();
    let kr2 = KeyRing::new(1, master_key).with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20);
    assert_eq!(kr2.import_named_keys_sealed(&sealed_vault).unwrap(), 5);

    // Corrupt vault with bad key length on second entry MUST fail without partial import
    let bad_vault_json = format!(
        r#"{{"bad_k":{{"active_kid":1,"cipher":"AES256_GCM","keys":{{"1":"{}","2":"deadbeef"}}}}}}"#,
        hex_encode(&generate_random_key().unwrap())
    );
    let bad_vault = kr2
        .encrypt(b"trajectdb-kms-named-keys-vault-v1", bad_vault_json.as_bytes())
        .unwrap();
    assert!(matches!(
        kr2.import_named_keys_sealed(&bad_vault),
        Err(DbError::Corruption(_))
    ));
    assert_eq!(kr2.list_named_keys().unwrap().len(), 5);
}

// =============================================================================
// 3. [RT1-P1-1] Proof DoS Caps (JSON Size, Siblings > 64, Erasure Arrays, Strs)
// =============================================================================

#[test]
fn test_rt1_p1_1_proof_dos_caps_enforced() {
    let key = derive_key_from_secret("dos-cap-attestation-key");

    // 1. Oversized JSON (> 256 KiB) rejected BEFORE JSON parsing!
    let huge_json = format!("{{\"proof_type\":\"trace_inclusion\",\"pad\":\"{}\"}}", "A".repeat(MAX_PROOF_JSON_BYTES + 64));
    assert!(matches!(
        VerifiableProof::from_json(&huge_json),
        Err(DbError::PayloadTooLarge(_))
    ));
    assert!(matches!(
        TraceInclusionProof::from_json(&huge_json),
        Err(DbError::PayloadTooLarge(_))
    ));
    assert!(matches!(
        CryptoErasureProof::from_json(&huge_json),
        Err(DbError::PayloadTooLarge(_))
    ));

    // 2. Siblings > MAX_MERKLE_SIBLINGS (64) rejected in JSON parser AND offline verifier!
    let entry = TraceLeafEntry {
        trace_id: "tr_0".into(),
        tenant_id: "t0".into(),
        span_count: 1,
        content_hash: [0x11u8; 32],
        sealed_at_ns: 1_000,
    };
    let tree = TraceMerkleTree::build(&[entry]).unwrap();
    let root = tree.root();
    let mut proof = tree.prove(0, &key).unwrap();
    proof.siblings = vec![(true, [0x22u8; 32]); MAX_MERKLE_SIBLINGS + 1];

    // Offline verifier MUST immediately reject > 64 siblings
    assert!(!verify_inclusion_proof_merkle_only(&proof, &root).unwrap());
    assert!(!verify_inclusion_proof(&proof, &root, &key).unwrap());

    // JSON parser MUST reject > 64 siblings
    let bad_sib_json = proof.to_json();
    assert!(matches!(
        TraceInclusionProof::from_json(&bad_sib_json),
        Err(DbError::InvalidArgument(_))
    ));
    assert!(matches!(
        VerifiableProof::from_json(&bad_sib_json),
        Err(DbError::InvalidArgument(_))
    ));

    // 3. Oversized string field in TraceInclusionProof (> 512 bytes) rejected
    let mut long_str_proof = tree.prove(0, &key).unwrap();
    long_str_proof.trace_id = "x".repeat(MAX_PROOF_STR_LEN + 1);
    assert!(matches!(
        TraceInclusionProof::from_json(&long_str_proof.to_json()),
        Err(DbError::InvalidArgument(_))
    ));

    // 4. Oversized affected_tables (> 4096) & affected_shard_ids (> 4096) & string caps in CryptoErasureProof
    let fp = compute_key_metadata_fingerprint("k1", 1, "AES256_GCM", b"pub");
    let tip = advance_audit_chain_tip(&[0u8; 32], b"shred");
    let base_erasure = CryptoErasureProof::issue(
        CryptoErasureParams {
            key_name: "k1".into(),
            key_version: 1,
            cipher_suite: "AES256_GCM".into(),
            destroyed_key_fingerprint_blake3: fp,
            shredded_at_ns: 1_000,
            affected_tables: vec!["t1".into()],
            affected_shard_ids: vec![0],
            memtables_zeroized: true,
            query_cache_invalidated: true,
            audit_chain_tip: tip,
        },
        &key,
    )
    .unwrap();
    assert!(verify_erasure_proof(&base_erasure, Some(&tip), &key).unwrap());

    let mut too_many_tables = base_erasure.clone();
    too_many_tables.affected_tables = (0..=MAX_ERASURE_AFFECTED_TABLES)
        .map(|i| format!("t{i}"))
        .collect();
    assert!(matches!(
        CryptoErasureProof::from_json_value(&too_many_tables.to_json_value()),
        Err(DbError::InvalidArgument(_))
    ));

    let mut too_many_shards = base_erasure.clone();
    too_many_shards.affected_shard_ids = (0..=(MAX_ERASURE_SHARD_IDS as u32)).collect();
    assert!(matches!(
        CryptoErasureProof::from_json_value(&too_many_shards.to_json_value()),
        Err(DbError::InvalidArgument(_))
    ));

    let mut long_key_name = base_erasure;
    long_key_name.key_name = "k".repeat(MAX_PROOF_STR_LEN + 1);
    assert!(matches!(
        CryptoErasureProof::from_json_value(&long_key_name.to_json_value()),
        Err(DbError::InvalidArgument(_))
    ));
}

// =============================================================================
// 4. [RT1-P1-4] Offline Merkle Proof `(leaf_index, tree_size)` Malleability
// =============================================================================

#[test]
fn test_rt1_p1_4_merkle_proof_tree_size_and_leaf_index_malleability_rejected() {
    let key = derive_key_from_secret("merkle-malleability-key");

    // Distinct empty-tree root commitment vs non-empty tree
    assert_ne!(
        commit_merkle_root(0, &[0u8; 32]),
        commit_merkle_root(1, &[0u8; 32])
    );

    // Classic odd-width promoted-node trees: n = 3, 5, 7, 9
    for n in [3usize, 5, 7, 9] {
        let entries: Vec<TraceLeafEntry> = (0..n as u64)
            .map(|i| TraceLeafEntry {
                trace_id: format!("trace-{n}-{i}"),
                tenant_id: "tenant_m".into(),
                span_count: i + 1,
                content_hash: [i as u8 + 10; 32],
                sealed_at_ns: 1_790_000_000_000 + i,
            })
            .collect();
        let tree = TraceMerkleTree::build(&entries).unwrap();
        let root = tree.root();

        // Last leaf (index n-1) is promoted directly on odd levels — before committing `tree_size`
        // into the root, mutating (n-1, n) -> (1, 2) or (2, 3) passed offline verification!
        let proof = tree.prove(n - 1, &key).unwrap();
        assert!(verify_inclusion_proof_merkle_only(&proof, &root).unwrap());
        assert!(verify_inclusion_proof(&proof, &root, &key).unwrap());

        let malleable_pairs = [
            (0u64, 1u64),
            (1, 2),
            (2, 3),
            (3, 4),
            (4, 5),
            (6, 7),
            (8, 9),
            (16, 17),
            (n as u64, n as u64 + 1),
        ];
        for (forged_idx, forged_size) in malleable_pairs {
            if forged_idx == proof.leaf_index && forged_size == proof.tree_size {
                continue;
            }
            let mut mutated = proof.clone();
            mutated.leaf_index = forged_idx;
            mutated.tree_size = forged_size;
            assert!(
                !verify_inclusion_proof_merkle_only(&mutated, &root).unwrap(),
                "malleable (leaf_index={forged_idx}, tree_size={forged_size}) for real ({}, {}) MUST fail offline verification!",
                proof.leaf_index,
                proof.tree_size
            );
        }

        // Fixed tree_size, mutated leaf_index MUST also fail offline verification
        for other_idx in 0..(n as u64) {
            if other_idx == proof.leaf_index {
                continue;
            }
            let mut mutated = proof.clone();
            mutated.leaf_index = other_idx;
            assert!(
                !verify_inclusion_proof_merkle_only(&mutated, &root).unwrap(),
                "mutated leaf_index={other_idx} with real tree_size={n} MUST fail!"
            );
        }
    }
}

// =============================================================================
// 5. [RT2-01] Rust `ShmSlotLease` No Premature Retire + `SlotHeader` CRC & `batch_seq`
// =============================================================================

#[test]
fn test_rt2_01_rust_shm_slot_lease_parse_error_no_premature_retire_and_header_crc() {
    // Part A: Parse error after reading SlotHeader MUST NOT retire slot or advance `read_seq`!
    {
        let path = unique_ring_path("rt2_01_lease_parse");
        let _guard = TempFileGuard(path.clone());
        let mut cfg = ShmRingConfig::new(4, 1024);
        cfg.enable_crc32c = false;
        let mut prod = ShmTensorProducer::create(&path, cfg).unwrap();
        let mut cons = ShmTensorConsumer::open(&path).unwrap();

        let t0 = [1.0f32, 2.0, 3.0, 4.0];
        let t1 = [5.0f32, 6.0, 7.0, 8.0];
        let b0_raw = unsafe { std::slice::from_raw_parts(t0.as_ptr() as *const u8, 16) };
        let b1_raw = unsafe { std::slice::from_raw_parts(t1.as_ptr() as *const u8, 16) };
        prod.push_named_tensors(
            SLOT_KIND_NAMED_BUNDLE,
            &[
                NamedTensorRef {
                    name: "ok_first",
                    dtype: DLDataType::f32(),
                    shape: &[4],
                    bytes: b0_raw,
                },
                NamedTensorRef {
                    name: "corrupt_second",
                    dtype: DLDataType::f32(),
                    shape: &[4],
                    bytes: b1_raw,
                },
            ],
            0,
            0,
            1,
            Duration::from_secs(1),
        )
        .unwrap();
        prod.push_f32_2d(2, 2, &t1, 0, 0, Duration::from_secs(1))
            .unwrap();

        // Corrupt the SECOND bundle tensor's `ndim = 99` (AFTER first tensor already cloned `lease`!)
        {
            let mut f = OpenOptions::new().read(true).write(true).open(&path).unwrap();
            let desc1_ndim_off = (SHM_RING_HEADER_SIZE
                + SHM_SLOT_HEADER_SIZE
                + size_of::<BundleTensorDesc>()
                + offset_of!(BundleTensorDesc, ndim)) as u64;
            f.seek(SeekFrom::Start(desc1_ndim_off)).unwrap();
            f.write_all(&99u32.to_le_bytes()).unwrap();
            f.sync_all().unwrap();
        }

        assert!(matches!(cons.try_pop_batch(), Err(DbError::Corruption(_))));
        assert_eq!(
            cons.stats().read_seq,
            0,
            "corrupt bundle parse error MUST NOT prematurely retire slot 0!"
        );

        // Also test `batch_seq != seq` rejection on slot 0 (overwrite batch_seq = 777)
        {
            let mut f = OpenOptions::new().read(true).write(true).open(&path).unwrap();
            let batch_seq_off =
                (SHM_RING_HEADER_SIZE + offset_of!(SlotHeader, batch_seq)) as u64;
            f.seek(SeekFrom::Start(batch_seq_off)).unwrap();
            f.write_all(&777u64.to_le_bytes()).unwrap();
            f.sync_all().unwrap();
        }
        assert!(matches!(cons.try_pop_batch(), Err(DbError::Corruption(_))));
        assert_eq!(cons.stats().read_seq, 0);
    }

    // Part B: Clearing `SHM_RING_FLAG_CRC32C` on a CRC-enabled ring MUST fail closed!
    {
        let path = unique_ring_path("rt2_01_clear_crc_flag");
        let _guard = TempFileGuard(path.clone());
        let mut prod = ShmTensorProducer::create(&path, ShmRingConfig::new(4, 512)).unwrap();
        prod.push_f32_2d(2, 2, &[1.0, 2.0, 3.0, 4.0], 42, 0, Duration::from_secs(1))
            .unwrap();
        prod.close();

        // Clear slot_hdr.flags (removing SHM_RING_FLAG_CRC32C) without touching payload bytes
        {
            let mut f = OpenOptions::new().read(true).write(true).open(&path).unwrap();
            let flags_off = (SHM_RING_HEADER_SIZE + offset_of!(SlotHeader, flags)) as u64;
            f.seek(SeekFrom::Start(flags_off)).unwrap();
            f.write_all(&0u64.to_le_bytes()).unwrap();
            f.sync_all().unwrap();
        }
        let mut cons = ShmTensorConsumer::open(&path).unwrap();
        assert!(matches!(cons.try_pop_dlpack(), Err(DbError::Corruption(_))));
        assert_eq!(cons.stats().read_seq, 0);
    }

    // Part C: Tampering ANY `SlotHeader` field (e.g. `epoch`) while keeping payload identical
    // MUST fail CRC32C verification!
    {
        let path = unique_ring_path("rt2_01_hdr_crc_tamper");
        let _guard = TempFileGuard(path.clone());
        let mut prod = ShmTensorProducer::create(&path, ShmRingConfig::new(4, 512)).unwrap();
        prod.push_f32_2d(2, 2, &[1.0, 2.0, 3.0, 4.0], 42, 0, Duration::from_secs(1))
            .unwrap();
        prod.close();

        {
            let mut f = OpenOptions::new().read(true).write(true).open(&path).unwrap();
            let epoch_off = (SHM_RING_HEADER_SIZE + offset_of!(SlotHeader, epoch)) as u64;
            f.seek(SeekFrom::Start(epoch_off)).unwrap();
            f.write_all(&999u32.to_le_bytes()).unwrap();
            f.sync_all().unwrap();
        }
        let mut cons = ShmTensorConsumer::open(&path).unwrap();
        assert!(matches!(cons.try_pop_dlpack(), Err(DbError::Corruption(_))));
        assert_eq!(cons.stats().read_seq, 0);
    }
}

// =============================================================================
// 6. [RT2-02] Atomic `ShmRingRegion::create` (Zero SIGBUS) & Ancestor Symlink Walk
// =============================================================================

#[test]
fn test_rt2_02_atomic_shm_ring_create_no_sigbus_and_ancestor_symlink_rejection() {
    let path = unique_ring_path("rt2_02_atomic_recreate");
    let _guard = TempFileGuard(path.clone());

    // Producer 1 creates large 8-slot ring and pushes 3 batches
    let mut prod1 = ShmTensorProducer::create(&path, ShmRingConfig::new(8, 8192)).unwrap();
    let v0 = vec![11.25f32; 512];
    let v1 = vec![22.5f32; 512];
    let v2 = vec![33.75f32; 512];
    prod1
        .push_f32_2d(16, 32, &v0, 1, 0, Duration::from_secs(1))
        .unwrap();
    prod1
        .push_f32_2d(16, 32, &v1, 1, 0, Duration::from_secs(1))
        .unwrap();
    prod1
        .push_f32_2d(16, 32, &v2, 1, 0, Duration::from_secs(1))
        .unwrap();
    prod1.close();

    // Live Consumer 1 maps old inode and pops batch 0 (keeping zero-copy mmap tensor alive!)
    let mut cons1 = ShmTensorConsumer::open(&path).unwrap();
    let live_t0 = cons1.pop_dlpack(Duration::from_secs(1)).unwrap().unwrap();
    assert_eq!(live_t0.as_f32_slice().unwrap(), &v0[..]);

    // Producer 2 atomically recreates a MUCH SMALLER ring at the EXACT SAME path while Consumer 1
    // holds live mmap views into the old inode! Before atomic temp+rename, truncate caused SIGBUS!
    let mut prod2 = ShmTensorProducer::create(&path, ShmRingConfig::new(2, 256)).unwrap();
    let new_vals = vec![99.5f32; 16];
    prod2
        .push_f32_2d(4, 4, &new_vals, 2, 0, Duration::from_secs(1))
        .unwrap();
    prod2.close();

    // Live Consumer 1 MUST still read live_t0 AND pop batches 1 & 2 from old inode with ZERO SIGBUS!
    assert_eq!(live_t0.as_f32_slice().unwrap(), &v0[..]);
    let live_t1 = cons1.pop_dlpack(Duration::from_secs(1)).unwrap().unwrap();
    assert_eq!(live_t1.as_f32_slice().unwrap(), &v1[..]);
    let live_t2 = cons1.pop_dlpack(Duration::from_secs(1)).unwrap().unwrap();
    assert_eq!(live_t2.as_f32_slice().unwrap(), &v2[..]);
    assert!(cons1.pop_dlpack(Duration::from_secs(1)).unwrap().is_none());
    drop(live_t0);
    drop(live_t1);
    drop(live_t2);

    // New Consumer 2 opens the atomically published new inode and reads Producer 2's values!
    let mut cons2 = ShmTensorConsumer::open(&path).unwrap();
    let new_t = cons2.pop_dlpack(Duration::from_secs(1)).unwrap().unwrap();
    assert_eq!(new_t.as_f32_slice().unwrap(), &new_vals[..]);

    // Deep ancestor (grandparent) symlink MUST be rejected by `validate_ring_path`!
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;
        let base_dir = unique_temp_dir("rt2_02_ancestor_sym");
        let _dg = TempDirGuard(base_dir.clone());
        let real_nested = base_dir.join("real_root").join("sub").join("deep");
        fs::create_dir_all(&real_nested).unwrap();
        let sym_root = base_dir.join("sym_root");
        symlink(base_dir.join("real_root"), &sym_root).unwrap();

        let via_grandparent = sym_root.join("sub").join("deep").join("ring.shm");
        assert!(matches!(
            ShmTensorProducer::create(&via_grandparent, ShmRingConfig::new(2, 256)),
            Err(DbError::PermissionDenied(_))
        ));
        assert!(matches!(
            ShmTensorConsumer::open(&via_grandparent),
            Err(DbError::PermissionDenied(_))
        ));
    }
}

// =============================================================================
// 7. [RT2-10] Arrow Column-Count Checks & Checked Multiplication Overflows
// =============================================================================

#[test]
fn test_rt2_10_arrow_column_count_and_checked_mul_overflow() {
    // 1. RLVR RecordBatch with < 5 columns -> Err(Corruption), zero panic!
    {
        let mut meta = HashMap::new();
        meta.insert("seq_len".into(), "4".into());
        let schema = Arc::new(Schema::new_with_metadata(
            vec![Field::new("token_ids", DataType::Binary, false)],
            meta,
        ));
        let col = Arc::new(BinaryArray::from_vec(vec![b"01234567"]));
        let batch = RecordBatch::try_new(schema, vec![col]).unwrap();
        assert!(matches!(
            PackedRlvrBatch::from_arrow_record_batch(&batch),
            Err(DbError::Corruption(_))
        ));
    }

    // 2. VLA RecordBatch with < 4 columns -> Err(Corruption), zero panic!
    {
        let mut meta = HashMap::new();
        for k in [
            "camera_h",
            "camera_w",
            "camera_c",
            "max_lidar_points",
            "lidar_point_dim",
            "proprio_dim",
            "action_horizon",
            "action_dim",
        ] {
            meta.insert(k.into(), "2".into());
        }
        let schema = Arc::new(Schema::new_with_metadata(
            vec![Field::new("camera_rgb", DataType::Binary, false)],
            meta,
        ));
        let col = Arc::new(BinaryArray::from_vec(vec![b"12345678"]));
        let batch = RecordBatch::try_new(schema, vec![col]).unwrap();
        assert!(matches!(
            PackedVlaBatch::from_arrow_record_batch(&batch),
            Err(DbError::Corruption(_))
        ));
    }

    // 3. RLVR RecordBatch with overflowing `seq_len * size_of::<i64>()` -> Err(Corruption)!
    {
        let mut meta = HashMap::new();
        meta.insert("seq_len".into(), usize::MAX.to_string());
        let schema = Arc::new(Schema::new_with_metadata(
            vec![
                Field::new("token_ids", DataType::Binary, false),
                Field::new("attention_mask", DataType::Binary, false),
                Field::new("rewards", DataType::Binary, false),
                Field::new("advantages", DataType::Binary, false),
                Field::new("prompt_group_id", DataType::UInt64, false),
            ],
            meta,
        ));
        let empty_bin = || Arc::new(BinaryArray::from_vec(vec![b"".as_slice()]));
        let batch = RecordBatch::try_new(
            schema,
            vec![
                empty_bin(),
                empty_bin(),
                empty_bin(),
                empty_bin(),
                Arc::new(UInt64Array::from(vec![1u64])),
            ],
        )
        .unwrap();
        assert!(matches!(
            PackedRlvrBatch::from_arrow_record_batch(&batch),
            Err(DbError::Corruption(_))
        ));
    }

    // 4. VLA RecordBatch with overflowing `camera_h * camera_w * camera_c` -> Err(Corruption)!
    {
        let mut meta = HashMap::new();
        meta.insert("camera_h".into(), (usize::MAX / 2).to_string());
        meta.insert("camera_w".into(), "4".into());
        meta.insert("camera_c".into(), "3".into());
        meta.insert("max_lidar_points".into(), "1".into());
        meta.insert("lidar_point_dim".into(), "3".into());
        meta.insert("proprio_dim".into(), "2".into());
        meta.insert("action_horizon".into(), "1".into());
        meta.insert("action_dim".into(), "1".into());
        let schema = Arc::new(Schema::new_with_metadata(
            vec![
                Field::new("camera_rgb", DataType::Binary, false),
                Field::new("lidar_xyz", DataType::Binary, false),
                Field::new("proprio_state", DataType::Binary, false),
                Field::new("action_chunk", DataType::Binary, false),
            ],
            meta,
        ));
        let empty_bin = || Arc::new(BinaryArray::from_vec(vec![b"".as_slice()]));
        let batch = RecordBatch::try_new(
            schema,
            vec![empty_bin(), empty_bin(), empty_bin(), empty_bin()],
        )
        .unwrap();
        assert!(matches!(
            PackedVlaBatch::from_arrow_record_batch(&batch),
            Err(DbError::Corruption(_))
        ));
    }
}

// =============================================================================
// 8. [RT2-11] `u64::MAX` `read_seq` Rejection & Panic-Safe `extern "C"` Deleters
// =============================================================================

#[test]
fn test_rt2_11_u64_max_read_seq_rejection_and_deleter_safety() {
    let path = unique_ring_path("rt2_11_u64_max");
    let _guard = TempFileGuard(path.clone());
    {
        let mut prod = ShmTensorProducer::create(&path, ShmRingConfig::new(2, 256)).unwrap();
        prod.close();
    }
    // Corrupt `ShmRingHeader.read_seq` (offset 128) to `u64::MAX`
    {
        let mut f = OpenOptions::new().read(true).write(true).open(&path).unwrap();
        f.seek(SeekFrom::Start(128)).unwrap();
        f.write_all(&u64::MAX.to_le_bytes()).unwrap();
        f.sync_all().unwrap();
    }
    assert!(matches!(
        ShmRingRegion::open(&path),
        Err(DbError::Corruption(_))
    ));
    assert!(matches!(
        ShmTensorConsumer::open(&path),
        Err(DbError::Corruption(_))
    ));

    // Verify extern "C" deleters remain safe on null and pre-nulled descriptors
    unsafe {
        dlpack_deleter(ptr::null_mut());
        dlpack_versioned_deleter(ptr::null_mut());
        let mut nulled = DLManagedTensor {
            dl_tensor: DLTensor {
                data: ptr::null_mut(),
                device: DLDevice::cpu(),
                ndim: 0,
                dtype: DLDataType::f32(),
                shape: ptr::null_mut(),
                strides: ptr::null_mut(),
                byte_offset: 0,
            },
            manager_ctx: ptr::null_mut(),
            deleter: None,
        };
        dlpack_deleter(&mut nulled as *mut DLManagedTensor);
    }
}

// =============================================================================
// 9. [RT2-03, RT2-04, RT2-05, RT2-09] Python `trajectdb_dlpack.py` Adversarial Safety
// =============================================================================

#[test]
fn test_rt2_03_04_05_09_python_dlpack_adversarial_safety_suite() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let sdk_dir = manifest_dir.join("sdk").join("python");

    // Ring 1: Corrupt non-CRC slot (bundle with corrupt OOB shape & corrupt strides) -> no deadlock, no retire!
    let ring_corrupt_oob = unique_ring_path("py_rt_oob");
    let _g1 = TempFileGuard(ring_corrupt_oob.clone());
    {
        let mut cfg = ShmRingConfig::new(4, 1024);
        cfg.enable_crc32c = false;
        let mut prod = ShmTensorProducer::create(&ring_corrupt_oob, cfg).unwrap();
        prod.push_f32_2d(2, 2, &[1.0, 2.0, 3.0, 4.0], 0, 0, Duration::from_secs(1))
            .unwrap();
        prod.close();
        // Tamper shape[0] = 1_000_000 (OOB span >> 16 bytes!)
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&ring_corrupt_oob)
            .unwrap();
        let shape0_off = (SHM_RING_HEADER_SIZE + offset_of!(SlotHeader, shape)) as u64;
        f.seek(SeekFrom::Start(shape0_off)).unwrap();
        f.write_all(&1_000_000u32.to_le_bytes()).unwrap();
        f.sync_all().unwrap();
    }

    // Ring 2: Corrupt non-CRC slot with overlapping / zero-stride aliasing
    let ring_corrupt_stride = unique_ring_path("py_rt_stride");
    let _g2 = TempFileGuard(ring_corrupt_stride.clone());
    {
        let mut cfg = ShmRingConfig::new(4, 1024);
        cfg.enable_crc32c = false;
        let mut prod = ShmTensorProducer::create(&ring_corrupt_stride, cfg).unwrap();
        prod.push_f32_2d(4, 4, &[1.0; 16], 0, 0, Duration::from_secs(1))
            .unwrap();
        prod.close();
        // Set strides = [0, 1] (zero-stride aliasing!)
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&ring_corrupt_stride)
            .unwrap();
        let strides0_off = (SHM_RING_HEADER_SIZE + offset_of!(SlotHeader, strides)) as u64;
        f.seek(SeekFrom::Start(strides0_off)).unwrap();
        f.write_all(&0u32.to_le_bytes()).unwrap();
        f.sync_all().unwrap();
    }

    // Ring 3: CRC-enabled ring with cleared SHM_RING_FLAG_CRC32C flag
    let ring_clear_crc = unique_ring_path("py_rt_clear_crc");
    let _g3 = TempFileGuard(ring_clear_crc.clone());
    {
        let mut prod = ShmTensorProducer::create(&ring_clear_crc, ShmRingConfig::new(4, 512))
            .unwrap();
        prod.push_f32_2d(2, 2, &[1.0, 2.0, 3.0, 4.0], 7, 0, Duration::from_secs(1))
            .unwrap();
        prod.close();
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&ring_clear_crc)
            .unwrap();
        let flags_off = (SHM_RING_HEADER_SIZE + offset_of!(SlotHeader, flags)) as u64;
        f.seek(SeekFrom::Start(flags_off)).unwrap();
        f.write_all(&0u64.to_le_bytes()).unwrap();
        f.sync_all().unwrap();
    }

    // Ring 4: CRC-enabled ring with tampered SlotHeader.epoch
    let ring_hdr_tamper = unique_ring_path("py_rt_hdr_tamper");
    let _g4 = TempFileGuard(ring_hdr_tamper.clone());
    {
        let mut prod = ShmTensorProducer::create(&ring_hdr_tamper, ShmRingConfig::new(4, 512))
            .unwrap();
        prod.push_f32_2d(2, 2, &[1.0, 2.0, 3.0, 4.0], 7, 0, Duration::from_secs(1))
            .unwrap();
        prod.close();
        let mut f = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&ring_hdr_tamper)
            .unwrap();
        let epoch_off = (SHM_RING_HEADER_SIZE + offset_of!(SlotHeader, epoch)) as u64;
        f.seek(SeekFrom::Start(epoch_off)).unwrap();
        f.write_all(&12345u32.to_le_bytes()).unwrap();
        f.sync_all().unwrap();
    }

    // Ring 5: Healthy CRC-enabled ring with 4 batches for memoryview lifetime, double-release,
    // null capsule, and _PyCapsule_New failure cleanup!
    let ring_good = unique_ring_path("py_rt_good");
    let _g5 = TempFileGuard(ring_good.clone());
    {
        let mut prod = ShmTensorProducer::create(&ring_good, ShmRingConfig::new(4, 1024)).unwrap();
        for seq in 0..4usize {
            let vals = vec![(seq as f32) + 10.5, -2.0, 3.25, 42.0];
            prod.push_f32_2d(2, 2, &vals, seq as u32, 0, Duration::from_secs(1))
                .unwrap();
        }
        prod.close();
    }

    // Check constant sanity for Python tests
    assert_eq!(SHM_RING_FLAG_CRC32C, 1);

    let py_script = r#"
import ctypes
import gc
import struct
import sys

sys.path.insert(0, sys.argv[1])
ring_oob, ring_stride, ring_clear_crc, ring_hdr_tamper, ring_good = sys.argv[2:7]

import trajectdb_dlpack as td

# 1. Corrupt OOB shape: MUST raise ValueError (NO deadlock!) and MUST NOT retire slot 0!
with td.ShmRingReader(ring_oob, verify_crc=False) as r:
    try:
        r.try_pop_batch()
        raise AssertionError("expected ValueError for OOB shape")
    except ValueError as e:
        assert "exceeds available" in str(e) or "exceeds" in str(e), str(e)
    assert r.stats().read_seq == 0, "corrupt OOB slot MUST NOT be retired!"
    assert r._active_leases == 0

# 2. Zero-stride aliasing: MUST raise ValueError (NO deadlock!) and NOT retire slot 0!
with td.ShmRingReader(ring_stride, verify_crc=False) as r:
    try:
        r.try_pop_batch()
        raise AssertionError("expected ValueError for zero-stride aliasing")
    except ValueError as e:
        assert "zero-stride" in str(e), str(e)
    assert r.stats().read_seq == 0

# 3. Cleared SHM_RING_FLAG_CRC32C flag on CRC-enabled ring: MUST fail closed!
with td.ShmRingReader(ring_clear_crc, verify_crc=True) as r:
    try:
        r.try_pop_batch()
        raise AssertionError("expected ValueError for cleared CRC flag")
    except ValueError as e:
        assert "SHM_RING_FLAG_CRC32C" in str(e), str(e)
    assert r.stats().read_seq == 0

# 4. Tampered SlotHeader.epoch on CRC-enabled ring: MUST fail CRC32C!
with td.ShmRingReader(ring_hdr_tamper, verify_crc=True) as r:
    try:
        r.try_pop_batch()
        raise AssertionError("expected ValueError for SlotHeader CRC mismatch")
    except ValueError as e:
        assert "CRC32C mismatch" in str(e), str(e)
    assert r.stats().read_seq == 0

# 5. ShmTensorView.memoryview() PEP-3118 export protection & lease lifetime across view.release() + reader.close()!
r = td.ShmRingReader(ring_good, verify_crc=True)
status, b0 = r.try_pop_batch()
assert status == "ready" and b0 is not None
mv = b0.tensor.memoryview()
assert isinstance(mv, memoryview)

# Release batch & request reader.close() WHILE mv is still alive!
b0.release()
assert r.stats().read_seq == 0, "slot 0 MUST stay pinned while memoryview is alive!"
r.close()
assert r._mm is not None, "mmap MUST NOT be unmapped while memoryview is alive!"

# Direct mm.close() MUST raise BufferError proving PEP-3118 export protection is engaged!
try:
    r._mm.close()
    raise AssertionError("expected BufferError from PEP-3118 mmap export protection")
except BufferError:
    pass

# Reading from mv MUST still yield exact data with zero UAF/SEGV!
assert struct.unpack("<4f", mv) == (10.5, -2.0, 3.25, 42.0)

# Releasing & dropping mv retires slot 0 and completes deferred mmap close!
mv.release()
del mv
gc.collect()
assert r._mm is None, "reader mmap should close cleanly once last memoryview is released"

# 6. `with view.memoryview() as mv:` releases lease deterministically without waiting for GC!
with td.ShmRingReader(ring_good, verify_crc=True) as r2:
    # Slot 0 was already retired above; read_seq is now 1!
    assert r2.stats().read_seq == 1
    st, b1 = r2.try_pop_batch()
    assert st == "ready" and b1 is not None
    with b1.tensor.memoryview() as mv1:
        assert struct.unpack("<4f", mv1) == (11.5, -2.0, 3.25, 42.0)
    b1.release()
    assert r2.stats().read_seq == 2, "with-statement memoryview MUST release lease on view.release()"

    # 7. consume_dlpack_capsule(): double-release idempotency (NO UAF!) on legacy & versioned!
    st, b2 = r2.try_pop_batch()
    assert st == "ready" and b2 is not None
    cap_legacy = b2.tensor.__dlpack__()
    cap_ver = b2.tensor.__dlpack__(max_version=(1, 0))
    b2.release()
    assert r2.stats().read_seq == 2

    c_leg = td.consume_dlpack_capsule(cap_legacy)
    c_ver = td.consume_dlpack_capsule(cap_ver)
    del cap_legacy, cap_ver
    gc.collect()
    # Call release() multiple times in a row — MUST be idempotent and NEVER UAF!
    for _ in range(5):
        c_leg["release"]()
    assert r2.stats().read_seq == 2, "slot 2 still pinned by versioned export"
    for _ in range(5):
        c_ver["release"]()
    assert td.active_dlpack_exports() == 0
    assert r2.stats().read_seq == 3

    # 8. _PyCapsule_New failure cleanup: zero leaked export tokens or leases!
    st, b3 = r2.try_pop_batch()
    assert st == "ready" and b3 is not None
    orig_new = td._PyCapsule_New
    def _boom(*args, **kwargs):
        raise RuntimeError("injected PyCapsule_New failure")
    td._PyCapsule_New = _boom
    try:
        try:
            b3.tensor.__dlpack__()
            raise AssertionError("expected RuntimeError")
        except RuntimeError as e:
            assert "injected" in str(e)
    finally:
        td._PyCapsule_New = orig_new
    assert td.active_dlpack_exports() == 0, "failed _PyCapsule_New leaked export entry!"
    b3.release()
    assert r2.stats().read_seq == 4, "failed _PyCapsule_New leaked slot lease!"

# 9. consume_dlpack_capsule(): reject capsule with null pointer cleanly BEFORE renaming capsule!
null_cap_fn = ctypes.pythonapi.PyCapsule_New
null_cap_fn.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_void_p]
null_cap_fn.restype = ctypes.py_object
fake_cap = null_cap_fn(ctypes.c_void_p(0x1234), b"not_dltensor", None)
try:
    td.consume_dlpack_capsule(fake_cap)
    raise AssertionError("expected ValueError for wrong capsule name")
except ValueError:
    pass

# Simulate a null pointer returned by PyCapsule_GetPointer on an active "dltensor" capsule:
dlt_cap = null_cap_fn(ctypes.c_void_p(0x1234), td._NAME_DLTENSOR, None)
orig_get_ptr = td._PyCapsule_GetPointer_Obj
td._PyCapsule_GetPointer_Obj = lambda cap, name: None
try:
    try:
        td.consume_dlpack_capsule(dlt_cap)
        raise AssertionError("expected ValueError for null pointer capsule")
    except ValueError as e:
        assert "null pointer" in str(e), str(e)
    # Capsule name MUST NOT have been mutated to used_dltensor before the null check!
    assert td._PyCapsule_GetName_Obj(dlt_cap) == b"dltensor"
finally:
    td._PyCapsule_GetPointer_Obj = orig_get_ptr

print("PYTHON_REDTEAM_ALL_OK")
"#;

    let out = Command::new("python3")
        .arg("-c")
        .arg(py_script)
        .arg(&sdk_dir)
        .arg(&ring_corrupt_oob)
        .arg(&ring_corrupt_stride)
        .arg(&ring_clear_crc)
        .arg(&ring_hdr_tamper)
        .arg(&ring_good)
        .output()
        .expect("failed to run python3");

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success(),
        "Python adversarial test failed (status={}):\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}",
        out.status
    );
    assert!(
        stdout.contains("PYTHON_REDTEAM_ALL_OK"),
        "missing success marker:\nSTDOUT:\n{stdout}\nSTDERR:\n{stderr}"
    );
}

// =============================================================================
// 10. [RT2-12] Bidirectional `main -> exp -> main` & Drop-Recreate 3-Way Merge LCA
// =============================================================================

#[test]
fn test_rt2_12_bidirectional_merge_main_exp_main_and_drop_recreate_lca() {
    let cat = BranchCatalog::in_memory();

    // Part A: Bidirectional `main -> exp -> main` MUST NOT false-conflict or overwrite main with stale data!
    cat.write_span_to_branch(MAIN_BRANCH, "t1", make_span(1, 1, "v0"))
        .unwrap();
    cat.write_eval_to_branch(MAIN_BRANCH, "t1", make_eval(1, "accuracy", 0.50))
        .unwrap();
    cat.write_table_row_to_branch(MAIN_BRANCH, "t1", "notes", make_row("stage", "base"))
        .unwrap();

    cat.create_branch("exp", Some(MAIN_BRANCH), "t1", 10, vec![1], [0; 32], "exp")
        .unwrap();

    // Advance `main` and `exp` independently
    cat.write_span_to_branch(MAIN_BRANCH, "t1", make_span(1, 1, "v1"))
        .unwrap();
    cat.write_span_to_branch(MAIN_BRANCH, "t1", make_span(2, 2, "main_2"))
        .unwrap();
    cat.write_eval_to_branch(MAIN_BRANCH, "t1", make_eval(1, "accuracy", 0.60))
        .unwrap();
    cat.write_table_row_to_branch(MAIN_BRANCH, "t1", "notes", make_row("stage", "main_v1"))
        .unwrap();

    cat.write_span_to_branch("exp", "t1", make_span(3, 3, "exp_3"))
        .unwrap();

    // Sync `main -> exp`
    let m1 = cat
        .merge_branch(MAIN_BRANCH, "exp", "t1", MergeConflictPolicy::FailOnConflict)
        .unwrap();
    assert_eq!(m1.conflicts_detected, 0);
    assert_eq!(m1.spans_merged, 2);

    // Now `main` advances S1 to "v2" and E1 to 0.75; `exp` only writes unrelated S4 = "exp_4"!
    cat.write_span_to_branch(MAIN_BRANCH, "t1", make_span(1, 1, "v2"))
        .unwrap();
    cat.write_eval_to_branch(MAIN_BRANCH, "t1", make_eval(1, "accuracy", 0.75))
        .unwrap();
    cat.write_span_to_branch("exp", "t1", make_span(4, 4, "exp_4"))
        .unwrap();

    // Merge `exp -> main` with `FailOnConflict`: MUST succeed cleanly with ZERO false conflicts!
    let m2 = cat
        .merge_branch("exp", MAIN_BRANCH, "t1", MergeConflictPolicy::FailOnConflict)
        .unwrap();
    assert_eq!(m2.conflicts_detected, 0);
    assert_eq!(m2.table_rows_merged, 0, "must not duplicate main's own table row back!");

    let main_view = cat.resolve_branch_view(MAIN_BRANCH, "t1", &[], &[]).unwrap();
    let s1 = main_view
        .spans
        .iter()
        .find(|s| s.span_id == SpanId(1u64.to_be_bytes()))
        .unwrap();
    assert_eq!(
        s1.output_text, "v2",
        "main's v2 MUST NOT be overwritten with stale v1 from exp!"
    );
    assert!(main_view.spans.iter().any(|s| s.output_text == "exp_4"));
    let e1 = main_view
        .evals
        .iter()
        .find(|e| e.score_id == "rt_sc_1_accuracy")
        .unwrap();
    assert!((e1.value_num.unwrap() - 0.75).abs() < 1e-12);
    assert_eq!(main_view.overlay_table_rows["notes"].len(), 2);

    // Part B: Drop-and-recreate same branch name MUST NOT silently drop writes on subsequent merge!
    cat.create_branch("b1", Some(MAIN_BRANCH), "t2", 1, vec![10], [0; 32], "b1")
        .unwrap();
    cat.write_span_to_branch("b1", "t2", make_span(100, 100, "critical_b1_write"))
        .unwrap();

    let b2_first = cat
        .create_branch("b2", Some(MAIN_BRANCH), "t2", 2, vec![10], [0; 32], "b2 v1")
        .unwrap();
    let rep_first = cat
        .merge_branch("b1", "b2", "t2", MergeConflictPolicy::FailOnConflict)
        .unwrap();
    assert_eq!(rep_first.spans_merged, 1);

    // Drop `b2` (ID_1): stale `merged_into_seqs` entry MUST be purged from `b1`!
    cat.drop_branch("b2", "t2").unwrap();
    let b1_after_drop = cat.get_branch("b1", "t2").unwrap();
    assert!(
        !b1_after_drop
            .merged_into_seqs
            .contains_key(&hex_encode(&b2_first.branch_id)),
        "drop_branch MUST purge stale branch_id from surviving branches' merged_into_seqs"
    );

    // Recreate brand-new `b2` (ID_2 != ID_1) from `main` (does NOT have span 100!)
    let b2_second = cat
        .create_branch("b2", Some(MAIN_BRANCH), "t2", 3, vec![10], [0; 32], "b2 v2")
        .unwrap();
    assert_ne!(b2_first.branch_id, b2_second.branch_id);

    // Merge `b1 -> b2` again: MUST NOT drop span 100!
    let rep_second = cat
        .merge_branch("b1", "b2", "t2", MergeConflictPolicy::FailOnConflict)
        .unwrap();
    assert_eq!(
        rep_second.spans_merged, 1,
        "recreated branch with reused name MUST receive b1's writes!"
    );
    let b2_view = cat.resolve_branch_view("b2", "t2", &[], &[]).unwrap();
    assert!(b2_view
        .spans
        .iter()
        .any(|s| s.output_text == "critical_b1_write"));
}

// =============================================================================
// 11. [RT2-13] Multi-Tenant Quota, Nesting Depth, Size Cap, `set_key_ring` Rollback & 0600
// =============================================================================

#[test]
fn test_rt2_13_quotas_size_cap_set_key_ring_rollback_and_0600_mode() {
    // 1. Per-tenant quota (128), nesting depth (64), and description cap (4096)
    let mem_cat = BranchCatalog::in_memory();

    // Description length cap
    let ok_desc = "d".repeat(MAX_BRANCH_DESCRIPTION_LEN);
    let too_long_desc = "d".repeat(MAX_BRANCH_DESCRIPTION_LEN + 1);
    assert!(matches!(
        mem_cat.create_branch("bad-desc", Some(MAIN_BRANCH), "t-desc", 1, vec![], [0; 32], too_long_desc),
        Err(DbError::InvalidArgument(_))
    ));
    mem_cat
        .create_branch("ok-desc", Some(MAIN_BRANCH), "t-desc", 1, vec![], [0; 32], ok_desc)
        .unwrap();

    // Per-tenant branch quota = MAX_BRANCHES_PER_TENANT (128)
    for i in 0..MAX_BRANCHES_PER_TENANT {
        mem_cat
            .create_branch(&format!("q-{i}"), Some(MAIN_BRANCH), "tenant-quota", i as u64, vec![], [0; 32], "")
            .unwrap();
    }
    assert!(matches!(
        mem_cat.create_branch("q-overflow", Some(MAIN_BRANCH), "tenant-quota", 999, vec![], [0; 32], ""),
        Err(DbError::ResourceExhausted(_))
    ));
    // Independent tenant MUST NOT be starved by tenant-quota hitting its cap!
    mem_cat
        .create_branch("isolated-ok", Some(MAIN_BRANCH), "tenant-other", 1, vec![], [0; 32], "")
        .unwrap();

    // Nesting depth cap = MAX_BRANCH_NESTING_DEPTH (64)
    let mut parent: Option<String> = Some(MAIN_BRANCH.to_string());
    for d in 1..=MAX_BRANCH_NESTING_DEPTH {
        let name = format!("depth-{d}");
        mem_cat
            .create_branch(&name, parent.as_deref(), "tenant-depth", d as u64, vec![], [0; 32], "")
            .unwrap();
        parent = Some(name);
    }
    assert!(matches!(
        mem_cat.create_branch(
            "depth-overflow",
            parent.as_deref(),
            "tenant-depth",
            999,
            vec![],
            [0; 32],
            ""
        ),
        Err(DbError::ResourceExhausted(_))
    ));

    // 2. Startup-brick prevention (`persist_locked` byte budget + atomic rollback) & `0600` mode
    let dir = unique_temp_dir("rt2_13_persist");
    let _dg = TempDirGuard(dir.clone());
    let cat = BranchCatalog::open_with_mode(&dir, None, BranchPersistMode::AtomicFsync).unwrap();
    cat.create_branch("exp1", Some(MAIN_BRANCH), "t1", 1, vec![1], [0; 32], "small")
        .unwrap();

    let catalog_file = dir.join("branches").join("catalog.json");
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&catalog_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "branches/catalog.json must be written with 0600 mode");
    }

    // Cap catalog file size to 2048 bytes and attempt an oversized write -> MUST return PayloadTooLarge,
    // roll back in-memory state, and keep disk catalog valid & reopenable!
    cat.set_max_catalog_file_bytes(2048).unwrap();
    let oversized_span = make_span(1, 1, &"X".repeat(4096));
    assert!(matches!(
        cat.write_span_to_branch("exp1", "t1", oversized_span),
        Err(DbError::PayloadTooLarge(_))
    ));
    let view = cat.resolve_branch_view("exp1", "t1", &[], &[]).unwrap();
    assert!(
        view.spans.is_empty(),
        "failed oversized persist MUST roll back in-memory span!"
    );

    // 3. `set_key_ring` failure rollback: set budget tight enough that plaintext fits, while
    // `PQ_HYBRID` TAE3 encryption (+1173 bytes overhead) exceeds the budget and fails persist!
    let plain_len = fs::metadata(&catalog_file).unwrap().len();
    cat.set_max_catalog_file_bytes(plain_len + 128).unwrap();
    let pq_kr = KeyRing::new(1, generate_random_key().unwrap())
        .with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20);
    assert!(matches!(
        cat.set_key_ring(Some(pq_kr)),
        Err(DbError::PayloadTooLarge(_))
    ));

    // After `set_key_ring` failed, `require_encryption` and `key_ring` MUST have rolled back cleanly
    // so plaintext catalog operations AND restart STILL work!
    cat.set_max_catalog_file_bytes(1024 * 1024).unwrap();
    cat.write_span_to_branch("exp1", "t1", make_span(2, 2, "still-plaintext-after-rollback"))
        .unwrap();
    drop(cat);

    let reopened = BranchCatalog::open(&dir, None).unwrap();
    let reopened_view = reopened.resolve_branch_view("exp1", "t1", &[], &[]).unwrap();
    assert_eq!(reopened_view.spans.len(), 1);
    assert_eq!(
        reopened_view.spans[0].output_text,
        "still-plaintext-after-rollback"
    );
}

// =============================================================================
// 12. [RT2-07] Compactor Pre-Swap `!is_pinned(id)` Re-Check & Temp File Cleanup
// =============================================================================

#[test]
fn test_rt2_07_compactor_pre_swap_pin_recheck_aborts_and_cleans_temp_files() {
    let dir = unique_temp_dir("rt2_07_compactor_pin");
    let _dg = TempDirGuard(dir.clone());
    let mut store = ColumnarStore::open(&dir).unwrap();

    // Flush 2 small local hot `.tseg` segments so `compact_local_unpinned_segments` selects both.
    let s1 = make_span(1, 1, "seg1_span");
    let s2 = make_span(2, 2, "seg2_span");
    store.flush_spans(&[s1], 1, 1).unwrap();
    store.flush_spans(&[s2], 2, 2).unwrap();

    let before_segs = store.snapshot_segments();
    assert_eq!(before_segs.len(), 2);
    let orig_ids: Vec<u64> = before_segs.iter().map(|s| s.zonemap.segment_id).collect();
    let orig_paths: Vec<PathBuf> = before_segs.iter().map(|s| s.path.clone()).collect();
    drop(before_segs);

    // Simulate a concurrent `CREATE BRANCH` pinning `orig_ids[0]` AFTER the initial candidate scan
    // (calls 1..=2 return `false`) and BEFORE `swap_segments` (subsequent check returns `true`)!
    let pin_checks = AtomicUsize::new(0);
    let pinned_target = orig_ids[0];
    let compacted = compact_local_unpinned_segments(&mut store, None, |seg_id| {
        let n = pin_checks.fetch_add(1, Ordering::SeqCst);
        // First 2 checks are the initial selection scan for the 2 segments;
        // once we reach the pre-swap re-check (n >= 2), `pinned_target` is now pinned!
        n >= 2 && seg_id == pinned_target
    })
    .unwrap();

    assert_eq!(
        compacted, 0,
        "compaction MUST abort cleanly when a segment becomes pinned before swap!"
    );
    assert!(
        pin_checks.load(Ordering::SeqCst) >= 3,
        "pre-swap `!is_pinned` re-check MUST execute before swap_segments!"
    );

    // Original segments MUST still be live in ColumnarStore and present on disk!
    let after_segs = store.snapshot_segments();
    let after_ids: Vec<u64> = after_segs.iter().map(|s| s.zonemap.segment_id).collect();
    assert_eq!(after_ids, orig_ids);
    for p in &orig_paths {
        assert!(p.exists(), "pinned original segment {} must remain on disk!", p.display());
    }

    // Verify ZERO orphaned temp compacted `.tseg` / `.tidx` files were left behind!
    let mut disk_tseg_files: Vec<PathBuf> = fs::read_dir(store.dir())
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("tseg"))
        .collect();
    disk_tseg_files.sort();
    let mut expected_paths = orig_paths.clone();
    expected_paths.sort();
    assert_eq!(
        disk_tseg_files, expected_paths,
        "aborted compaction MUST delete all newly written temporary compacted segment files!"
    );
}
