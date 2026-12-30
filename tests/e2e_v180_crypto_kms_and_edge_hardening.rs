//! Hardening End-to-End Cryptographic Verification Suite (v1.8.0):
//! Verifies all 10 P0/P1 cryptographic & edge hardening fixes:
//! - P0-1: `QuorumSplitKmsProvider::unwrap_dek` rejects forged share `key_id` & `provider` BEFORE KMS RPC
//! - P0-2: `TEWE` v1 encrypted WAL mid-stream `ct_len` tamper fail-closed (no WAL wipe),
//!   strict contiguous sequence (reject reorder/gap/duplicate), atomic rollback on Frame 2 tamper,
//!   and cross-epoch binding
//! - P0-3: `AppleKeychainKmsProvider` rejects `keychain_path` flag/quote/whitespace input validation
//!   and uses `/usr/bin/security -i` stdin pipe (no `-U`, no argv secret)
//! - P1-1: `DataProtectionClassManager` stale pre-lock `KeyRing` stays permanently dead after unlock,
//!   Class B sessions killed immediately on `shred_class`, and `unlock`/`lock` TOCTOU rejected
//! - P1-2: C-ABI `open_persistent` & `open_file` preserve active encryption key (no plaintext downgrade)
//! - P1-3: `Blake3Hasher` Drop zeroization, boxed `EdgeEncryptionKey`, and encrypted snapshot zeroization
//! - P1-4: 192-bit CSPRNG nonce generator uniqueness & entropy ratcheting
//! - P1-5: `trajectdb-edge` CLI `--encryption-key-file` & `--encryption-key-stdin` secure key delivery
//! - P1-6: `parse_kms_endpoint` IPv6 trailing junk rejection & plaintext HTTP loopback enforcement
//! - P1-7: `apply_sync_delta` cumulative decompressed byte bomb cap (`MAX_EDGE_SNAPSHOT_BYTES`)

use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier, Mutex};

use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::json::{self, JsonValue};
use trajectdb::codec::lz4;
use trajectdb::crypto::blake3::{self, Blake3Hasher};
use trajectdb::crypto::xchacha20;
use trajectdb::edge::{
    EdgeSpan, EdgeSpanMeta, EdgeSyncChunk, EdgeSyncDelta, TrajectEdgeDb, EDGE_ENCRYPTED_MAGIC,
    EDGE_WAL_ENC_FRAME_HEADER_BYTES, EDGE_WAL_ENC_FRAME_MAGIC, EDGE_WAL_MAGIC,
    MAX_EDGE_SNAPSHOT_BYTES,
};
use trajectdb::edge_abi::{
    traject_edge_close, traject_edge_exec_json, traject_edge_free_str,
    traject_edge_is_encrypted, traject_edge_last_error, traject_edge_open,
    traject_edge_set_encryption_key_hex,
};
use trajectdb::error::{DbError, Result};
use trajectdb::model::ids::SpanId;
use trajectdb::security::enterprise::{
    AppleKeychainKmsProvider, DataProtectionClass, DataProtectionClassManager, KmsProvider,
    LocalKmsProvider, QuorumSplitKmsProvider, VaultTransitKmsProvider,
};

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_v180_kms_{prefix}_{}",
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

/// Helper to split a `TEDW\x01` + `TEWE` stream into individual raw `TEWE` frames.
fn split_tewe_frames(wal_bytes: &[u8]) -> Vec<Vec<u8>> {
    assert_eq!(&wal_bytes[0..4], &EDGE_WAL_MAGIC);
    let mut pos = 5usize;
    let mut frames = Vec::new();
    while pos < wal_bytes.len() {
        assert_eq!(&wal_bytes[pos..pos + 4], &EDGE_WAL_ENC_FRAME_MAGIC);
        let ct_len = u32::from_le_bytes(wal_bytes[pos + 40..pos + 44].try_into().unwrap()) as usize;
        let end = pos + EDGE_WAL_ENC_FRAME_HEADER_BYTES + ct_len;
        frames.push(wal_bytes[pos..end].to_vec());
        pos = end;
    }
    frames
}

fn rebuild_tewe_wal(frames: &[&[u8]]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&EDGE_WAL_MAGIC);
    out.push(1u8);
    for f in frames {
        out.extend_from_slice(f);
    }
    out
}

// ============================================================================
// 1. P0-1: QuorumSplitKmsProvider::unwrap_dek untrusted key_id & provider check
// ============================================================================

struct SpyKmsProvider {
    name: &'static str,
    inner: LocalKmsProvider,
    decrypt_calls: AtomicUsize,
    seen_kids: Mutex<Vec<String>>,
}

impl SpyKmsProvider {
    fn new(name: &'static str, secret: &str) -> Self {
        Self {
            name,
            inner: LocalKmsProvider::from_secret(secret),
            decrypt_calls: AtomicUsize::new(0),
            seen_kids: Mutex::new(Vec::new()),
        }
    }
}

impl KmsProvider for SpyKmsProvider {
    fn provider_name(&self) -> &str {
        self.name
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        self.inner.generate_data_key(key_id)
    }

    fn decrypt_data_key(&self, key_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_calls.fetch_add(1, Ordering::SeqCst);
        self.seen_kids.lock().unwrap().push(key_id.to_string());
        self.inner.decrypt_data_key(key_id, ciphertext)
    }
}

#[test]
fn test_p0_1_quorum_split_rejects_forged_key_id_and_provider_before_kms_rpc() {
    let p0 = Arc::new(SpyKmsProvider::new("spy_kms_a", "secret-share-a"));
    let p1 = Arc::new(SpyKmsProvider::new("spy_kms_b", "secret-share-b"));

    let quorum = QuorumSplitKmsProvider::with_key_ids(vec![
        (p0.clone() as Arc<dyn KmsProvider>, Some("override-k0".into())),
        (p1.clone() as Arc<dyn KmsProvider>, None),
    ])
    .unwrap();

    let (dek, wrapped) = quorum.generate_data_key("expected-main-kid").unwrap();
    // Baseline legitimate unwrap succeeds and passes ONLY expected key IDs.
    let unwrapped = quorum.decrypt_data_key("expected-main-kid", &wrapped).unwrap();
    assert_eq!(unwrapped, dek);
    assert_eq!(p0.decrypt_calls.load(Ordering::SeqCst), 1);
    assert_eq!(p1.decrypt_calls.load(Ordering::SeqCst), 1);
    assert_eq!(p0.seen_kids.lock().unwrap().as_slice(), &["override-k0"]);
    assert_eq!(
        p1.seen_kids.lock().unwrap().as_slice(),
        &["expected-main-kid"]
    );

    // Reset spy counters
    p0.decrypt_calls.store(0, Ordering::SeqCst);
    p1.decrypt_calls.store(0, Ordering::SeqCst);

    // 1A. Tamper share 0's `key_id` -> MUST fail with Corruption BEFORE ANY provider RPC!
    let mut doc = json::parse(std::str::from_utf8(&wrapped).unwrap()).unwrap();
    if let JsonValue::Object(ref mut root) = doc
        && let Some(JsonValue::Array(shares)) = root.get_mut("shares")
        && let JsonValue::Object(ref mut s0) = shares[0]
    {
        s0.insert("key_id".into(), JsonValue::String("victim-other-key".into()));
    }
    let forged_kid_env = doc.to_canonical_string().into_bytes();
    let err = quorum
        .decrypt_data_key("expected-main-kid", &forged_kid_env)
        .unwrap_err();
    assert!(
        matches!(err, DbError::Corruption(_)),
        "forged share key_id must fail with Corruption, got {err:?}"
    );
    assert_eq!(
        p0.decrypt_calls.load(Ordering::SeqCst),
        0,
        "must reject forged key_id BEFORE invoking provider.decrypt_data_key (no pre-MAC oracle!)"
    );
    assert_eq!(p1.decrypt_calls.load(Ordering::SeqCst), 0);

    // 1B. Tamper share 0's `provider` -> MUST fail with Corruption BEFORE ANY provider RPC!
    let mut doc2 = json::parse(std::str::from_utf8(&wrapped).unwrap()).unwrap();
    if let JsonValue::Object(ref mut root) = doc2
        && let Some(JsonValue::Array(shares)) = root.get_mut("shares")
        && let JsonValue::Object(ref mut s0) = shares[0]
    {
        s0.insert(
            "provider".into(),
            JsonValue::String("rogue_kms_provider".into()),
        );
    }
    let forged_prov_env = doc2.to_canonical_string().into_bytes();
    let err2 = quorum
        .decrypt_data_key("expected-main-kid", &forged_prov_env)
        .unwrap_err();
    assert!(
        matches!(err2, DbError::Corruption(_)),
        "forged share provider must fail with Corruption, got {err2:?}"
    );
    assert_eq!(
        p0.decrypt_calls.load(Ordering::SeqCst),
        0,
        "must reject forged provider BEFORE invoking provider.decrypt_data_key"
    );

    // 1C. Missing share `key_id` or `provider` also rejected with Corruption before RPC
    let mut doc3 = json::parse(std::str::from_utf8(&wrapped).unwrap()).unwrap();
    if let JsonValue::Object(ref mut root) = doc3
        && let Some(JsonValue::Array(shares)) = root.get_mut("shares")
        && let JsonValue::Object(ref mut s0) = shares[0]
    {
        s0.remove("key_id");
    }
    let missing_kid_env = doc3.to_canonical_string().into_bytes();
    assert!(matches!(
        quorum.decrypt_data_key("expected-main-kid", &missing_kid_env),
        Err(DbError::Corruption(_))
    ));
    assert_eq!(p0.decrypt_calls.load(Ordering::SeqCst), 0);
}

// ============================================================================
// 2. P0-2: TEWE v1 Encrypted WAL Tamper Wipe, Sequence, Atomicity & Epoch
// ============================================================================

#[test]
fn test_p0_2_tewe_ct_len_tamper_no_wipe_sequence_atomic_and_cross_epoch() {
    let dir = TempDirGuard::new("tewe_p02");
    let snap_path = dir.path().join("edge.tedge");
    let wal_path = dir.path().join("edge.tedge.wal");
    let key = [0x42u8; 32];

    // Write 3 encrypted TEWE frames (seq 1, 2, 3)
    {
        let mut db = TrajectEdgeDb::open_with_wal_encrypted(&snap_path, &wal_path, key).unwrap();
        db.set_wal_checkpoint_threshold(0);
        db.remember("m1", "alice", "SECRET_FRAME_1", None, 100, 0.9)
            .unwrap();
        db.remember("m2", "alice", "SECRET_FRAME_2", None, 200, 0.9)
            .unwrap();
        db.remember("m3", "alice", "SECRET_FRAME_3", None, 300, 0.9)
            .unwrap();
        db.sync_wal().unwrap();
    }

    let orig_wal = fs::read(&wal_path).unwrap();
    let frames = split_tewe_frames(&orig_wal);
    assert_eq!(frames.len(), 3);

    // 2A. 1-byte mid-stream `ct_len` tamper on Frame 1 (offset 47 = ct_len byte 2, bumping ct_len
    // by +65536 so frame_end > wal.len() while Frames 2 & 3 follow!):
    // MUST FAIL CLOSED with Corruption AND NEVER wipe/truncate `.tedge.wal` on disk!
    let mut ct_len_tampered = orig_wal.clone();
    ct_len_tampered[5 + 42] ^= 0x01; // offset 47 (ct_len[2])
    fs::write(&wal_path, &ct_len_tampered).unwrap();

    let open_err = TrajectEdgeDb::open_with_wal_encrypted(&snap_path, &wal_path, key).unwrap_err();
    assert!(
        matches!(open_err, DbError::Corruption(_)),
        "mid-stream ct_len tamper must fail closed with Corruption, got {open_err:?}"
    );
    assert_eq!(
        fs::read(&wal_path).unwrap(),
        ct_len_tampered,
        "mid-stream ct_len tamper MUST NOT wipe or truncate .tedge.wal on disk!"
    );

    // Also test ct_len > max_ct_len (single-frame WAL with ct_len = u32::MAX) -> Corruption!
    let mut huge_ct_len = rebuild_tewe_wal(&[&frames[0]]);
    huge_ct_len[5 + 40..5 + 44].copy_from_slice(&u32::MAX.to_le_bytes());
    let mut p_huge = TrajectEdgeDb::new();
    p_huge.set_encryption_key(key).unwrap();
    assert!(matches!(
        p_huge.apply_wal_bytes(&huge_ct_len),
        Err(DbError::Corruption(_))
    ));

    // Restore clean WAL for remaining checks
    fs::write(&wal_path, &orig_wal).unwrap();

    // 2B. Strict contiguous sequence checking: reorder, gap, and duplicate MUST ALL FAIL CLOSED!
    let reordered = rebuild_tewe_wal(&[&frames[0], &frames[2], &frames[1]]);
    let gapped_start = rebuild_tewe_wal(&[&frames[1], &frames[2]]);
    let gapped_mid = rebuild_tewe_wal(&[&frames[0], &frames[2]]);
    let duplicated = rebuild_tewe_wal(&[&frames[0], &frames[0], &frames[1]]);

    for (label, bad_wal) in [
        ("reordered [1,3,2]", &reordered),
        ("gapped start [2,3]", &gapped_start),
        ("gapped mid [1,3]", &gapped_mid),
        ("duplicated [1,1,2]", &duplicated),
    ] {
        let mut probe = TrajectEdgeDb::new();
        probe.set_encryption_key(key).unwrap();
        let err = probe.apply_wal_bytes(bad_wal).unwrap_err();
        assert!(
            matches!(err, DbError::Corruption(_)),
            "{label} must fail with Corruption, got {err:?}"
        );
        // Atomic staging guarantees ZERO partial mutations!
        assert_eq!(
            probe.stats().memories,
            0,
            "{label}: Frame 1 must NOT remain mutated after rejection"
        );
        assert_eq!(probe.wal_stats().wal_seq, 0);
        assert!(probe.export_wal_bytes().unwrap().is_empty());
    }

    // 2C. Atomic staging rollback on Frame 2 Poly1305 tag tamper:
    // Frame 1 is valid, Frame 2 has a 1-bit tag flip -> ZERO mutations in `db`!
    let mut bad_frame2 = frames[1].clone();
    let last = bad_frame2.len() - 1;
    bad_frame2[last] ^= 0x01;
    let atomic_test_wal = rebuild_tewe_wal(&[&frames[0], &bad_frame2]);

    let mut atomic_db = TrajectEdgeDb::new();
    atomic_db.set_encryption_key(key).unwrap();
    let atomic_err = atomic_db.apply_wal_bytes(&atomic_test_wal).unwrap_err();
    assert!(
        matches!(atomic_err, DbError::Corruption(_)),
        "tampered Frame 2 must fail with Corruption, got {atomic_err:?}"
    );
    assert_eq!(
        atomic_db.stats().memories,
        0,
        "atomic staging must NOT leak Frame 1 memory when Frame 2 fails Poly1305"
    );
    assert_eq!(atomic_db.wal_stats().wal_seq, 0);
    assert!(atomic_db.export_wal_bytes().unwrap().is_empty());

    // 2D. Cross-Epoch Binding: checkpoint advances `wal_encryption_epoch` (1 -> 2) and persists it
    // inside the encrypted snapshot; replaying an epoch-1 frame against an epoch-2 DB MUST FAIL CLOSED!
    let mut epoch2_db = TrajectEdgeDb::new();
    epoch2_db.set_encryption_key(key).unwrap(); // epoch = 1
    epoch2_db.checkpoint().unwrap(); // epoch = 2, checkpoint_wal_seq = 0
    let snap_epoch2 = epoch2_db.to_bytes().unwrap();

    let mut reloaded_epoch2 =
        TrajectEdgeDb::from_snapshot_bytes_with_key(&snap_epoch2, Some(key)).unwrap();
    let epoch_err = reloaded_epoch2.apply_wal_bytes(&orig_wal).unwrap_err();
    assert!(
        matches!(epoch_err, DbError::Corruption(_)),
        "epoch-1 TEWE WAL replayed onto epoch-2 DB must fail closed, got {epoch_err:?}"
    );
    assert_eq!(reloaded_epoch2.stats().memories, 0);

    // 2E. Crash-recovery window: snapshot checkpointed at seq=3 (epoch=2), un-truncated epoch-1 WAL
    // on disk with stale seq 1..=3 -> `open_with_wal_encrypted` safely skips stale frames and truncates!
    {
        let mut db = TrajectEdgeDb::open_with_wal_encrypted(&snap_path, &wal_path, key).unwrap();
        assert_eq!(db.stats().memories, 3);
        db.checkpoint().unwrap(); // saves snapshot (seq=3, epoch=2) and truncates WAL
    }
    // Simulate crash right before WAL truncation by restoring the pre-checkpoint epoch-1 WAL
    fs::write(&wal_path, &orig_wal).unwrap();
    let recovered = TrajectEdgeDb::open_with_wal_encrypted(&snap_path, &wal_path, key).unwrap();
    assert_eq!(recovered.stats().memories, 3);
    assert_eq!(recovered.wal_stats().recovered_frames, 0);
    assert_eq!(fs::metadata(&wal_path).unwrap().len(), 0);
}

// ============================================================================
// 3. P0-3: AppleKeychainKmsProvider path flag input validation & macOS stdin hardening
// ============================================================================

#[test]
fn test_p0_3_apple_keychain_path_injection_rejected() {
    #[cfg(target_os = "macos")]
    {
        for bad_path in [
            "-A",
            "-U",
            "--evil",
            "",
            "/tmp/has space.keychain-db",
            "/tmp/has'quote.keychain-db",
            "/tmp/has\"dquote.keychain-db",
            "/tmp/has\\backslash.keychain-db",
            "/tmp/has\nnewline.keychain-db",
            "/tmp/has\ttab.keychain-db",
        ] {
            let res = AppleKeychainKmsProvider::new_macos_keychain_at("com.trajectdb.sec", bad_path);
            assert!(
                matches!(res, Err(DbError::InvalidArgument(_))),
                "keychain_path '{bad_path:?}' MUST be rejected with InvalidArgument"
            );
        }

        // End-to-end test against a real isolated temporary macOS keychain-db using `/usr/bin/security -i`!
        let dir = TempDirGuard::new("apple_kc_native");
        let kc_path = dir.path().join("isolated_sec.keychain-db");
        let kc_str = kc_path.to_str().unwrap();

        let create_status = Command::new("/usr/bin/security")
            .args(["create-keychain", "-p", "sec_temp-pass", kc_str])
            .status()
            .expect("invoke /usr/bin/security create-keychain");
        assert!(create_status.success(), "create-keychain failed");

        struct KeychainCleanup(String);
        impl Drop for KeychainCleanup {
            fn drop(&mut self) {
                let _ = Command::new("/usr/bin/security")
                    .args(["delete-keychain", &self.0])
                    .output();
            }
        }
        let _cleanup = KeychainCleanup(kc_str.to_string());

        let unlock_status = Command::new("/usr/bin/security")
            .args(["unlock-keychain", "-p", "sec_temp-pass", kc_str])
            .status()
            .expect("invoke /usr/bin/security unlock-keychain");
        assert!(unlock_status.success(), "unlock-keychain failed");

        let provider =
            AppleKeychainKmsProvider::new_macos_keychain_at("com.trajectdb.sec.test", &kc_path)
                .unwrap();
        assert_eq!(provider.backend_name(), "macos_keychain");

        // Generates KEK via `/usr/bin/security -i` stdin (no `-U`, no argv secret) and wraps DEK
        let (dek1, wrapped1) = provider.generate_data_key("sec_kek-item").unwrap();
        assert_eq!(dek1.len(), 32);
        let unwrapped1 = provider.decrypt_data_key("sec_kek-item", &wrapped1).unwrap();
        assert_eq!(unwrapped1, dek1);

        // Second generate_data_key reuses the existing KEK (does NOT overwrite!)
        let (dek2, wrapped2) = provider.generate_data_key("sec_kek-item").unwrap();
        assert_eq!(
            provider.decrypt_data_key("sec_kek-item", &wrapped1).unwrap(),
            dek1
        );
        assert_eq!(
            provider.decrypt_data_key("sec_kek-item", &wrapped2).unwrap(),
            dek2
        );
        assert!(provider.delete_key_item("sec_kek-item").unwrap());
    }

    // Portable identifier hardening on all platforms
    assert!(AppleKeychainKmsProvider::new_portable("-A", "root-secret").is_err());
    assert!(AppleKeychainKmsProvider::new_portable("svc with space", "root-secret").is_err());
}

// ============================================================================
// 4. P1-1: DataProtectionClassManager stale Arc, Class B shred, & TOCTOU
// ============================================================================

struct BlockingKmsProvider {
    inner: LocalKmsProvider,
    entered_decrypt: Arc<Barrier>,
    allow_finish: Arc<Barrier>,
}

impl KmsProvider for BlockingKmsProvider {
    fn provider_name(&self) -> &str {
        "blocking_local"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        self.inner.generate_data_key(key_id)
    }

    fn decrypt_data_key(&self, key_id: &str, ciphertext: &[u8]) -> Result<Vec<u8>> {
        self.entered_decrypt.wait();
        self.allow_finish.wait();
        self.inner.decrypt_data_key(key_id, ciphertext)
    }
}

#[test]
fn test_p1_1_data_protection_stale_arc_dead_class_b_shred_and_unlock_toctou() {
    let root_kms: Arc<dyn KmsProvider> =
        Arc::new(AppleKeychainKmsProvider::new_portable("com.trajectdb.sec.dp", "dp-secret").unwrap());
    let mgr = DataProtectionClassManager::new(root_kms, "sec.dp").unwrap();

    // 4A. Pre-lock Class A KeyRing Arc stays PERMANENTLY DEAD even after a later unlock_class()!
    let sealed_a = mgr
        .encrypt(DataProtectionClass::Complete, b"rec:1", b"biometric-secret")
        .unwrap();
    let stale_ring = mgr.class_keyring(DataProtectionClass::Complete).unwrap();
    assert_eq!(
        stale_ring
            .decrypt(b"NSFileProtectionComplete:rec:1", &sealed_a)
            .unwrap(),
        b"biometric-secret"
    );

    mgr.lock_class(DataProtectionClass::Complete).unwrap();
    assert!(
        stale_ring
            .decrypt(b"NSFileProtectionComplete:rec:1", &sealed_a)
            .is_err()
    );

    mgr.unlock_class(DataProtectionClass::Complete).unwrap();
    // Manager and fresh handles work cleanly after unlock
    assert_eq!(
        mgr.decrypt(DataProtectionClass::Complete, b"rec:1", &sealed_a)
            .unwrap(),
        b"biometric-secret"
    );
    let fresh_ring = mgr.class_keyring(DataProtectionClass::Complete).unwrap();
    assert_eq!(
        fresh_ring
            .decrypt(b"NSFileProtectionComplete:rec:1", &sealed_a)
            .unwrap(),
        b"biometric-secret"
    );
    // Stale pre-lock Arc MUST REMAIN PERMANENTLY DEAD!
    assert!(
        stale_ring
            .decrypt(b"NSFileProtectionComplete:rec:1", &sealed_a)
            .is_err(),
        "stale pre-lock KeyRing Arc MUST NOT revive on subsequent unlock_class()!"
    );
    assert!(
        stale_ring.encrypt(b"aad", b"new-data").is_err(),
        "stale pre-lock KeyRing Arc MUST NOT encrypt after unlock_class()!"
    );

    // 4B. Class B (`CompleteUnlessOpen`) sessions survive lock_class() but are IMMEDIATELY killed by shred_class()!
    let sess_b1 = mgr
        .open_class_session(DataProtectionClass::CompleteUnlessOpen)
        .unwrap();
    let sess_b2 = mgr
        .open_class_session(DataProtectionClass::CompleteUnlessOpen)
        .unwrap();
    let ct_b = sess_b1.encrypt(b"stream:1", b"live-class-b-frame").unwrap();

    mgr.lock_class(DataProtectionClass::CompleteUnlessOpen)
        .unwrap();
    assert!(mgr
        .encrypt(DataProtectionClass::CompleteUnlessOpen, b"new", b"blocked")
        .is_err());
    assert_eq!(
        sess_b1.decrypt(b"stream:1", &ct_b).unwrap(),
        b"live-class-b-frame"
    );
    assert_eq!(
        sess_b2.decrypt(b"stream:1", &ct_b).unwrap(),
        b"live-class-b-frame"
    );

    mgr.shred_class(DataProtectionClass::CompleteUnlessOpen)
        .unwrap();
    assert!(
        sess_b1.decrypt(b"stream:1", &ct_b).is_err(),
        "shred_class MUST immediately zeroize Class B session 1"
    );
    assert!(
        sess_b2.decrypt(b"stream:1", &ct_b).is_err(),
        "shred_class MUST immediately zeroize Class B session 2"
    );
    assert!(sess_b1.encrypt(b"stream:2", b"blocked").is_err());
    assert!(sess_b2.encrypt(b"stream:2", b"blocked").is_err());

    // 4C. Concurrent unlock_class / lock_class TOCTOU: if lock_class runs while unlock_class is
    // blocked in the KMS RPC, unlock_class MUST fail closed and leave the class LOCKED!
    let entered = Arc::new(Barrier::new(2));
    let allow_finish = Arc::new(Barrier::new(2));
    let blocking_kms: Arc<dyn KmsProvider> = Arc::new(BlockingKmsProvider {
        inner: LocalKmsProvider::from_secret("toctou-root-secret"),
        entered_decrypt: entered.clone(),
        allow_finish: allow_finish.clone(),
    });
    let toctou_mgr = Arc::new(DataProtectionClassManager::new(blocking_kms, "sec.toctou").unwrap());
    toctou_mgr.lock_class(DataProtectionClass::Complete).unwrap();

    let mgr_bg = toctou_mgr.clone();
    let unlock_handle = std::thread::spawn(move || mgr_bg.unlock_class(DataProtectionClass::Complete));

    // Wait until unlock_class has dropped the read lock and entered root_kms.decrypt_data_key()
    entered.wait();
    // Concurrent lock_class bumps lock_epoch while KMS RPC is in flight
    toctou_mgr.lock_class(DataProtectionClass::Complete).unwrap();
    // Let KMS RPC complete
    allow_finish.wait();

    let unlock_res = unlock_handle.join().unwrap();
    assert!(
        matches!(unlock_res, Err(DbError::PermissionDenied(_))),
        "stale unlock racing with lock_class must fail closed with PermissionDenied, got {unlock_res:?}"
    );
    assert!(
        !toctou_mgr.is_unlocked(DataProtectionClass::Complete).unwrap(),
        "class MUST remain locked after rejected TOCTOU unlock"
    );
}

// ============================================================================
// 5. P1-2: C-ABI `open_persistent` & `open_file` preserve active encryption key
// ============================================================================

unsafe fn exec_abi_json(handle: *mut trajectdb::edge_abi::TrajectEdgeHandle, req: &str) -> Result<JsonValue> {
    let c_req = CString::new(req).unwrap();
    let out_ptr = unsafe { traject_edge_exec_json(handle, c_req.as_ptr(), req.len()) };
    if out_ptr.is_null() {
        let err_ptr = traject_edge_last_error();
        let msg = if err_ptr.is_null() {
            "unknown C-ABI error".to_string()
        } else {
            unsafe { CStr::from_ptr(err_ptr) }
                .to_string_lossy()
                .into_owned()
        };
        return Err(DbError::PermissionDenied(msg));
    }
    let out_str = unsafe { CStr::from_ptr(out_ptr) }
        .to_string_lossy()
        .into_owned();
    unsafe { traject_edge_free_str(out_ptr) };
    json::parse(&out_str)
}

#[test]
fn test_p1_2_c_abi_open_persistent_and_open_file_preserve_encryption_key() {
    let dir = TempDirGuard::new("cabi_enc");
    let db_path = dir.path().join("cabi_vault.tedge");
    let wal_path = TrajectEdgeDb::wal_path_for(&db_path);
    let plain_path = dir.path().join("plain_trap.tedge");

    let key_hex = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    let canary = "CABI_CANARY_MUST_STAY_ENCRYPTED_99221";

    // Create encrypted persistent DB via C-ABI `set_encryption_key_hex` + `open_persistent`
    unsafe {
        let h = traject_edge_open();
        assert!(!h.is_null());
        let rc = traject_edge_set_encryption_key_hex(
            h,
            key_hex.as_ptr() as *const std::ffi::c_char,
            key_hex.len(),
        );
        assert_eq!(rc, 0);
        assert_eq!(traject_edge_is_encrypted(h), 1);

        let open_req = format!(
            r#"{{"op":"open_persistent","path":"{}","sync":true}}"#,
            db_path.to_str().unwrap()
        );
        let open_res = exec_abi_json(h, &open_req).unwrap();
        assert_eq!(open_res.get("ok").and_then(JsonValue::as_bool), Some(true));
        assert_eq!(
            traject_edge_is_encrypted(h),
            1,
            "open_persistent MUST preserve active encryption key on C-ABI handle!"
        );

        let ingest_req = format!(
            r#"{{"op":"remember","id":"m_cabi","user_id":"vault","content":"{canary}","valid_from_ms":100,"importance":0.9}}"#
        );
        exec_abi_json(h, &ingest_req).unwrap();
        traject_edge_close(h);
    }

    // Forensic check: BOTH .tedge (`TEDE`) and .tedge.wal (`TEWE`) contain ZERO plaintext canary!
    let snap_raw = fs::read(&db_path).unwrap();
    let wal_raw = fs::read(&wal_path).unwrap();
    assert_eq!(&snap_raw[0..4], &EDGE_ENCRYPTED_MAGIC);
    assert_eq!(&wal_raw[0..4], &EDGE_WAL_MAGIC);
    assert_eq!(&wal_raw[5..9], &EDGE_WAL_ENC_FRAME_MAGIC);
    assert!(!contains_subslice(&snap_raw, canary.as_bytes()));
    assert!(!contains_subslice(&wal_raw, canary.as_bytes()));

    // Reopen via C-ABI `open_persistent` with key set -> recovers encrypted WAL + checkpoint!
    unsafe {
        let h = traject_edge_open();
        assert_eq!(
            traject_edge_set_encryption_key_hex(
                h,
                key_hex.as_ptr() as *const std::ffi::c_char,
                key_hex.len(),
            ),
            0
        );
        let open_req = format!(
            r#"{{"op":"open_persistent","path":"{}"}}"#,
            db_path.to_str().unwrap()
        );
        exec_abi_json(h, &open_req).unwrap();
        assert_eq!(traject_edge_is_encrypted(h), 1);
        let stats = exec_abi_json(h, r#"{"op":"stats"}"#).unwrap();
        assert_eq!(stats.get("memories").and_then(JsonValue::as_u64), Some(1));
        exec_abi_json(h, r#"{"op":"checkpoint"}"#).unwrap();
        traject_edge_close(h);
    }

    // Reopen via C-ABI `open_file` with key set -> decrypts TEDE snapshot & keeps encryption active!
    unsafe {
        let h = traject_edge_open();
        assert_eq!(
            traject_edge_set_encryption_key_hex(
                h,
                key_hex.as_ptr() as *const std::ffi::c_char,
                key_hex.len(),
            ),
            0
        );
        let open_req = format!(r#"{{"op":"open_file","path":"{}"}}"#, db_path.to_str().unwrap());
        exec_abi_json(h, &open_req).unwrap();
        assert_eq!(traject_edge_is_encrypted(h), 1);
        let stats = exec_abi_json(h, r#"{"op":"stats"}"#).unwrap();
        assert_eq!(stats.get("memories").and_then(JsonValue::as_u64), Some(1));
        traject_edge_close(h);
    }

    // Plaintext downgrade via C-ABI `open_file` when key is set MUST fail closed!
    let mut plain_db = TrajectEdgeDb::new();
    plain_db.put_blob(b"plaintext-trap").unwrap();
    plain_db.save_file(&plain_path).unwrap();
    unsafe {
        let h = traject_edge_open();
        assert_eq!(
            traject_edge_set_encryption_key_hex(
                h,
                key_hex.as_ptr() as *const std::ffi::c_char,
                key_hex.len(),
            ),
            0
        );
        let open_req = format!(
            r#"{{"op":"open_file","path":"{}"}}"#,
            plain_path.to_str().unwrap()
        );
        assert!(
            exec_abi_json(h, &open_req).is_err(),
            "C-ABI open_file MUST reject plaintext downgrade when encryption key is set"
        );
        traject_edge_close(h);
    }
}

// ============================================================================
// 6 & 7. P1-3 & P1-4: Blake3Hasher Drop, Boxed Key & Nonce Uniqueness
// ============================================================================

#[test]
fn test_p1_3_and_p1_4_blake3_drop_boxed_key_and_nonce_csprng() {
    // Streaming multi-chunk BLAKE3 (triggers ChunkState replacement + Drop on both ChunkState & Blake3Hasher)
    let input: Vec<u8> = (0..4096usize).map(|i| (i % 251) as u8).collect();
    let expected = blake3::hash(&input);
    let mut hasher = Blake3Hasher::new();
    for part in input.chunks(137) {
        hasher.update(part);
    }
    assert_eq!(hasher.finalize(), expected);
    drop(hasher);

    // Boxed EdgeEncryptionKey survives moves & maintains redacted Debug
    let key = [0x77u8; 32];
    let mut db = TrajectEdgeDb::new();
    db.set_encryption_key(key).unwrap();
    let moved_db = db;
    assert!(moved_db.is_encrypted());
    assert!(format!("{moved_db:?}").contains("REDACTED"));
    let sealed = moved_db.to_bytes().unwrap();
    let reopened = TrajectEdgeDb::from_snapshot_bytes_with_key(&sealed, Some(key)).unwrap();
    assert!(reopened.is_encrypted());

    // 192-bit nonces are unique and non-zero
    xchacha20::seed_edge_entropy(&[0x5au8; 32]).unwrap();
    let mut seen = std::collections::HashSet::new();
    for epoch in 0..64u64 {
        let n = xchacha20::generate_nonce_24_with_context(Some(&key), b"sec", epoch).unwrap();
        assert_ne!(n, [0u8; 24]);
        assert!(seen.insert(n), "nonce collision detected!");
    }
}

// ============================================================================
// 8. P1-5: CLI `--encryption-key-file` & `--encryption-key-stdin`
// ============================================================================

#[test]
fn test_p1_5_cli_encryption_key_file_and_stdin() {
    let dir = TempDirGuard::new("cli_enc");
    let db_path = dir.path().join("cli_vault.tedge");
    let key_file = dir.path().join("vault.key");
    let ndjson_file = dir.path().join("spans.ndjson");
    let key_hex = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
    let canary = "CLI_CANARY_KEY_FILE_AND_STDIN_77112";

    fs::write(&key_file, format!("{key_hex}\n")).unwrap();
    fs::write(
        &ndjson_file,
        format!(
            "{{\"span_id\":\"sp-cli-1\",\"trace_id\":\"tr-cli\",\"name\":\"chat\",\"output_text\":\"{canary}\",\"timestamp_ms\":1700000000000}}\n"
        ),
    )
    .unwrap();

    let bin = env!("CARGO_BIN_EXE_trajectdb-edge");

    // 8A. Ingest using `--encryption-key-file` (zero secret on argv!)
    let out_ingest = Command::new(bin)
        .args([
            "--encryption-key-file",
            key_file.to_str().unwrap(),
            "ingest-ndjson",
            db_path.to_str().unwrap(),
            ndjson_file.to_str().unwrap(),
        ])
        .output()
        .expect("run trajectdb-edge ingest-ndjson");
    assert!(
        out_ingest.status.success(),
        "CLI ingest with --encryption-key-file failed: {}",
        String::from_utf8_lossy(&out_ingest.stderr)
    );
    let raw_db = fs::read(&db_path).unwrap();
    assert_eq!(&raw_db[0..4], &EDGE_ENCRYPTED_MAGIC);
    assert!(!contains_subslice(&raw_db, canary.as_bytes()));

    // 8B. Query encrypted DB using `--encryption-key-stdin`
    let mut child = Command::new(bin)
        .args([
            "--encryption-key-stdin",
            "query",
            db_path.to_str().unwrap(),
            "SELECT span_id FROM spans",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn trajectdb-edge query with --encryption-key-stdin");
    {
        let mut stdin = child.stdin.take().unwrap();
        stdin.write_all(format!("{key_hex}\n").as_bytes()).unwrap();
    }
    let out_query = child.wait_with_output().unwrap();
    assert!(
        out_query.status.success(),
        "CLI query with --encryption-key-stdin failed: {}",
        String::from_utf8_lossy(&out_query.stderr)
    );
    let stdout_str = String::from_utf8_lossy(&out_query.stdout);
    assert!(
        stdout_str.contains("sp-cli-1"),
        "expected sp-cli-1 in CLI query output, got: {stdout_str}"
    );

    // 8C. Conflicting key flags rejected fail-closed
    let out_conflict = Command::new(bin)
        .args([
            "--encryption-key-file",
            key_file.to_str().unwrap(),
            "--encryption-key-stdin",
            "stats",
            db_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        !out_conflict.status.success(),
        "conflicting key options must be rejected"
    );

    // 8D. `--encryption-key-stdin` combined with `ingest-ndjson ... -` rejected cleanly
    let mut child_conflict_stdin = Command::new(bin)
        .args([
            "--encryption-key-stdin",
            "ingest-ndjson",
            db_path.to_str().unwrap(),
            "-",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut stdin = child_conflict_stdin.stdin.take().unwrap();
        stdin.write_all(format!("{key_hex}\n").as_bytes()).unwrap();
    }
    let out_stdin_clash = child_conflict_stdin.wait_with_output().unwrap();
    assert!(
        !out_stdin_clash.status.success(),
        "--encryption-key-stdin + ingest-ndjson '-' must fail closed"
    );
}

// ============================================================================
// 9. P1-6: `parse_kms_endpoint` IPv6 trailing junk & loopback check
// ============================================================================

#[test]
fn test_p1_6_kms_endpoint_ipv6_trailing_junk_and_plaintext_loopback() {
    // Trailing junk after `]` not starting with `:` MUST be rejected!
    for bad_url in [
        "http://[::1]@evil.example",
        "http://[::1]junk",
        "https://[::1]evil.com/v1",
        "http://[::1]:notaport",
        "http://[]/v1",
    ] {
        let res = VaultTransitKmsProvider::new(bad_url, "hvs.test");
        assert!(
            matches!(res, Err(DbError::InvalidArgument(_))),
            "malformed IPv6 URL '{bad_url}' must fail closed with InvalidArgument"
        );
    }

    // Valid IPv6 URLs parse cleanly
    assert!(VaultTransitKmsProvider::new("https://[::1]:8200", "hvs.test").is_ok());
    assert!(VaultTransitKmsProvider::new("http://[::1]", "hvs.test").is_ok());

    // Non-loopback plaintext HTTP rejected on request
    let non_loopback = VaultTransitKmsProvider::new("http://192.0.2.1:8200", "hvs.test").unwrap();
    let err = non_loopback.generate_data_key("k1").unwrap_err();
    assert!(
        matches!(err, DbError::InvalidArgument(_)),
        "plaintext HTTP to non-loopback must fail closed with InvalidArgument, got {err:?}"
    );
}

// ============================================================================
// 10. P1-7: `apply_sync_delta` cumulative decompression bomb cap
// ============================================================================

#[test]
fn test_p1_7_apply_sync_delta_rejects_cumulative_decompression_bomb() {
    let chunk_raw = vec![0u8; 64 * 1024]; // 64 KiB (exactly MAX_STORED_CHUNK_RAW_BYTES)
    let chunk_hash = hex_encode(&blake3::hash(&chunk_raw));
    let chunk_lz4 = lz4::compress(&chunk_raw);

    // 4,097 chunks x 64 KiB = 256 MiB + 64 KiB > MAX_EDGE_SNAPSHOT_BYTES (256 MiB)!
    let count = (MAX_EDGE_SNAPSHOT_BYTES / (64 * 1024)) + 1;
    let bomb_chunks: Vec<EdgeSyncChunk> = (0..count)
        .map(|_| EdgeSyncChunk {
            hash: chunk_hash.clone(),
            raw_len: 64 * 1024,
            lz4_bytes: chunk_lz4.clone(),
        })
        .collect();

    let bomb_delta = EdgeSyncDelta {
        chunks: bomb_chunks,
        blobs: Vec::new(),
        merkle_nodes: Vec::new(),
        spans: Vec::new(),
        memories: Vec::new(),
        memory_edges: Vec::new(),
        from_span_count: 0,
        sync_seq: 1,
        ..Default::default()
    };

    let mut dst = TrajectEdgeDb::new();
    let err = dst.apply_sync_delta(&bomb_delta).unwrap_err();
    assert!(
        matches!(err, DbError::PayloadTooLarge(_)),
        "cumulative sync delta > 256 MiB must fail closed with PayloadTooLarge, got {err:?}"
    );
    assert_eq!(dst.dedup_stats().unique_chunks, 0);
    assert_eq!(dst.stats().spans, 0);

    // Sanity check: small legitimate delta still succeeds!
    let mut src = TrajectEdgeDb::new();
    src.ingest_span(EdgeSpan {
        span_id: "sp-ok-sync".into(),
        trace_id: "tr-ok".into(),
        name: "ok".into(),
        output_text: Some("normal payload".into()),
        timestamp_ms: 1000,
        ..Default::default()
    })
    .unwrap();
    let small_delta = src.build_sync_delta(&std::collections::HashSet::new(), 0);
    let rep = dst.apply_sync_delta(&small_delta).unwrap();
    assert_eq!(rep.spans_inserted, 1);

    // Keep unused import check clean
    let _ = (EdgeSpanMeta::default(), BTreeMap::<String, JsonValue>::new());
}
