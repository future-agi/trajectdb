//! Cryptographic hardening regression coverage:
//! 1. Suite 6 (`PqHybridMlKem768XChaCha20`) public-key-only encryption without a master key or dk,
//!    decrypted only by the holder of the independent decapsulation keypair.
//! 2. Without a KeyRing, `PROVE TRACE` + `create_backup` leave no plaintext attestation key under
//!    `<data_dir>` or inside backups (and legacy plaintext `kms/attestation.key` is skipped by backups).
//!    Backups also skip a legacy plaintext `TPQK01` `attestation_pq.key` left by a pre-fix build
//!    by content. A TDE upgrade (`rotate_encryption_key`) with both legacy files still on disk
//!    deletes the plaintext HMAC key file and seals the PQ key file in place. Open restricts a
//!    group- or world-readable legacy key file owned by the server user to `0600`, and the
//!    `trajectdb_legacy_plaintext_keys` gauge counts the legacy files until the TDE upgrade.
//! 3. 10,000-vector C2SP/CCTV ML-KEM-768 KAT runs as a normal unit test (`src/crypto/mlkem768.rs`).
//! 4. PGwire has zero ignored `getrandom::getrandom` calls (RNG failure test lives in `pgwire.rs`).
//! 5. RSA 2047-bit moduli (256 bytes with top byte `0x7F`) are rejected by verify, sign, JWK, and GCP paths.
//! 6. `SECURITY.md` Supported Versions table covers the crate version in `Cargo.toml`.

use std::fs;
use std::path::{Path, PathBuf};

use trajectdb::codec::base64::base64_encode;
use trajectdb::crypto::aead::{
    KeyRing, PQ_HYBRID_PK_LEN, PqHybridKeyPair, PqHybridPublicKey,
    decrypt_aead_pq_hybrid_with_keypair, encrypt_aead_pq_hybrid_with_public_key,
    is_aead_envelope,
};
use trajectdb::crypto::proofs::HybridPqSigningKey;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::security::enterprise::{
    GcpOAuthCredentialManager, JwkKey, rsa_sign_pkcs1v15_sha256, rsa_verify_pkcs1v15_sha256,
};
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::storage::backup::create_backup;
use trajectdb::{Span, SpanId, SpanKind, SpanStatus, TraceId};

fn temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tra157-{tag}-{}",
        SpanId::new_random().to_hex()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn collect_files(root: &Path, out: &mut Vec<PathBuf>) {
    if !root.exists() {
        return;
    }
    for entry in fs::read_dir(root).unwrap() {
        let p = entry.unwrap().path();
        if p.is_dir() {
            collect_files(&p, out);
        } else {
            out.push(p);
        }
    }
}

fn b64url_nopad(bytes: &[u8]) -> String {
    base64_encode(bytes)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

#[test]
fn suite6_encrypts_with_serialized_public_key_and_decrypts_only_with_dk() {
    let recipient = PqHybridKeyPair::generate().expect("generate independent PQ hybrid keypair");
    let other = PqHybridKeyPair::generate().expect("generate unrelated PQ hybrid keypair");

    // Serialize ONLY the public key (no master_key, no decapsulation key).
    let pk_bytes = recipient.public_key().to_bytes();
    assert_eq!(pk_bytes.len(), PQ_HYBRID_PK_LEN);
    let pk_only = PqHybridPublicKey::from_bytes(&pk_bytes).expect("parse serialized public key");
    assert_eq!(
        pk_only.public_key_fingerprint(),
        recipient.public_key_fingerprint()
    );

    let aad = b"tra157:suite6:pk-only";
    let plaintext = b"confidential payload encrypted with public key only";
    let sealed = encrypt_aead_pq_hybrid_with_public_key(7, &pk_only, aad, plaintext)
        .expect("public-key-only Suite 6 encryption must succeed");

    // Only the separately held decapsulation keypair can decrypt it.
    let decrypted = decrypt_aead_pq_hybrid_with_keypair(&recipient, aad, &sealed)
        .expect("recipient decapsulation key must decrypt");
    assert_eq!(decrypted, plaintext);

    // A different keypair cannot decrypt it.
    assert!(
        decrypt_aead_pq_hybrid_with_keypair(&other, aad, &sealed).is_err(),
        "unrelated keypair must fail decryption"
    );
    // Tampering with AAD fails authentication.
    assert!(
        decrypt_aead_pq_hybrid_with_keypair(&recipient, b"wrong-aad", &sealed).is_err(),
        "wrong AAD must fail authentication"
    );
}

#[test]
fn no_keyring_prove_trace_and_backup_never_store_plaintext_attestation_key() {
    let data_dir = temp_dir("att-data");
    let backup_dir = temp_dir("att-backup");
    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();

    let tid = TraceId::new_random();
    let now = now_unix_nanos();
    let span = Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "prove-target".into(),
        start_ns: now,
        end_ns: now + 100,
        status: SpanStatus::Ok,
        ..Span::default()
    };
    db.ingest_spans(vec![span]).unwrap();
    db.flush().unwrap();

    // Run PROVE TRACE + VERIFY PROOF without a KeyRing (must work ephemerally in RAM).
    let proof = db.prove_trace(&tid.to_hex(), "default").unwrap();
    let ver = db
        .verify_proof_json(&proof.to_json_value().to_canonical_string())
        .unwrap();
    assert_eq!(ver.get("valid").and_then(|v| v.as_bool()), Some(true));

    // Zero plaintext attestation key files may exist under <data_dir>/kms/.
    assert!(
        !data_dir.join("kms").join("attestation.key").exists(),
        "plaintext kms/attestation.key must not be written without a KeyRing"
    );
    assert!(
        !data_dir.join("kms").join("attestation_pq.key").exists(),
        "plaintext kms/attestation_pq.key must not be written without a KeyRing"
    );

    // Even if a pre-upgrade legacy plaintext `kms/attestation.key` exists, `create_backup` must skip it!
    let legacy_key = [0xA5u8; 32];
    fs::create_dir_all(data_dir.join("kms")).unwrap();
    fs::write(data_dir.join("kms").join("attestation.key"), legacy_key).unwrap();

    create_backup(&data_dir, &backup_dir).unwrap();
    assert!(
        !backup_dir.join("kms").join("attestation.key").exists(),
        "backup must never copy plaintext kms/attestation.key"
    );

    let mut backup_files = Vec::new();
    collect_files(&backup_dir, &mut backup_files);
    for f in &backup_files {
        let bytes = fs::read(f).unwrap();
        assert!(
            !bytes.windows(legacy_key.len()).any(|w| w == legacy_key),
            "backup file {} leaked plaintext attestation key bytes",
            f.display()
        );
    }
    assert_no_file_contains(&backup_dir, b"TPQK01", "plaintext PQ signing-key header");

    drop(db);
    // By content as well as by name (checked after close so no writer races the walk): no file
    // under <data_dir> carries the plaintext `TPQK01` PQ signing-key header a pre-fix build wrote.
    assert_no_file_contains(&data_dir, b"TPQK01", "plaintext PQ signing-key header");
    let _ = fs::remove_dir_all(&data_dir);
    let _ = fs::remove_dir_all(&backup_dir);
}

fn assert_no_file_contains(root: &Path, needle: &[u8], what: &str) {
    let mut files = Vec::new();
    collect_files(root, &mut files);
    for f in &files {
        let bytes = fs::read(f).unwrap();
        assert!(
            !bytes.windows(needle.len()).any(|w| w == needle),
            "{} holds the {what} bytes",
            f.display()
        );
    }
}

/// Legacy pre-fix data dir without a KeyRing: plaintext `kms/attestation.key` and a `TPQK01`
/// plaintext `kms/attestation_pq.key` planted before open. After open, PROVE TRACE and
/// create_backup, no file in the backup may hold either key's bytes.
#[test]
fn legacy_plaintext_attestation_keys_stay_out_of_backups() {
    let data_dir = temp_dir("legacy-att-data");
    let backup_dir = temp_dir("legacy-att-backup");
    let backup_dir2 = temp_dir("legacy-att-backup2");
    let kms = data_dir.join("kms");
    fs::create_dir_all(&kms).unwrap();

    let hmac_key: Vec<u8> = (0..32u8).map(|i| 0xC3 ^ i.wrapping_mul(29)).collect();
    let ed_seed: [u8; 32] = std::array::from_fn(|i| 0x6B ^ (i as u8).wrapping_mul(13));
    let ml_seed: [u8; 32] = std::array::from_fn(|i| 0x2E ^ (i as u8).wrapping_mul(41));
    let pq_sk = HybridPqSigningKey::from_seeds(ed_seed, ml_seed);
    let pq_secret = pq_sk.to_bytes();
    let mut legacy_pq_file = b"TPQK01".to_vec();
    legacy_pq_file.extend_from_slice(&pq_secret);
    fs::write(kms.join("attestation.key"), &hmac_key).unwrap();
    fs::write(kms.join("attestation_pq.key"), &legacy_pq_file).unwrap();

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();

    let tid = TraceId::new_random();
    let now = now_unix_nanos();
    db.ingest_spans(vec![Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "legacy-prove-target".into(),
        start_ns: now,
        end_ns: now + 100,
        status: SpanStatus::Ok,
        ..Span::default()
    }])
    .unwrap();
    db.flush().unwrap();
    // The loaded legacy keys stay usable for this session.
    let proof = db.prove_trace(&tid.to_hex(), "default").unwrap();
    let proof_json = proof.to_json_value().to_canonical_string();
    let ver = db.verify_proof_json(&proof_json).unwrap();
    assert_eq!(ver.get("valid").and_then(|v| v.as_bool()), Some(true));

    create_backup(&data_dir, &backup_dir).unwrap();
    assert_no_file_contains(&backup_dir, &hmac_key, "legacy HMAC attestation key");
    assert_no_file_contains(&backup_dir, &ed_seed, "legacy PQ signing key (Ed25519 seed)");
    assert_no_file_contains(
        &backup_dir,
        &pq_secret[32..96],
        "legacy PQ signing key (ML-DSA-65 part)",
    );

    // A plaintext PQ key in `kms/` while the store is open (left by, or written again by, an
    // older build sharing the directory) shares its filename with the sealed KeyRing copy.
    // The backup must look at the contents, not the name, and skip it.
    fs::write(kms.join("attestation_pq.key"), &legacy_pq_file).unwrap();
    fs::write(kms.join("attestation.key"), &hmac_key).unwrap();
    create_backup(&data_dir, &backup_dir2).unwrap();
    assert!(!backup_dir2.join("kms").join("attestation_pq.key").exists());
    assert!(!backup_dir2.join("kms").join("attestation.key").exists());
    assert_no_file_contains(&backup_dir2, &hmac_key, "legacy HMAC attestation key");
    assert_no_file_contains(&backup_dir2, &ed_seed, "legacy PQ signing key (Ed25519 seed)");
    fs::remove_file(kms.join("attestation_pq.key")).unwrap();
    fs::remove_file(kms.join("attestation.key")).unwrap();

    // Enabling TDE in the same process seals the legacy keys loaded at open, even with the
    // plaintext files gone, so receipts signed with them still verify after a restart.
    let master = [0x9Au8; 32];
    db.rotate_encryption_key(1, master).unwrap();
    assert!(kms.join("attestation.tae2").exists());
    assert!(!kms.join("attestation.key").exists());
    assert!(is_aead_envelope(&fs::read(kms.join("attestation_pq.key")).unwrap()));
    assert_no_file_contains(&data_dir, &hmac_key, "legacy HMAC attestation key");
    assert_no_file_contains(&data_dir, &ed_seed, "legacy PQ signing key (Ed25519 seed)");
    drop(db);
    let mut cfg = DbConfig::new(&data_dir);
    cfg.key_ring = Some(KeyRing::new(1, master));
    let reopened = TrajectDb::open(cfg).unwrap();
    let ver = reopened.verify_proof_json(&proof_json).unwrap();
    assert_eq!(
        ver.get("valid").and_then(|v| v.as_bool()),
        Some(true),
        "a receipt signed with the legacy keys must verify after the TDE upgrade and restart"
    );
    drop(reopened);

    let _ = fs::remove_dir_all(&data_dir);
    let _ = fs::remove_dir_all(&backup_dir);
    let _ = fs::remove_dir_all(&backup_dir2);
}

/// Legacy plaintext key files left on disk through the TDE upgrade (nothing removed by hand):
/// `rotate_encryption_key` must delete `kms/attestation.key`, replace `kms/attestation_pq.key`
/// with its sealed copy, and leave no file under `<data_dir>` holding either key's bytes.
#[test]
fn tde_upgrade_seals_legacy_key_files_left_on_disk() {
    let data_dir = temp_dir("legacy-att-upgrade");
    let kms = data_dir.join("kms");
    fs::create_dir_all(&kms).unwrap();

    let hmac_key: Vec<u8> = (0..32u8).map(|i| 0x5D ^ i.wrapping_mul(23)).collect();
    let ed_seed: [u8; 32] = std::array::from_fn(|i| 0x91 ^ (i as u8).wrapping_mul(17));
    let ml_seed: [u8; 32] = std::array::from_fn(|i| 0x3C ^ (i as u8).wrapping_mul(37));
    let pq_secret = HybridPqSigningKey::from_seeds(ed_seed, ml_seed).to_bytes();
    let mut legacy_pq_file = b"TPQK01".to_vec();
    legacy_pq_file.extend_from_slice(&pq_secret);
    fs::write(kms.join("attestation.key"), &hmac_key).unwrap();
    fs::write(kms.join("attestation_pq.key"), &legacy_pq_file).unwrap();

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    let tid = TraceId::new_random();
    let now = now_unix_nanos();
    db.ingest_spans(vec![Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "legacy-upgrade-target".into(),
        start_ns: now,
        end_ns: now + 100,
        status: SpanStatus::Ok,
        ..Span::default()
    }])
    .unwrap();
    db.flush().unwrap();
    let proof_json = db
        .prove_trace(&tid.to_hex(), "default")
        .unwrap()
        .to_json_value()
        .to_canonical_string();
    let ver = db.verify_proof_json(&proof_json).unwrap();
    assert_eq!(ver.get("valid").and_then(|v| v.as_bool()), Some(true));

    // Without a KeyRing, open only reads the legacy files; both are still on disk unchanged.
    assert_eq!(fs::read(kms.join("attestation.key")).unwrap(), hmac_key);
    assert_eq!(fs::read(kms.join("attestation_pq.key")).unwrap(), legacy_pq_file);

    let master = [0x4Eu8; 32];
    db.rotate_encryption_key(1, master).unwrap();
    assert!(kms.join("attestation.tae2").exists());
    assert!(
        !kms.join("attestation.key").exists(),
        "the TDE upgrade must delete the plaintext kms/attestation.key"
    );
    assert!(
        is_aead_envelope(&fs::read(kms.join("attestation_pq.key")).unwrap()),
        "the TDE upgrade must replace the plaintext kms/attestation_pq.key with a sealed copy"
    );
    // Close first so no background writer races the directory walk.
    drop(db);
    assert_no_file_contains(&data_dir, &hmac_key, "legacy HMAC attestation key");
    assert_no_file_contains(&data_dir, &ed_seed, "legacy PQ signing key (Ed25519 seed)");
    assert_no_file_contains(
        &data_dir,
        &pq_secret[32..96],
        "legacy PQ signing key (ML-DSA-65 part)",
    );
    assert_no_file_contains(&data_dir, b"TPQK01", "plaintext PQ signing-key header");

    let mut cfg = DbConfig::new(&data_dir);
    cfg.key_ring = Some(KeyRing::new(1, master));
    let reopened = TrajectDb::open(cfg).unwrap();
    let ver = reopened.verify_proof_json(&proof_json).unwrap();
    assert_eq!(
        ver.get("valid").and_then(|v| v.as_bool()),
        Some(true),
        "a receipt signed with the legacy keys must verify after the in-place TDE upgrade"
    );
    drop(reopened);

    let _ = fs::remove_dir_all(&data_dir);
}

/// Legacy plaintext key files with mode 0644, owned by the user running the test: open restricts
/// both to 0600 without changing their bytes, and `/metrics` reports them until the TDE upgrade
/// seals them.
#[cfg(unix)]
#[test]
fn legacy_key_files_restricted_at_open_and_reported_until_tde_upgrade() {
    use std::os::unix::fs::PermissionsExt;

    let data_dir = temp_dir("legacy-att-mode");
    let kms = data_dir.join("kms");
    fs::create_dir_all(&kms).unwrap();
    let hmac_key: Vec<u8> = (0..32u8).map(|i| 0x7C ^ i.wrapping_mul(19)).collect();
    let ed_seed: [u8; 32] = std::array::from_fn(|i| 0x15 ^ (i as u8).wrapping_mul(11));
    let ml_seed: [u8; 32] = std::array::from_fn(|i| 0x26 ^ (i as u8).wrapping_mul(7));
    let pq_secret = HybridPqSigningKey::from_seeds(ed_seed, ml_seed).to_bytes();
    let mut legacy_pq_file = b"TPQK01".to_vec();
    legacy_pq_file.extend_from_slice(&pq_secret);
    let names = ["attestation.key", "attestation_pq.key"];
    fs::write(kms.join(names[0]), &hmac_key).unwrap();
    fs::write(kms.join(names[1]), &legacy_pq_file).unwrap();
    for name in names {
        fs::set_permissions(kms.join(name), fs::Permissions::from_mode(0o644)).unwrap();
    }

    let db = TrajectDb::open(DbConfig::new(&data_dir)).unwrap();
    for name in names {
        let mode = fs::metadata(kms.join(name)).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "open must restrict kms/{name} to 0600, found {mode:o}");
    }
    assert_eq!(fs::read(kms.join(names[0])).unwrap(), hmac_key);
    assert_eq!(fs::read(kms.join(names[1])).unwrap(), legacy_pq_file);
    let metrics = db.prometheus_metrics().unwrap();
    assert!(
        metrics.contains("\ntrajectdb_legacy_plaintext_keys 2\n"),
        "both legacy plaintext key files must be reported: {metrics}"
    );

    let tid = TraceId::new_random();
    let now = now_unix_nanos();
    db.ingest_spans(vec![Span {
        trace_id: tid,
        span_id: SpanId::new_random(),
        kind: SpanKind::Llm,
        name: "legacy-mode-target".into(),
        start_ns: now,
        end_ns: now + 100,
        status: SpanStatus::Ok,
        ..Span::default()
    }])
    .unwrap();
    db.flush().unwrap();
    db.rotate_encryption_key(1, [0x6Du8; 32]).unwrap();
    let metrics = db.prometheus_metrics().unwrap();
    assert!(
        metrics.contains("\ntrajectdb_legacy_plaintext_keys 0\n"),
        "the TDE upgrade seals both legacy key files: {metrics}"
    );
    drop(db);
    let _ = fs::remove_dir_all(&data_dir);
}

#[test]
fn pgwire_has_zero_ignored_getrandom_calls() {
    let src = fs::read_to_string("src/server/pgwire.rs").expect("read src/server/pgwire.rs");
    let ignored = src.matches("let _ = getrandom::getrandom").count();
    assert_eq!(
        ignored, 0,
        "src/server/pgwire.rs must not discard getrandom errors"
    );
}

#[test]
fn rsa_2047_bit_modulus_rejected_by_all_four_paths() {
    // 256 bytes with top byte 0x7F -> 2047 bits (must be rejected despite len == 256).
    let mut mod_2047 = vec![0xFFu8; 256];
    mod_2047[0] = 0x7F;
    let e = vec![0x01, 0x00, 0x01]; // 65537
    let fake_d = vec![0x11u8; 256];
    let fake_sig = vec![0x22u8; 256];
    let msg = b"tra157-2047-bit-check";

    // 1. Verify path
    let v_err = rsa_verify_pkcs1v15_sha256(&mod_2047, &e, msg, &fake_sig)
        .expect_err("2047-bit modulus must be rejected by rsa_verify_pkcs1v15_sha256");
    assert!(v_err.to_string().contains("2047"), "unexpected error: {v_err}");

    // 2. Sign helper path
    let s_err = rsa_sign_pkcs1v15_sha256(&mod_2047, &fake_d, msg)
        .expect_err("2047-bit modulus must be rejected by rsa_sign_pkcs1v15_sha256");
    assert!(s_err.to_string().contains("2047"), "unexpected error: {s_err}");

    // 3. JWK validation path
    let jwk = JwkKey::rsa(
        Some("weak-2047".into()),
        b64url_nopad(&mod_2047),
        b64url_nopad(&e),
    );
    let j_err = jwk
        .validate()
        .expect_err("2047-bit modulus must be rejected by JwkKey::validate");
    assert!(j_err.to_string().contains("2047"), "unexpected error: {j_err}");

    // 4. GCP service account path
    let g_err = match GcpOAuthCredentialManager::service_account_jwt(
        None,
        "sa@example.iam.gserviceaccount.com",
        mod_2047.clone(),
        fake_d,
        None,
    ) {
        Err(e) => e,
        Ok(_) => panic!("2047-bit modulus must be rejected by GcpOAuthCredentialManager::service_account_jwt"),
    };
    assert!(g_err.to_string().contains("2047"), "unexpected error: {g_err}");

    // Also verify leading zero bytes cannot smuggle a 2047-bit modulus as 257 bytes.
    let mut padded_2047 = vec![0x00u8];
    padded_2047.extend_from_slice(&mod_2047);
    assert!(rsa_verify_pkcs1v15_sha256(&padded_2047, &e, msg, &fake_sig).is_err());
}

#[test]
fn security_md_covers_cargo_pkg_version() {
    let pkg_version = env!("CARGO_PKG_VERSION");
    let mut parts = pkg_version.split('.');
    let major = parts.next().expect("major version");
    let minor = parts.next().expect("minor version");

    let security_md = fs::read_to_string("SECURITY.md").expect("read SECURITY.md");
    let mut covered = false;
    for line in security_md.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('|') {
            continue;
        }
        let cols: Vec<&str> = trimmed.split('|').map(str::trim).collect();
        if cols.len() < 3 {
            continue;
        }
        let ver_cell = cols[1].trim_matches('`');
        let support_cell = cols[2].to_ascii_lowercase();
        if !support_cell.contains("supported") || support_cell.contains("unsupported") {
            continue;
        }
        if ver_cell == format!("{major}.x")
            || ver_cell == format!("{major}.{minor}.x")
            || ver_cell == pkg_version
        {
            covered = true;
            break;
        }
    }
    assert!(
        covered,
        "SECURITY.md Supported Versions table does not cover current Cargo.toml version {pkg_version}"
    );
}
