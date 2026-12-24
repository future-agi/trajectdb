//! (TrajectDB v1.11.0) End-to-End Test Suite:
//! 1. FIPS 140-3 Style Power-On Cryptographic Self-Tests (POST) across all 11 pure-Rust
//!    cryptographic engines (`< 100 ms` total, deterministic KATs, PWCT, negative tamper checks,
//!    and fail-closed `POST_CRYPTO_FAILURE` enforcement).
//! 2. Offline-Verifiable Hybrid Post-Quantum Signed Compliance Evidence Bundle (`ML-DSA-65 + Ed25519`):
//!    SOC 2 CC6.1/CC6.7, GDPR Art. 17/32, EU AI Act Art. 12, NIST SP 800-208 / FIPS 203-204,
//!    100% offline public-key verification, 21-point 1-byte tamper rejection, and zero-secret audit.
//! 3. In-Tree Deterministic Structured Continuous Fuzzing Suite across ALL 8 Attack Surfaces:
//!    - 2,000+ mutated adversarial inputs per surface (`16,000+` total in `< 5s` in CI!)
//!    - Seeded SplitMix64 + XorShift64* structure-aware mutator (bit-flips, truncation, huge
//!      varints/lengths, nested recursion bombs, invalid UTF-8, and valid-seed splice mutations)
//!    - Surfaces: (1) SQL/ATQL parser, (2) ClickHouse Native TCP `:9000`, (3) Live PostgreSQL
//!      PGwire `:5432`, (4) `.tseg`/`.ctseg`/BP128/FSST/ALP/ZoneMap/FST/PGM codecs, (5) OASIS KMIP
//!      2.1 binary TTLV, (6) H.264/H.265/AV1 Video GOP & fMP4 box validator, (7) Intel TDX DCAP
//!      Quote v4 & AMD SEV-SNP Report v2 TEE parsers, (8) PQ (`ML-KEM-768`/`ML-DSA-65`/`Ed25519`/
//!      `X25519`), `PROVE` proofs, Compliance Bundles & `TAE3` envelopes.

use std::collections::BTreeMap;
use std::io::{Cursor, Read, Write};
use std::net::TcpStream;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use trajectdb::codec::base64::hex_encode;
use trajectdb::codec::columnar::{
    decode_f64_column, decode_f64_column_compressed, decode_i64_column, decode_i64_column_as_u8,
    decode_string_column, decode_string_column_dict, decode_u64_column, decode_u64_column_rle,
    encode_f64_column, encode_i64_column, encode_string_column, encode_u64_column,
};
use trajectdb::codec::compress::{
    compress_adaptive, decompress_adaptive, delta_rans_decode, lz_rans_decode, rans_decode,
    rle_decode, zstd_decompress_bounded, CompressionProfile,
};
use trajectdb::codec::fsst::{
    decode_fsst_string_block, encode_fsst_string_block, FsstBlock, FsstTable,
};
use trajectdb::codec::lz4::decompress_bounded as lz4_decompress_bounded;
use trajectdb::codec::varint::{
    bitpack_u64, bitunpack_u32_fast, bitunpack_u64_fast, decode_i64, decode_u64,
};
use trajectdb::codec::video_gop::{
    convert_frame_to_isobmff_sample, is_av1_frame_keyframe, mux_frames_to_fmp4,
    parse_and_validate_mp4_boxes, parse_annex_b_nals, parse_av1_obus, parse_av1_sequence_header,
    parse_avcc_nals, parse_h264_sps, parse_h265_nal_header, parse_h265_sps, read_av1_leb128,
    unescape_rbsp, MultiCamRigIndex, VideoCodec, VideoGopIndex, VideoTrackMetadata,
};
use trajectdb::crypto::aead::{
    decrypt_aead, decrypt_aead_pq_hybrid_with_keypair, encrypt_aead_with_suite,
    envelope_cipher_suite, envelope_kdf_suite, envelope_key_id, is_aead_envelope, CipherSuite,
    PqHybridKeyPair,
};
use trajectdb::crypto::blake3::hash as blake3_hash;
use trajectdb::crypto::ed25519::{ed25519_verify, Ed25519SigningKey, Ed25519VerifyingKey};
use trajectdb::crypto::mldsa65::{
    MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature,
};
use trajectdb::crypto::mlkem768::{
    MlKem768Ciphertext, MlKem768DecapsulationKey, MlKem768EncapsulationKey, MlKem768KeyPair,
};
use trajectdb::crypto::proofs::{
    advance_audit_chain_tip, compute_key_metadata_fingerprint, CryptoErasureParams,
    CryptoErasureProof, HybridPqSignature, HybridPqSigningKey, HybridPqVerifyingKey,
    TraceInclusionProof, TraceLeafEntry, TraceMerkleTree, VerifiableProof,
};
use trajectdb::crypto::x25519::{X25519PublicKey, X25519SecretKey};
use trajectdb::query::lexer::tokenize_query;
use trajectdb::query::parser::parse_query;
use trajectdb::security::compliance::{
    evaluate_compliance_controls, evaluate_self_test_results, generate_compliance_evidence_bundle,
    run_power_on_crypto_self_tests, sign_compliance_evidence_bundle, verify_compliance_bundle,
    verify_compliance_bundle_json, verify_compliance_bundle_strict, ComplianceEvidenceBundle,
    CryptoSelfTestReport, SecurityPostureSnapshot, CANONICAL_POST_PRIMITIVES,
    COMPLIANCE_BUNDLE_VERSION, POST_PRIMITIVE_COUNT, POST_REPORT_SCHEMA_VERSION,
};
use trajectdb::security::enterprise::{
    KmipTtlvItem, KmipTtlvValue, KMIP_ALG_AES, KMIP_MODE_GCM, KMIP_OP_ENCRYPT,
    KMIP_RESULT_SUCCESS, KMIP_TAG_BATCH_COUNT, KMIP_TAG_BATCH_ITEM, KMIP_TAG_BLOCK_CIPHER_MODE,
    KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM, KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS, KMIP_TAG_DATA,
    KMIP_TAG_OPERATION, KMIP_TAG_PROTOCOL_VERSION, KMIP_TAG_PROTOCOL_VERSION_MAJOR,
    KMIP_TAG_PROTOCOL_VERSION_MINOR, KMIP_TAG_REQUEST_HEADER, KMIP_TAG_REQUEST_MESSAGE,
    KMIP_TAG_REQUEST_PAYLOAD, KMIP_TAG_RESPONSE_PAYLOAD, KMIP_TAG_RESULT_STATUS,
    KMIP_TAG_UNIQUE_IDENTIFIER,
};
use trajectdb::security::tee_attestation::{
    compute_tee_report_data_binding, ecdsa_p256_public_key, verify_tee_attestation,
    SevSnpReportV2, TdxQuoteHeader, TdxQuoteSignatureData, TdxQuoteV4, TdxReportBody,
    TeeAttestationBundle, TeeMeasurementPolicy, TeePlatform,
};
use trajectdb::security::{bind_prepared_params, ScramVerifier};
use trajectdb::server::clickhouse_tcp::{
    clickhouse_cityhash128, decode_clickhouse_lz4_frame, decode_raw_client_block_for_fuzz,
    encode_clickhouse_lz4_frame, parse_iso8601_timestamp_ns, read_ch_bytes, read_ch_string,
    read_varint, substitute_clickhouse_params, write_ch_string, write_varint, ChType,
    SERVER_TCP_PROTOCOL_VERSION,
};
use trajectdb::server::pgwire::{spawn_pgwire_server_with_config, PgWireConfig};
use trajectdb::storage::columnar_seg::{ColumnarSegment, SegmentZoneMap};
use trajectdb::storage::custom_tables::{
    CustomColDef, CustomColType, CustomTableEngine, CustomTableSchema, CustomTableStore,
};
use trajectdb::storage::deletion_vec::DeletionVector;
use trajectdb::storage::fst_index::{decode_for_postings, encode_for_postings, SegmentFstIndex};
use trajectdb::storage::learned_index::PgmIndex;
use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
use trajectdb::storage::trajectory::TrajectoryPattern;
use trajectdb::{DbConfig, Span, SpanId, SpanKind, TraceId, TrajectDb};

const INPUTS_PER_SURFACE: usize = 2_000;
const MAX_FUZZ_DECODE_BYTES: usize = 64 * 1024;

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let path = std::env::temp_dir().join(format!(
            "trajectdb_v111_t7_{label}_{}_{}_{}",
            std::process::id(),
            seq,
            nanos
        ));
        let _ = std::fs::remove_dir_all(&path);
        std::fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

// ============================================================================
// Seeded Deterministic Structure-Aware Mutator (SplitMix64 + XorShift64*)
// ============================================================================

#[derive(Clone)]
struct StructureAwareMutator {
    state: u64,
}

impl StructureAwareMutator {
    fn new(seed: u64) -> Self {
        let mut z = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        let s = z ^ (z >> 31);
        Self {
            state: if s == 0 { 0xCAFE_BABE_DEAD_BEEF } else { s },
        }
    }

    #[inline]
    fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.state = x;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    #[inline]
    fn next_u8(&mut self) -> u8 {
        (self.next_u64() >> 56) as u8
    }

    #[inline]
    fn gen_range(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    /// Apply 1..=5 structure-aware mutations (bit-flips, interesting boundary bytes, truncation,
    /// huge varints/u32/u64 lengths, invalid UTF-8 sequences, splice crossover, or duplication).
    fn mutate_from_corpus(&mut self, corpus: &[Vec<u8>], max_len: usize) -> Vec<u8> {
        let seed_a = &corpus[self.gen_range(corpus.len())];
        let mut out = seed_a.clone();

        if out.is_empty() || self.gen_range(20) == 0 {
            let n = 1 + self.gen_range(96.min(max_len));
            out.resize(n, 0);
            for b in &mut out {
                *b = self.next_u8();
            }
            return out;
        }

        let ops = 1 + self.gen_range(5);
        for _ in 0..ops {
            if out.is_empty() {
                break;
            }
            match self.gen_range(9) {
                0 => {
                    // Single-bit flip
                    let idx = self.gen_range(out.len());
                    let bit = 1u8 << (self.gen_range(8) as u8);
                    out[idx] ^= bit;
                }
                1 => {
                    // Adversarial boundary byte overwrite
                    const INTERESTING: [u8; 16] = [
                        0x00, 0x01, 0x02, 0x04, 0x7E, 0x7F, 0x80, 0x81, 0xFE, 0xFF, b'\'', b'"',
                        b'$', b'(', b')', b'\\',
                    ];
                    let idx = self.gen_range(out.len());
                    out[idx] = INTERESTING[self.gen_range(INTERESTING.len())];
                }
                2 => {
                    // Truncation
                    let new_len = self.gen_range(out.len());
                    out.truncate(new_len);
                }
                3 => {
                    // Inject huge overflowing LEB128 varint / u32::MAX / u64::MAX length bomb
                    let bomb: &[u8] = match self.gen_range(4) {
                        0 => &[0xFF; 10],
                        1 => &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
                        2 => &u32::MAX.to_be_bytes(),
                        _ => &u64::MAX.to_le_bytes(),
                    };
                    let idx = self.gen_range(out.len());
                    let end = (idx + bomb.len()).min(out.len());
                    let copy_len = end - idx;
                    out[idx..end].copy_from_slice(&bomb[..copy_len]);
                }
                4 => {
                    // Inject invalid UTF-8 sequences (overlong, lone surrogate, > U+10FFFF, NUL)
                    const BAD_UTF8: &[&[u8]] = &[
                        &[0xC0, 0xAF],
                        &[0xE0, 0x80, 0xAF],
                        &[0xED, 0xA0, 0x80],
                        &[0xF4, 0x90, 0x80, 0x80],
                        &[0xFF, 0xFE, 0x00, 0x80],
                    ];
                    let seq = BAD_UTF8[self.gen_range(BAD_UTF8.len())];
                    let idx = self.gen_range(out.len());
                    let end = (idx + seq.len()).min(out.len());
                    out[idx..end].copy_from_slice(&seq[..(end - idx)]);
                }
                5 => {
                    // Splice / crossover with another valid corpus seed
                    let seed_b = &corpus[self.gen_range(corpus.len())];
                    if !seed_b.is_empty() {
                        let split_a = self.gen_range(out.len());
                        let split_b = self.gen_range(seed_b.len());
                        out.truncate(split_a);
                        let tail = &seed_b[split_b..];
                        let take = tail.len().min(max_len.saturating_sub(out.len()));
                        out.extend_from_slice(&tail[..take]);
                    }
                }
                6 => {
                    // Delete small slice
                    let start = self.gen_range(out.len());
                    let del = (1 + self.gen_range(16)).min(out.len() - start);
                    out.drain(start..start + del);
                }
                7 => {
                    // Insert random bytes (up to max_len)
                    if out.len() < max_len {
                        let ins_len = (1 + self.gen_range(16)).min(max_len - out.len());
                        let pos = self.gen_range(out.len() + 1);
                        let mut ins = vec![0u8; ins_len];
                        for b in &mut ins {
                            *b = self.next_u8();
                        }
                        out.splice(pos..pos, ins);
                    }
                }
                _ => {
                    // Duplicate a sub-slice (creates repeated framing/tokens/boxes)
                    if out.len() < max_len {
                        let start = self.gen_range(out.len());
                        let chunk_len = (1 + self.gen_range(24))
                            .min(out.len() - start)
                            .min(max_len - out.len());
                        let chunk = out[start..start + chunk_len].to_vec();
                        out.extend_from_slice(&chunk);
                    }
                }
            }
        }
        if out.len() > max_len {
            out.truncate(max_len);
        }
        out
    }
}

// ============================================================================
// Test 1: FIPS 140-3 Style Power-On Cryptographic Self-Tests (All 11 Engines)
// ============================================================================

#[test]
fn test_01_post_all_11_crypto_engines_kat_timing_and_fail_closed() {
    let report = run_power_on_crypto_self_tests().expect("all 11 POST engines must pass");

    assert_eq!(report.schema_version, POST_REPORT_SCHEMA_VERSION);
    assert!(report.all_passed);
    assert_eq!(report.passed_count, POST_PRIMITIVE_COUNT);
    assert_eq!(report.total_count, POST_PRIMITIVE_COUNT);
    assert_eq!(report.primitives.len(), POST_PRIMITIVE_COUNT);
    assert!(report.verify_integrity());

    // Confirm every canonical primitive ID ran, passed, executed real KAT checks, and emitted 64-hex digest
    for (idx, expected_id) in CANONICAL_POST_PRIMITIVES.iter().enumerate() {
        let p = &report.primitives[idx];
        assert_eq!(p.primitive_id, *expected_id);
        assert!(p.passed, "primitive {expected_id} failed");
        assert!(p.kat_checks >= 4, "primitive {expected_id} ran too few KATs");
        assert_eq!(p.kat_digest_hex.len(), 64);
        assert!(p.kat_digest_hex.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    // Print exact per-primitive microsecond timings for CI visibility
    eprintln!(
        "[POST] 11/11 primitives passed in {} us ({:.2} ms), digest={}",
        report.total_elapsed_us,
        report.total_elapsed_us as f64 / 1000.0,
        &report.report_digest[..16]
    );
    for p in &report.primitives {
        eprintln!(
            "  - {:26} ({:38}): {:6} us, {:2} KAT checks",
            p.primitive_id, p.standard, p.elapsed_us, p.kat_checks
        );
    }

    // Timing budget: < 100 ms in release builds; allow up to 2,000 ms in unoptimized
    // debug builds running concurrently on shared 2-vCPU CI runners.
    let budget_us: u64 = if cfg!(debug_assertions) {
        2_000_000
    } else {
        100_000
    };
    assert!(
        report.total_elapsed_us < budget_us,
        "POST took {} us (>= {} ms budget)",
        report.total_elapsed_us,
        budget_us / 1_000
    );

    // Determinism: second execution MUST produce bit-for-bit identical KAT digests for all 11 engines
    let report2 = run_power_on_crypto_self_tests().expect("second POST run must pass");
    for (a, b) in report.primitives.iter().zip(report2.primitives.iter()) {
        assert_eq!(a.primitive_id, b.primitive_id);
        assert_eq!(
            a.kat_digest_hex, b.kat_digest_hex,
            "non-deterministic KAT digest for {}",
            a.primitive_id
        );
    }

    // JSON roundtrip preserves full report integrity
    let json_str = report.to_json();
    let parsed = CryptoSelfTestReport::from_json(&json_str).expect("parse POST JSON");
    assert_eq!(parsed, report);
    assert!(parsed.verify_integrity());

    // Fail-closed tests:
    // (a) Single primitive marked failed -> POST_CRYPTO_FAILURE
    let mut bad_one = report.primitives.clone();
    bad_one[5].passed = false;
    let err = evaluate_self_test_results(bad_one, 100, 1).unwrap_err();
    assert!(
        err.to_string().contains("POST_CRYPTO_FAILURE"),
        "expected POST_CRYPTO_FAILURE, got: {err}"
    );

    // (b) Missing primitive (10 instead of 11) -> POST_CRYPTO_FAILURE
    let missing = report.primitives[..10].to_vec();
    let err_missing = evaluate_self_test_results(missing, 100, 1).unwrap_err();
    assert!(err_missing.to_string().contains("POST_CRYPTO_FAILURE"));

    // (c) Duplicate primitive -> POST_CRYPTO_FAILURE
    let mut dup = report.primitives.clone();
    dup[10] = dup[0].clone();
    let err_dup = evaluate_self_test_results(dup, 100, 1).unwrap_err();
    assert!(err_dup.to_string().contains("POST_CRYPTO_FAILURE"));

    // (d) Zero KAT checks -> POST_CRYPTO_FAILURE
    let mut zero_kat = report.primitives.clone();
    zero_kat[2].kat_checks = 0;
    let err_zero = evaluate_self_test_results(zero_kat, 100, 1).unwrap_err();
    assert!(err_zero.to_string().contains("POST_CRYPTO_FAILURE"));

    // (e) Tampered report digest or timing -> verify_integrity() == false AND sign refuses!
    let mut tampered = report.clone();
    tampered.primitives[0].elapsed_us += 1;
    assert!(!tampered.verify_integrity());
    let sk = HybridPqSigningKey::from_master_seed(&[0x19u8; 32]);
    let sign_err =
        sign_compliance_evidence_bundle(tampered, SecurityPostureSnapshot::default(), &sk)
            .unwrap_err();
    assert!(sign_err.to_string().contains("POST_CRYPTO_FAILURE"));
}

// ============================================================================
// Test 2: Offline-Verifiable Signed Compliance Evidence Bundle + Zero-Secret Audit
// ============================================================================

fn flip_first_hex_nibble(s: &str) -> String {
    let mut chars: Vec<char> = s.chars().collect();
    chars[0] = if chars[0] == 'a' { 'b' } else { 'a' };
    chars.into_iter().collect()
}

#[test]
fn test_02_signed_compliance_evidence_bundle_offline_verify_tamper_and_zero_secrets() {
    let signing_key = HybridPqSigningKey::from_master_seed(&[0x7Au8; 32]);
    let public_key = signing_key.verifying_key().clone();
    // Capture secret material prefixes BEFORE dropping signing_key for zero-secret audit
    let raw_sk_bytes = signing_key.to_bytes();
    let ed_seed_hex = hex_encode(&raw_sk_bytes[..32]);
    let mldsa_sk_prefix_hex = hex_encode(&raw_sk_bytes[32..96]);

    let audit_head = hex_encode(&blake3_hash(b"trajectdb-audit-head-v111"));
    let mut active_keys = BTreeMap::new();
    active_keys.insert("primary_tde".to_string(), 5u32);
    active_keys.insert("eu_pii".to_string(), 3u32);
    active_keys.insert("us_hipaa".to_string(), 2u32);

    let posture = SecurityPostureSnapshot {
        tde_enabled: true,
        pq_tls_enabled: true,
        kms_provider_kind: "kmip_hsm".to_string(),
        tee_attestation_verified: true,
        audit_chain_head_hash: audit_head.clone(),
        audit_entries_count: 1_337,
        rls_enabled: true,
        geo_residency_policies_count: 4,
        active_key_versions: active_keys,
    };

    let bundle = generate_compliance_evidence_bundle(posture, &signing_key)
        .expect("generate signed compliance bundle");
    let bundle_json = bundle.to_json();

    // Drop private signing key completely — all verification below is 100% OFFLINE!
    drop(signing_key);

    // 1. Verify metadata & truthful control mapping for SOC 2, GDPR, EU AI Act, NIST PQ
    assert_eq!(bundle.bundle_version, COMPLIANCE_BUNDLE_VERSION);
    assert!(!bundle_json.contains("\"external_crypto_cves\""));
    assert_eq!(bundle.pure_rust_crypto_primitives, POST_PRIMITIVE_COUNT);
    assert!(bundle.pq_suites_enabled.iter().any(|s| s.contains("ML-KEM-768")));
    assert!(bundle.pq_suites_enabled.iter().any(|s| s.contains("ML-DSA-65")));
    assert!(bundle.pq_suites_enabled.iter().any(|s| s.contains("X25519MLKEM768")));
    assert!(bundle.pq_suites_enabled.iter().any(|s| s.contains("TAE3 Suite 6")));
    assert_eq!(bundle.controls.len(), 6);
    for expected in [
        ("SOC 2", "CC6.1"),
        ("SOC 2", "CC6.7"),
        ("GDPR", "Art. 17"),
        ("GDPR", "Art. 32"),
        ("EU AI Act", "Art. 12"),
        ("NIST SP 800-208 / FIPS 203-204", "FIPS-203-204-POST"),
    ] {
        let ctrl = bundle
            .controls
            .iter()
            .find(|c| c.framework == expected.0 && c.control_id == expected.1)
            .unwrap_or_else(|| panic!("missing control {:?}", expected));
        if expected == ("GDPR", "Art. 17") {
            assert_eq!(ctrl.status, "partial");
            assert!(ctrl.evidence.contains("pre-shred backups"));
            assert!(ctrl.evidence.contains("FROM SECRET"));
            continue;
        }
        assert_eq!(
            ctrl.status, "satisfied",
            "control {:?} expected satisfied on hardened posture",
            expected
        );
    }

    // Degraded posture truthfully reports partial/advisory instead of false "satisfied"
    let degraded_controls =
        evaluate_compliance_controls(&bundle.crypto_self_test, &SecurityPostureSnapshot::default());
    assert!(degraded_controls.iter().all(|c| c.status != "satisfied"));

    // 2. 100% Offline Verification from parsed JSON using ONLY public_key
    let parsed = ComplianceEvidenceBundle::from_json(&bundle_json).expect("parse bundle JSON");
    assert_eq!(parsed, bundle);
    assert!(verify_compliance_bundle(&parsed, &public_key).unwrap());
    verify_compliance_bundle_strict(&parsed, &public_key).unwrap();
    assert!(verify_compliance_bundle_json(&bundle_json, &public_key).unwrap());

    // 3. Wrong public key MUST fail verification
    let other_vk = HybridPqSigningKey::from_master_seed(&[0x99u8; 32])
        .verifying_key()
        .clone();
    assert!(!verify_compliance_bundle(&parsed, &other_vk).unwrap());
    assert!(verify_compliance_bundle_strict(&parsed, &other_vk).is_err());

    // 4. Exhaustive 21-point 1-byte tamper rejection (EVERY field + Ed25519 + ML-DSA-65 halves!)
    let mut tamper_cases: Vec<(&str, ComplianceEvidenceBundle)> = Vec::new();
    {
        let mut b = parsed.clone();
        b.bundle_version = "unknown-schema".into();
        tamper_cases.push(("bundle_version", b));
    }
    {
        let mut b = parsed.clone();
        b.bundle_id.push('x');
        tamper_cases.push(("bundle_id", b));
    }
    {
        let mut b = parsed.clone();
        b.generated_at_ns += 1;
        tamper_cases.push(("generated_at_ns", b));
    }
    {
        let mut b = parsed.clone();
        b.trajectdb_version = "9.9.9".into();
        tamper_cases.push(("trajectdb_version", b));
    }
    {
        let mut b = parsed.clone();
        b.pure_rust_crypto_primitives += 1;
        tamper_cases.push(("pure_rust_crypto_primitives", b));
    }
    {
        let mut b = parsed.clone();
        b.pq_suites_enabled[0].push('!');
        tamper_cases.push(("pq_suites_enabled", b));
    }
    {
        let mut b = parsed.clone();
        b.crypto_self_test.primitives[0].elapsed_us += 1;
        tamper_cases.push(("post.primitives[0].elapsed_us", b));
    }
    {
        let mut b = parsed.clone();
        b.crypto_self_test.report_digest = flip_first_hex_nibble(&b.crypto_self_test.report_digest);
        tamper_cases.push(("post.report_digest", b));
    }
    {
        let mut b = parsed.clone();
        b.security_posture.tde_enabled = false;
        tamper_cases.push(("posture.tde_enabled", b));
    }
    {
        let mut b = parsed.clone();
        b.security_posture.pq_tls_enabled = false;
        tamper_cases.push(("posture.pq_tls_enabled", b));
    }
    {
        let mut b = parsed.clone();
        b.security_posture.kms_provider_kind = "local".into();
        tamper_cases.push(("posture.kms_provider_kind", b));
    }
    {
        let mut b = parsed.clone();
        b.security_posture.tee_attestation_verified = false;
        tamper_cases.push(("posture.tee_attestation_verified", b));
    }
    {
        let mut b = parsed.clone();
        b.security_posture.audit_chain_head_hash =
            flip_first_hex_nibble(&b.security_posture.audit_chain_head_hash);
        tamper_cases.push(("posture.audit_chain_head_hash", b));
    }
    {
        let mut b = parsed.clone();
        b.security_posture.audit_entries_count += 1;
        tamper_cases.push(("posture.audit_entries_count", b));
    }
    {
        let mut b = parsed.clone();
        b.security_posture.rls_enabled = false;
        tamper_cases.push(("posture.rls_enabled", b));
    }
    {
        let mut b = parsed.clone();
        b.security_posture.geo_residency_policies_count += 1;
        tamper_cases.push(("posture.geo_residency_policies_count", b));
    }
    {
        let mut b = parsed.clone();
        b.security_posture
            .active_key_versions
            .insert("eu_pii".into(), 4);
        tamper_cases.push(("posture.active_key_versions", b));
    }
    {
        let mut b = parsed.clone();
        b.controls[0].status = "partial".into();
        tamper_cases.push(("controls[0].status", b));
    }
    {
        let mut b = parsed.clone();
        b.bundle_digest = flip_first_hex_nibble(&b.bundle_digest);
        tamper_cases.push(("bundle_digest", b));
    }
    {
        let mut b = parsed.clone();
        b.signer_key_id = flip_first_hex_nibble(&b.signer_key_id);
        tamper_cases.push(("signer_key_id", b));
    }
    {
        let mut b = parsed.clone();
        b.signature.ed25519_sig[0] ^= 0x01;
        tamper_cases.push(("signature.ed25519_sig[0] bit-flip", b));
    }
    {
        let mut b = parsed.clone();
        b.signature.mldsa65_sig[0] ^= 0x01;
        tamper_cases.push(("signature.mldsa65_sig[0] bit-flip", b));
    }

    assert!(tamper_cases.len() >= 21);
    for (label, tampered) in &tamper_cases {
        assert!(
            !verify_compliance_bundle(tampered, &public_key).unwrap(),
            "tamper case '{label}' MUST be rejected!"
        );
    }

    // 5. Strict Zero-Secret Audit: bundle JSON MUST NEVER contain secret keys, seeds, or secret labels
    assert!(!bundle_json.contains(&ed_seed_hex), "Ed25519 seed leaked!");
    assert!(
        !bundle_json.contains(&mldsa_sk_prefix_hex),
        "ML-DSA-65 secret key leaked!"
    );
    let lower_json = bundle_json.to_ascii_lowercase();
    for forbidden in [
        "\"api_key\"",
        "\"password\"",
        "\"private_key\"",
        "\"secret_key\"",
        "\"mldsa65_sk\"",
        "\"ed25519_seed\"",
        "\"master_key\"",
        "\"raw_dek\"",
        "\"plaintext_key\"",
    ] {
        assert!(
            !lower_json.contains(forbidden),
            "compliance bundle JSON contains forbidden secret key label {forbidden}"
        );
    }

    // Posture secret-hygiene validator rejects malformed/untrusted metadata
    let bad_posture = SecurityPostureSnapshot {
        kms_provider_kind: "aws_kms; secret=xyz".into(),
        ..SecurityPostureSnapshot::default()
    };
    assert!(bad_posture.validate_no_secrets().is_err());

    let bad_hash = SecurityPostureSnapshot {
        audit_chain_head_hash: "not-a-valid-64-hex-hash".into(),
        ..SecurityPostureSnapshot::default()
    };
    assert!(bad_hash.validate_no_secrets().is_err());

    let mut bad_ver = SecurityPostureSnapshot::default();
    bad_ver.active_key_versions.insert("k1".into(), 0);
    assert!(bad_ver.validate_no_secrets().is_err());
}

// ============================================================================
// Test 3: Fuzz Surface 1 — SQL/ATQL Lexer, Parser, Param Binder & Trajectory DSL
// ============================================================================

#[test]
fn test_03_fuzz_surface_1_sql_atql_parser() {
    // Run on a standard 8 MiB OS thread stack so unoptimized debug builds exercise the parser's
    // full `MAX_PARSE_DEPTH = 64` guard cleanly on 160-deep nested parenthesis recursion bombs.
    std::thread::Builder::new()
        .name("fuzz-sql-parser".into())
        .stack_size(8 * 1024 * 1024)
        .spawn(|| {
            let start = Instant::now();
            let mut rng = StructureAwareMutator::new(0x1110_0001);

            let mut corpus: Vec<Vec<u8>> = [
                "SELECT trace_id, count(*), avg(duration_ns) FROM spans WHERE model = 'gpt-4o' GROUP BY trace_id ORDER BY 2 DESC LIMIT 10",
                "WITH cte AS (SELECT * FROM spans WHERE input_tokens > $1 AND user_id = $2) SELECT * FROM cte JOIN scores ON cte.trace_id = scores.trace_id",
                "CREATE TABLE metrics (ts UInt64, tenant String, val Float64) ENGINE = ReplacingMergeTree ORDER BY (tenant, ts)",
                "PROVE TRACE 'trace-abc-123' FOR TENANT 'acme'",
                "VERIFY PROOF '{\"proof_type\":\"trace_inclusion\"}'",
                "CREATE POLICY iso ON spans FOR tenant_a USING user_id = 'alice'",
                "SELECT * FROM spans WHERE TRAJECTORY MATCH 'llm -> tool(search)* -> llm'",
                "SELECT E'escaped\\'' || $$dollar $1 quote$$, /* block $2 */ -- line $3\n $1 + $2",
                "ALTER TABLE metrics ADD COLUMN extra String DEFAULT 'ok' AFTER val",
                "SHRED KEY eu_pii",
            ]
            .into_iter()
            .map(|s| s.as_bytes().to_vec())
            .collect();

            // Explicit recursion & expansion bombs in seed corpus
            let mut nested_parens = String::from("SELECT ");
            for _ in 0..160 {
                nested_parens.push('(');
            }
            nested_parens.push('1');
            for _ in 0..160 {
                nested_parens.push(')');
            }
            let depth_err = parse_query(&nested_parens)
                .expect_err("160-deep nested parens MUST be rejected by MAX_PARSE_DEPTH");
            assert!(
                depth_err.to_string().contains("depth"),
                "expected nesting depth error, got: {depth_err}"
            );
            corpus.push(nested_parens.into_bytes());
            corpus.push(format!("SELECT {}", "$1,".repeat(200)).into_bytes());

            let params = [
                "42".to_string(),
                "'o''reilly'".to_string(),
                "NULL".to_string(),
                "NaN".to_string(),
            ];

            for _ in 0..INPUTS_PER_SURFACE {
                let input = rng.mutate_from_corpus(&corpus, 1024);
                if let Ok(s) = std::str::from_utf8(&input) {
                    let _ = tokenize_query(s);
                    let _ = parse_query(s);
                    let _ = TrajectoryPattern::parse(s);
                    if let Ok(bound) = bind_prepared_params(s, &params) {
                        let _ = parse_query(&bound);
                    }
                }
                let lossy = String::from_utf8_lossy(&input);
                let _ = tokenize_query(&lossy);
                let _ = parse_query(&lossy);
            }

            eprintln!(
                "[FUZZ 1/8 SQL/ATQL] {INPUTS_PER_SURFACE} adversarial inputs passed (0 panics) in {:?}",
                start.elapsed()
            );
        })
        .expect("spawn sql fuzz thread")
        .join()
        .expect("sql fuzz thread panicked");
}

// ============================================================================
// Test 4: Fuzz Surface 2 — ClickHouse Native TCP (:9000) Frame Decoders
// ============================================================================

#[test]
fn test_04_fuzz_surface_2_clickhouse_tcp() {
    let start = Instant::now();
    let mut rng = StructureAwareMutator::new(0x1110_0002);

    // Build realistic valid seeds: ClickHouse LZ4 frame, Client::Data block, ChType specs, timestamps
    let valid_lz4 = encode_clickhouse_lz4_frame(b"ClickHouse Native TCP valid block payload 1234567890");
    let mut valid_block = Vec::new();
    let _ = write_ch_string(&mut valid_block, ""); // temp table
    let _ = write_varint(&mut valid_block, 0); // BlockInfo end
    let _ = write_varint(&mut valid_block, 1); // num_columns = 1
    let _ = write_varint(&mut valid_block, 2); // num_rows = 2
    let _ = write_ch_string(&mut valid_block, "id");
    let _ = write_ch_string(&mut valid_block, "UInt64");
    valid_block.extend_from_slice(&1u64.to_le_bytes());
    valid_block.extend_from_slice(&2u64.to_le_bytes());

    let corpus: Vec<Vec<u8>> = vec![
        valid_lz4.clone(),
        valid_block,
        b"Nullable(Array(Tuple(String, Map(LowCardinality(String), Decimal(18, 4)))))".to_vec(),
        format!("{}UInt64{}", "Array(".repeat(40), ")".repeat(40)).into_bytes(),
        b"FixedString(99999999)".to_vec(),
        b"2026-12-07T14:30:00.123456789Z".to_vec(),
        b"SELECT {id:UInt64}, {name:String} FROM spans".to_vec(),
        vec![0xFF; 32],
    ];

    let mut params = BTreeMap::new();
    params.insert("id".to_string(), "42".to_string());
    params.insert("name".to_string(), "alice'bob".to_string());

    for i in 0..INPUTS_PER_SURFACE {
        let input = rng.mutate_from_corpus(&corpus, 1024);
        let _ = clickhouse_cityhash128(&input);
        let _ = decode_clickhouse_lz4_frame(&input, MAX_FUZZ_DECODE_BYTES);
        let _ = decode_raw_client_block_for_fuzz(
            &input,
            SERVER_TCP_PROTOCOL_VERSION,
            i % 2 == 0,
            MAX_FUZZ_DECODE_BYTES,
        );
        let mut c1 = Cursor::new(input.as_slice());
        let _ = read_varint(&mut c1);
        let mut c2 = Cursor::new(input.as_slice());
        let _ = read_ch_bytes(&mut c2, 4096);
        let mut c3 = Cursor::new(input.as_slice());
        let _ = read_ch_string(&mut c3, 4096);
        if let Ok(s) = std::str::from_utf8(&input) {
            let _ = ChType::parse(s);
            let _ = parse_iso8601_timestamp_ns(s);
            let _ = substitute_clickhouse_params(s, &params);
        }
    }

    eprintln!(
        "[FUZZ 2/8 ClickHouse TCP] {INPUTS_PER_SURFACE} adversarial inputs passed (0 panics) in {:?}",
        start.elapsed()
    );
}

// ============================================================================
// Test 5: Fuzz Surface 3 — Live PostgreSQL PGwire (:5432) Message Parser
// ============================================================================

fn pg_connect_v3(addr: &str) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect pgwire");
    s.set_nodelay(true).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
    s.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
    let payload = b"\x00\x03\x00\x00user\0trajectdb\0database\0trajectdb\0\0";
    let len = (payload.len() + 4) as u32;
    s.write_all(&len.to_be_bytes()).unwrap();
    s.write_all(payload).unwrap();
    s.flush().unwrap();
    assert!(pg_drain_ready(&mut s), "startup must reach ReadyForQuery");
    s
}

fn pg_drain_ready(stream: &mut TcpStream) -> bool {
    let mut hdr = [0u8; 5];
    for _ in 0..128 {
        if stream.read_exact(&mut hdr).is_err() {
            return false;
        }
        let tag = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if !(4..=4 * 1024 * 1024).contains(&len) {
            return false;
        }
        if len > 4 {
            let mut body = vec![0u8; len - 4];
            if stream.read_exact(&mut body).is_err() {
                return false;
            }
        }
        if tag == b'Z' {
            return true;
        }
    }
    false
}

/// Strictly verify a PGwire query response: fail on any ErrorResponse ('E') before
/// ReadyForQuery ('Z') and require a DataRow ('D') whose first column matches `expected`.
fn pg_drain_expect_single_row_value(stream: &mut TcpStream, expected: &str) -> Result<(), String> {
    let mut hdr = [0u8; 5];
    let mut saw_expected_row = false;
    for _ in 0..128 {
        stream
            .read_exact(&mut hdr)
            .map_err(|e| format!("read frame header failed: {e}"))?;
        let tag = hdr[0];
        let len = u32::from_be_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if !(4..=4 * 1024 * 1024).contains(&len) {
            return Err(format!("invalid frame length {len} for tag {:?}", tag as char));
        }
        let mut body = vec![0u8; len - 4];
        if !body.is_empty() {
            stream
                .read_exact(&mut body)
                .map_err(|e| format!("read frame body failed: {e}"))?;
        }
        match tag {
            b'E' => {
                return Err(format!(
                    "unexpected ErrorResponse ('E') before ReadyForQuery: {:?}",
                    String::from_utf8_lossy(&body)
                ));
            }
            b'D' => {
                // DataRow: int16 num_cols, then for each col: int32 len + bytes
                if body.len() >= 6 {
                    let ncols = i16::from_be_bytes([body[0], body[1]]);
                    let col_len = i32::from_be_bytes([body[2], body[3], body[4], body[5]]);
                    if ncols >= 1 && col_len >= 0 && body.len() >= 6 + (col_len as usize) {
                        let val = String::from_utf8_lossy(&body[6..6 + (col_len as usize)]);
                        if val == expected {
                            saw_expected_row = true;
                        }
                    }
                }
            }
            b'Z' => {
                if !saw_expected_row {
                    return Err(format!(
                        "received ReadyForQuery ('Z') without expected DataRow value {expected:?}"
                    ));
                }
                return Ok(());
            }
            _ => {}
        }
    }
    Err("exceeded 128 PGwire frames without ReadyForQuery ('Z')".into())
}

#[test]
fn test_05_fuzz_surface_3_pgwire() {
    let start = Instant::now();
    let tmp = TempDirGuard::new("pgwire_fuzz");
    let db = TrajectDb::open(DbConfig::new(&tmp.path)).expect("open db");
    let mut cfg = PgWireConfig::new("127.0.0.1:0");
    cfg.idle_timeout = Duration::from_secs(5);
    let handle = spawn_pgwire_server_with_config(db, cfg).expect("spawn pgwire");
    let addr = handle.addr.clone();

    let mut rng = StructureAwareMutator::new(0x1110_0003);

    // Valid PGwire frontend bodies (Q, P, B, D, E, C, SCRAM strings)
    let mut valid_parse = Vec::new();
    valid_parse.extend_from_slice(b"s1\0SELECT $1 + $2\0");
    valid_parse.extend_from_slice(&2u16.to_be_bytes());
    valid_parse.extend_from_slice(&23u32.to_be_bytes());
    valid_parse.extend_from_slice(&23u32.to_be_bytes());

    let mut valid_bind = Vec::new();
    valid_bind.extend_from_slice(b"p1\0s1\0");
    valid_bind.extend_from_slice(&0u16.to_be_bytes()); // param formats
    valid_bind.extend_from_slice(&2u16.to_be_bytes()); // 2 params
    valid_bind.extend_from_slice(&1i32.to_be_bytes());
    valid_bind.push(b'7');
    valid_bind.extend_from_slice(&(-1i32).to_be_bytes()); // NULL
    valid_bind.extend_from_slice(&0u16.to_be_bytes()); // result formats

    let scram_seed = ScramVerifier::from_password_with_salt("secret-pw", b"0123456789abcdef", 16)
        .encode_pg_format()
        .into_bytes();

    let corpus: Vec<Vec<u8>> = vec![
        b"SELECT 1\0".to_vec(),
        b"SELECT current_database(), version();\0".to_vec(),
        valid_parse,
        valid_bind,
        b"Sp1\0".to_vec(),
        b"p1\0\x00\x00\x00\x0A".to_vec(),
        b"Pp1\0".to_vec(),
        scram_seed,
    ];

    // Part A: 1,920 mutated PGwire frames streamed over persistent authenticated TCP session(s)
    let framed_iters = INPUTS_PER_SURFACE - 80;
    let mut conn = pg_connect_v3(&addr);
    let tags = *b"QPBDECHS?";
    for i in 0..framed_iters {
        let body = rng.mutate_from_corpus(&corpus, 512);
        // Also fuzz SCRAM verifier & SQL parameter binder in-process
        if let Ok(s) = std::str::from_utf8(&body) {
            if let Some(v) = ScramVerifier::parse_pg_format(s) {
                let _ = v.verify_client_proof("n=u,r=1", &body[..body.len().min(32)]);
            }
            let _ = bind_prepared_params(s, &["1".into(), "'x'".into()]);
        }

        let tag = tags[i % tags.len()];
        let msg_len = (body.len() + 4) as u32;
        let mut wire = Vec::with_capacity(5 + body.len() + 5);
        wire.push(tag);
        wire.extend_from_slice(&msg_len.to_be_bytes());
        wire.extend_from_slice(&body);
        if tag != b'Q' && tag != b'S' {
            wire.push(b'S');
            wire.extend_from_slice(&4u32.to_be_bytes());
        }
        if conn.write_all(&wire).is_err() || conn.flush().is_err() || !pg_drain_ready(&mut conn) {
            conn = pg_connect_v3(&addr);
        }
    }
    drop(conn);
    let part_a_deadline = Instant::now() + Duration::from_millis(500);
    while handle.active_connections() > 0 && Instant::now() < part_a_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        handle.session_panics(),
        0,
        "PGwire server caught {} session panic(s) during Part A framed fuzzing",
        handle.session_panics()
    );

    // Part B: 80 fresh TCP connections injecting malformed Startup / SSLRequest / CancelRequest packets
    let startup_corpus: Vec<Vec<u8>> = vec![
        b"\x00\x00\x00\x08\x04\xd2\x16\x2f".to_vec(), // SSLRequest
        b"\x00\x00\x00\x10\x04\xd2\x16\x2e\x00\x00\x00\x01\x00\x00\x00\x02".to_vec(), // CancelRequest
        b"\x00\x00\x00\x18\x00\x03\x00\x00user\0admin\0\0\0\0\0".to_vec(),
        b"\xFF\xFF\xFF\xFF\x00\x03\x00\x00".to_vec(), // huge startup len
        b"\x00\x00\x00\x02".to_vec(),                 // too-short startup len
    ];
    for _ in 0..80 {
        let pkt = rng.mutate_from_corpus(&startup_corpus, 256);
        if let Ok(mut s) = TcpStream::connect(&addr) {
            let _ = s.set_read_timeout(Some(Duration::from_millis(50)));
            let _ = s.set_write_timeout(Some(Duration::from_millis(50)));
            let _ = s.write_all(&pkt);
            let _ = s.flush();
            let _ = s.shutdown(std::net::Shutdown::Write);
            let mut resp = [0u8; 64];
            let _ = s.read(&mut resp);
        }
    }

    let part_b_deadline = Instant::now() + Duration::from_millis(500);
    while handle.active_connections() > 0 && Instant::now() < part_b_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        handle.session_panics(),
        0,
        "PGwire server caught {} session panic(s) during Part B startup fuzzing",
        handle.session_panics()
    );

    // Health check: server MUST still serve a clean `SELECT 1` (DataRow "1", no ErrorResponse)
    // and release all connection slots!
    let mut probe = pg_connect_v3(&addr);
    let q = b"SELECT 1\0";
    probe.write_all(b"Q").unwrap();
    probe.write_all(&((q.len() + 4) as u32).to_be_bytes()).unwrap();
    probe.write_all(q).unwrap();
    probe.flush().unwrap();
    pg_drain_expect_single_row_value(&mut probe, "1")
        .expect("PGwire SELECT 1 health probe failed after 2,000 fuzz inputs");
    // Graceful Terminate ('X')
    probe.write_all(&[b'X', 0, 0, 0, 4]).unwrap();
    let _ = probe.flush();
    drop(probe);

    let final_deadline = Instant::now() + Duration::from_millis(500);
    while handle.active_connections() > 0 && Instant::now() < final_deadline {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(
        handle.session_panics(),
        0,
        "PGwire server caught {} session panic(s) overall",
        handle.session_panics()
    );
    handle.stop();
    eprintln!(
        "[FUZZ 3/8 PGwire :5432] {INPUTS_PER_SURFACE} adversarial inputs passed (0 panics) in {:?}",
        start.elapsed()
    );
}

// ============================================================================
// Test 6: Fuzz Surface 4 — `.tseg` / `.ctseg` Footers, BP128, FSST, ALP, PGM, FST
// ============================================================================

#[test]
fn test_06_fuzz_surface_4_tseg_ctseg_codecs() {
    let start = Instant::now();
    let tmp = TempDirGuard::new("tseg_ctseg_fuzz");

    // Generate REAL valid seeds for `.tseg`, `.ctseg`, ALP, FSST, BP128, PGM, DeletionVector, FOR postings
    let db_dir = tmp.path.join("seed_db");
    let db = TrajectDb::open(DbConfig::new(&db_dir)).expect("open seed db");
    let tid = TraceId::new_random();
    for i in 0..8u32 {
        db.ingest_span(Span {
            trace_id: tid,
            span_id: SpanId::new_random(),
            kind: SpanKind::Llm,
            model: "gpt-4o".into(),
            input_tokens: 100 + i as u64,
            output_tokens: 40 + i as u64,
            output_text: format!("reasoning step {i} with trajectory context"),
            ..Span::default()
        })
        .unwrap();
    }
    db.flush().unwrap();
    drop(db);

    let tseg_seed = std::fs::read(db_dir.join("segments/seg_00000001.tseg")).expect("read .tseg");
    let tidx_seed = std::fs::read(db_dir.join("segments/seg_00000001.tidx")).unwrap_or_default();

    // Real `.ctseg` seed on disk
    let ct_seed_dir = tmp.path.join("ct_seed");
    let ct_store = CustomTableStore::open(&ct_seed_dir).expect("open ct store");
    let schema = CustomTableSchema::new(
        "fuzz_metrics",
        vec![
            CustomColDef::new("ts", CustomColType::UInt64),
            CustomColDef::new("val", CustomColType::Float64),
            CustomColDef::new("tag", CustomColType::String),
        ],
        CustomTableEngine::MergeTree,
        vec!["ts".into()],
    );
    ct_store.create_table(schema, true).unwrap();
    let jsonl = (0..16)
        .map(|i| format!("{{\"ts\":{},\"val\":{:.3},\"tag\":\"agent_{i}\"}}", 1000 + i, i as f64 * 1.25))
        .collect::<Vec<_>>()
        .join("\n");
    let _ = ct_store.insert_json_each_row_columnar("fuzz_metrics", jsonl.as_bytes());
    drop(ct_store);

    let mut ctseg_seed = Vec::new();
    let ct_table_dir = ct_seed_dir.join("custom_tables/fuzz_metrics");
    if let Ok(entries) = std::fs::read_dir(&ct_table_dir) {
        for e in entries.flatten() {
            if e.path().extension().and_then(|s| s.to_str()) == Some("ctseg") {
                ctseg_seed = std::fs::read(e.path()).unwrap_or_default();
                break;
            }
        }
    }

    let i64_seed = encode_i64_column(&[-100, -1, 0, 1, 42, 999_999, i64::MAX / 2]);
    let u64_seed = encode_u64_column(&[0, 1, 2, 10, 10, 10, 5000, 5001]);
    let alp_f64_seed = encode_f64_column(&[1.25, 2.50, 3.75, 4.00, 5.125, 6.875, 7.50, 8.25]);
    let str_seed = encode_string_column(&[
        "trajectdb/agent/step-01".into(),
        "trajectdb/agent/step-02".into(),
        "trajectdb/agent/step-03".into(),
        "trajectdb/tool/web_search".into(),
    ]);
    let fsst_seed = encode_fsst_string_block(&[
        b"https://api.trajectdb.io/v1/spans",
        b"https://api.trajectdb.io/v1/scores",
        b"https://api.trajectdb.io/v1/compliance",
    ]);
    let bp_seed = bitpack_u64(&[1, 3, 7, 15, 31, 63, 127, 255], 8);
    let pgm_seed = PgmIndex::build(&(0..64i64).map(|x| x * 10).collect::<Vec<_>>(), 4).to_bytes();
    let dv_seed = DeletionVector::from_rows(1, &[0, 3, 7, 1024, 65_537]).encode();
    let mut for_seed = Vec::new();
    encode_for_postings(&[1, 5, 9, 10, 11, 200, 500], &mut for_seed);
    let adaptive_seed =
        compress_adaptive(b"repeated telemetry payload repeated telemetry payload", CompressionProfile::Balanced);

    let mut corpus = vec![
        tseg_seed,
        i64_seed,
        u64_seed,
        alp_f64_seed,
        str_seed,
        fsst_seed,
        bp_seed,
        pgm_seed,
        dv_seed,
        for_seed,
        adaptive_seed,
    ];
    if !tidx_seed.is_empty() {
        corpus.push(tidx_seed);
    }
    if !ctseg_seed.is_empty() {
        corpus.push(ctseg_seed.clone());
    }

    let mut rng = StructureAwareMutator::new(0x1110_0004);
    for _ in 0..INPUTS_PER_SURFACE {
        let input = rng.mutate_from_corpus(&corpus, 2048);

        // In-memory `.tseg` footer + zonemap open via InMemoryObjectStore
        let store = Arc::new(InMemoryObjectStore::new());
        store.put("mut.tseg", &input).unwrap();
        let _ = ColumnarSegment::open_remote(
            PathBuf::from("/nonexistent/mut.tseg"),
            "mut.tseg".into(),
            input.len() as u64,
            store,
            None,
        );

        let _ = SegmentZoneMap::decode(&input);
        let _ = SegmentFstIndex::from_bytes(input.clone());
        let _ = DeletionVector::decode(&input);
        let _ = PgmIndex::from_bytes(&input);

        let _ = decode_i64_column(&input);
        let _ = decode_i64_column_as_u8(&input);
        let _ = decode_u64_column(&input);
        let _ = decode_u64_column_rle(&input);
        let _ = decode_f64_column(&input);
        let _ = decode_f64_column_compressed(&input);
        let _ = decode_string_column(&input);
        let _ = decode_string_column_dict(&input);

        let mut fpos = 0usize;
        if let Ok(tbl) = FsstTable::deserialize(&input, &mut fpos) {
            let _ = tbl.decompress_str(&input[fpos..], MAX_FUZZ_DECODE_BYTES);
        }
        if let Ok(blk) = FsstBlock::parse(&input) {
            let _ = blk.decode_all(MAX_FUZZ_DECODE_BYTES);
        }
        let _ = decode_fsst_string_block(&input, MAX_FUZZ_DECODE_BYTES);

        let mut vp = 0usize;
        let _ = decode_u64(&input, &mut vp);
        let mut ip = 0usize;
        let _ = decode_i64(&input, &mut ip);
        if input.len() >= 2 {
            let bw64 = input[0] % 65;
            let bw32 = input[0] % 33;
            let count = (input[1] as usize).min(256);
            let payload = &input[2..];
            let _ = bitunpack_u64_fast(payload, bw64, count);
            let _ = bitunpack_u32_fast(payload, bw32, count);
            let orig_len = ((input[0] as usize) | ((input[1] as usize) << 4)).min(4096);
            let _ = rle_decode(payload, orig_len);
            let _ = rans_decode(payload, orig_len);
            let _ = lz_rans_decode(payload, orig_len);
            let _ = delta_rans_decode(payload, orig_len);
        }
        let _ = decompress_adaptive(&input, MAX_FUZZ_DECODE_BYTES);
        let _ = lz4_decompress_bounded(&input, MAX_FUZZ_DECODE_BYTES);
        let _ = zstd_decompress_bounded(&input, MAX_FUZZ_DECODE_BYTES);
        let _ = decode_for_postings(&input, 4096);
    }

    // Also fuzz real on-disk `.ctseg` files opened & verified by CustomTableStore
    if !ctseg_seed.is_empty() {
        let ct_mut_corpus = vec![ctseg_seed];
        let ct_fuzz_dir = tmp.path.join("ct_fuzz_work");
        let _ = std::fs::create_dir_all(ct_fuzz_dir.join("custom_tables/fuzz_metrics"));
        // Copy schema snapshot into fuzz working directory
        if let Ok(entries) = std::fs::read_dir(ct_seed_dir.join("custom_tables")) {
            for e in entries.flatten() {
                if e.path().is_file() {
                    let _ = std::fs::copy(
                        e.path(),
                        ct_fuzz_dir.join("custom_tables").join(e.file_name()),
                    );
                }
            }
        }
        let ctseg_target = ct_fuzz_dir.join("custom_tables/fuzz_metrics/seg_00000001.ctseg");
        for _ in 0..48 {
            let mutated_ctseg = rng.mutate_from_corpus(&ct_mut_corpus, 4096);
            let _ = std::fs::write(&ctseg_target, &mutated_ctseg);
            if let Ok(store) = CustomTableStore::open(&ct_fuzz_dir) {
                let _ = store.check_table("fuzz_metrics");
            }
        }
    }

    eprintln!(
        "[FUZZ 4/8 .tseg/.ctseg/Codecs] {INPUTS_PER_SURFACE}+48 adversarial inputs passed (0 panics) in {:?}",
        start.elapsed()
    );
}

// ============================================================================
// Test 7: Fuzz Surface 5 — OASIS KMIP 2.1 Binary TTLV Decoder
// ============================================================================

#[test]
fn test_07_fuzz_surface_5_kmip_ttlv() {
    let start = Instant::now();
    let mut rng = StructureAwareMutator::new(0x1110_0005);

    // Build realistic valid OASIS KMIP 2.1 Encrypt Request + Response TTLV seeds
    let encrypt_req = KmipTtlvItem::structure(
        KMIP_TAG_REQUEST_MESSAGE,
        vec![
            KmipTtlvItem::structure(
                KMIP_TAG_REQUEST_HEADER,
                vec![
                    KmipTtlvItem::structure(
                        KMIP_TAG_PROTOCOL_VERSION,
                        vec![
                            KmipTtlvItem {
                                tag: KMIP_TAG_PROTOCOL_VERSION_MAJOR,
                                value: KmipTtlvValue::Integer(2),
                            },
                            KmipTtlvItem {
                                tag: KMIP_TAG_PROTOCOL_VERSION_MINOR,
                                value: KmipTtlvValue::Integer(1),
                            },
                        ],
                    ),
                    KmipTtlvItem {
                        tag: KMIP_TAG_BATCH_COUNT,
                        value: KmipTtlvValue::Integer(1),
                    },
                ],
            ),
            KmipTtlvItem::structure(
                KMIP_TAG_BATCH_ITEM,
                vec![
                    KmipTtlvItem {
                        tag: KMIP_TAG_OPERATION,
                        value: KmipTtlvValue::Enumeration(KMIP_OP_ENCRYPT),
                    },
                    KmipTtlvItem::structure(
                        KMIP_TAG_REQUEST_PAYLOAD,
                        vec![
                            KmipTtlvItem {
                                tag: KMIP_TAG_UNIQUE_IDENTIFIER,
                                value: KmipTtlvValue::TextString("hsm-kek-01".into()),
                            },
                            KmipTtlvItem::structure(
                                KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS,
                                vec![
                                    KmipTtlvItem {
                                        tag: KMIP_TAG_BLOCK_CIPHER_MODE,
                                        value: KmipTtlvValue::Enumeration(KMIP_MODE_GCM),
                                    },
                                    KmipTtlvItem {
                                        tag: KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
                                        value: KmipTtlvValue::Enumeration(KMIP_ALG_AES),
                                    },
                                ],
                            ),
                            KmipTtlvItem {
                                tag: KMIP_TAG_DATA,
                                value: KmipTtlvValue::ByteString(vec![0xAA; 32]),
                            },
                        ],
                    ),
                ],
            ),
        ],
    )
    .encode()
    .expect("encode valid KMIP request");

    let resp_item = KmipTtlvItem::structure(
        KMIP_TAG_BATCH_ITEM,
        vec![
            KmipTtlvItem {
                tag: KMIP_TAG_RESULT_STATUS,
                value: KmipTtlvValue::Enumeration(KMIP_RESULT_SUCCESS),
            },
            KmipTtlvItem::structure(
                KMIP_TAG_RESPONSE_PAYLOAD,
                vec![
                    KmipTtlvItem {
                        tag: KMIP_TAG_DATA,
                        value: KmipTtlvValue::ByteString(vec![0x55; 48]),
                    },
                    KmipTtlvItem {
                        tag: 0x420092,
                        value: KmipTtlvValue::DateTime(1_770_000_000),
                    },
                    KmipTtlvItem {
                        tag: 0x420010,
                        value: KmipTtlvValue::Boolean(true),
                    },
                    KmipTtlvItem {
                        tag: 0x420011,
                        value: KmipTtlvValue::BigInteger(vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08]),
                    },
                ],
            ),
        ],
    )
    .encode()
    .expect("encode valid KMIP response");

    // Deep nested structure recursion bomb (depth 40 > MAX_TTLV_DEPTH)
    let mut deep_bomb = Vec::new();
    for depth in 0..40u32 {
        let remaining = (39 - depth) * 8;
        deep_bomb.extend_from_slice(&[0x42, 0x00, 0x78, 0x01]); // tag + Structure type 0x01
        deep_bomb.extend_from_slice(&remaining.to_be_bytes());
    }

    let corpus = vec![encrypt_req, resp_item, deep_bomb];
    for _ in 0..INPUTS_PER_SURFACE {
        let input = rng.mutate_from_corpus(&corpus, 1024);
        if let Ok(item) = KmipTtlvItem::decode(&input) {
            let _ = item.as_structure();
            let _ = item.find_child(KMIP_TAG_BATCH_ITEM);
            if let Ok(reencoded) = item.encode() {
                let _ = KmipTtlvItem::decode(&reencoded);
            }
        }
    }

    eprintln!(
        "[FUZZ 5/8 KMIP 2.1 TTLV] {INPUTS_PER_SURFACE} adversarial inputs passed (0 panics) in {:?}",
        start.elapsed()
    );
}

// ============================================================================
// Test 8: Fuzz Surface 6 — H.264 / H.265 / AV1 Video GOP & fMP4 Box Validator
// ============================================================================

#[test]
fn test_08_fuzz_surface_6_video_gop_fmp4() {
    let start = Instant::now();
    let mut rng = StructureAwareMutator::new(0x1110_0006);

    // Real canonical libx264 1920x1080 SPS + PPS + IDR Annex-B stream
    let x264_sps: &[u8] = &[
        0x67, 0x64, 0x00, 0x28, 0xAC, 0xD9, 0x40, 0x78, 0x02, 0x27, 0xE5, 0xC0, 0x44, 0x00, 0x00,
        0x03, 0x00, 0x04, 0x00, 0x00, 0x03, 0x00, 0xF0, 0x3C, 0x60, 0xC6, 0x58,
    ];
    let pps: &[u8] = &[0x68, 0xEB, 0xE3, 0xCB, 0x22, 0xC0];
    let idr: &[u8] = &[0x65, 0x88, 0x84, 0x21, 0xA0, 0x01, 0x02, 0x03, 0x04];

    let mut annex_b_frame = Vec::new();
    annex_b_frame.extend_from_slice(&[0, 0, 0, 1]);
    annex_b_frame.extend_from_slice(x264_sps);
    annex_b_frame.extend_from_slice(&[0, 0, 0, 1]);
    annex_b_frame.extend_from_slice(pps);
    annex_b_frame.extend_from_slice(&[0, 0, 0, 1]);
    annex_b_frame.extend_from_slice(idr);

    let mut meta = VideoTrackMetadata::new(1, "front_cam", VideoCodec::H264);
    meta.ingest_parameter_sets(&annex_b_frame).unwrap();
    let mut gop_idx = VideoGopIndex::new(meta.clone());
    gop_idx
        .append_frame(1_000_000_000, 1_000_000_000, 33_333_333, 0, &annex_b_frame)
        .unwrap();
    let gop_bin = gop_idx.encode_bin().unwrap();
    let fmp4_seed =
        mux_frames_to_fmp4(&gop_idx.metadata, &annex_b_frame, &gop_idx.gops[0].frames).unwrap();
    assert!(parse_and_validate_mp4_boxes(&fmp4_seed).is_ok());

    // Valid AV1 OBU header + sequence header + frame bytes
    let av1_seed = vec![0x0A, 0x04, 0x00, 0x00, 0x00, 0x00, 0x32, 0x02, 0x10, 0x00];
    // H.265 VPS/SPS/IDR NAL prefix
    let h265_seed = vec![
        0x00, 0x00, 0x00, 0x01, 0x40, 0x01, 0x0C, 0x01, 0xFF, 0xFF, 0x00, 0x00, 0x00, 0x01, 0x42,
        0x01, 0x01, 0x01, 0x60, 0x00, 0x00, 0x03, 0x00, 0x90, 0x00, 0x00, 0x03, 0x00, 0x00, 0x03,
    ];
    // Nested/64-bit-overflow MP4 box bomb
    let mp4_bomb = vec![
        0x00, 0x00, 0x00, 0x01, b'm', b'o', b'o', b'v', 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
        0xFF,
    ];

    let corpus = vec![
        annex_b_frame,
        x264_sps.to_vec(),
        fmp4_seed,
        gop_bin,
        av1_seed,
        h265_seed,
        mp4_bomb,
    ];

    for _ in 0..INPUTS_PER_SURFACE {
        let input = rng.mutate_from_corpus(&corpus, 2048);
        let _ = unescape_rbsp(&input);
        for nal in parse_annex_b_nals(&input).iter().take(8) {
            let _ = parse_h264_sps(nal.payload);
            let _ = parse_h265_nal_header(nal.payload);
            let _ = parse_h265_sps(nal.payload);
        }
        let _ = parse_avcc_nals(&input, 4);
        let _ = parse_avcc_nals(&input, 2);
        let _ = parse_h264_sps(&input);
        let _ = parse_h265_nal_header(&input);
        let _ = parse_h265_sps(&input);

        let _ = read_av1_leb128(&input);
        if let Ok(obus) = parse_av1_obus(&input) {
            for obu in obus.iter().take(8) {
                let _ = parse_av1_sequence_header(obu.payload);
                let _ = is_av1_frame_keyframe(obu.payload, false);
            }
        }
        let _ = parse_av1_sequence_header(&input);
        let _ = is_av1_frame_keyframe(&input, true);

        let _ = parse_and_validate_mp4_boxes(&input);
        let _ = VideoGopIndex::decode_bin(&input);
        let _ = MultiCamRigIndex::decode_bin(&input);

        let mut tm = VideoTrackMetadata::new(1, "fuzz", VideoCodec::H264);
        let _ = tm.ingest_parameter_sets(&input);
        let _ = convert_frame_to_isobmff_sample(VideoCodec::H264, &input);
    }

    eprintln!(
        "[FUZZ 6/8 Video GOP / fMP4] {INPUTS_PER_SURFACE} adversarial inputs passed (0 panics) in {:?}",
        start.elapsed()
    );
}

// ============================================================================
// Test 9: Fuzz Surface 7 — Intel TDX DCAP Quote v4 & AMD SEV-SNP Report v2
// ============================================================================

#[test]
fn test_09_fuzz_surface_7_tee_attestation() {
    let start = Instant::now();
    let mut rng = StructureAwareMutator::new(0x1110_0007);

    let cluster_pk = b"trajectdb-tee-fuzz-cluster-pk";
    let nonce = b"nonce-1234567890";
    let binding = compute_tee_report_data_binding(cluster_pk, nonce);
    let mut reportdata = [0u8; 64];
    reportdata[..32].copy_from_slice(&binding);

    // Valid Intel TDX DCAP Quote v4 seed
    let tdx_priv = [0x42u8; 32];
    let pck_priv = [0x63u8; 32];
    let pck_pub = ecdsa_p256_public_key(&pck_priv).unwrap();
    let mut tdx = TdxQuoteV4 {
        header: TdxQuoteHeader {
            version: 4,
            att_key_type: 2,
            tee_type: 0x0000_0081,
            qe_svn: 0,
            pce_svn: 0,
            qe_vendor_id: [
                0x93, 0x9A, 0x72, 0x33, 0xF7, 0x9C, 0x4C, 0xA9, 0x94, 0x0A, 0x0D, 0xB3, 0x95, 0x7F,
                0x06, 0x07,
            ],
            user_data: [0u8; 20],
        },
        report_body: TdxReportBody {
            tee_tcb_svn: [3u8; 16],
            mrseam: [0x11u8; 48],
            mrsignerseam: [0u8; 48],
            seamattributes: 0,
            tdattributes: 0,
            xfam: 0xE7,
            mrtd: [0xDEu8; 48],
            mrconfigid: [0u8; 48],
            mrowner: [0u8; 48],
            mrownerconfig: [0u8; 48],
            rtmr0: [0xA0u8; 48],
            rtmr1: [0xA1u8; 48],
            rtmr2: [0xA2u8; 48],
            rtmr3: [0xA3u8; 48],
            reportdata,
        },
        sig_data: TdxQuoteSignatureData {
            ecdsa_signature: [0u8; 64],
            ecdsa_attestation_key: ecdsa_p256_public_key(&tdx_priv).unwrap(),
            qe_cert_data_type: 6,
            qe_cert_data: Vec::new(),
        },
        signed_body_sha256: [0u8; 32],
    };
    tdx.sign_with_p256_and_pck_key(&tdx_priv, &pck_priv, b"AUTH", b"CERT")
        .unwrap();
    let tdx_bytes = tdx.encode();

    // Valid AMD SEV-SNP Report v2 seed
    let sev_priv = [0x37u8; 48];
    let mut sev = SevSnpReportV2 {
        version: 2,
        guest_svn: 3,
        policy: 0,
        family_id: [0x22u8; 16],
        image_id: [0x33u8; 16],
        vmpl: 0,
        signature_algo: 1,
        current_tcb: 0x0300_0000_0000_0801,
        platform_info: 0x03,
        author_key_en: 0,
        report_data: reportdata,
        measurement: [0xABu8; 48],
        host_data: [0x44u8; 32],
        id_key_digest: [0x55u8; 48],
        author_key_digest: [0u8; 48],
        report_id: [0x66u8; 32],
        report_id_ma: [0xFFu8; 32],
        reported_tcb: 0x0300_0000_0000_0801,
        chip_id: [0x77u8; 64],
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
    sev.sign_with_p384_key(&sev_priv).unwrap();
    let sev_bytes = sev.encode().to_vec();

    let bundle_json = TeeAttestationBundle::new(
        TeePlatform::IntelTdx,
        tdx_bytes.clone(),
        cluster_pk.to_vec(),
        nonce.to_vec(),
    )
    .to_json_string()
    .into_bytes();

    let corpus = vec![tdx_bytes, sev_bytes, bundle_json];
    let strict_policy = TeeMeasurementPolicy::strict();

    for _ in 0..INPUTS_PER_SURFACE {
        let input = rng.mutate_from_corpus(&corpus, 2048);
        if let Ok(q) = TdxQuoteV4::parse(&input) {
            let _ = q.is_debug_enabled();
            let _ = q.verify_qe_report_chain(&pck_pub);
            let _ = q.encode();
        }
        if let Ok(r) = SevSnpReportV2::parse(&input) {
            let _ = r.is_debug_enabled();
            let _ = r.is_smt_allowed();
            let _ = r.encode();
        }
        if let Ok(s) = std::str::from_utf8(&input)
            && let Ok(bundle) = TeeAttestationBundle::from_json_str(s)
        {
            let _ = verify_tee_attestation(
                &bundle,
                &strict_policy,
                &bundle.cluster_attestation_pubkey,
                &bundle.nonce,
            );
        }
    }

    eprintln!(
        "[FUZZ 7/8 TEE TDX/SEV-SNP] {INPUTS_PER_SURFACE} adversarial inputs passed (0 panics) in {:?}",
        start.elapsed()
    );
}

// ============================================================================
// Test 10: Fuzz Surface 8 — PQ Keys/Sigs, PROVE Proofs, Compliance Bundles & TAE3
// ============================================================================

#[test]
fn test_10_fuzz_surface_8_pq_proofs_wire() {
    let start = Instant::now();
    let mut rng = StructureAwareMutator::new(0x1110_0008);

    let master_key = [0x42u8; 32];
    let pq_aead_kp = PqHybridKeyPair::from_master_key(&master_key);
    let mlkem_kp = MlKem768KeyPair::from_seed(&[0x11u8; 32], &[0x22u8; 32]);
    let (_ss, mlkem_ct) = mlkem_kp.encapsulate_internal_fast(&[0x33u8; 32]);
    let mldsa_kp = MlDsa65KeyPair::from_seed(&[0x44u8; 32]);
    let mldsa_sig = mldsa_kp.sign_deterministic(b"seed-msg", b"").unwrap();
    let ed_sk = Ed25519SigningKey::from_bytes([0x55u8; 32]);
    let ed_sig = ed_sk.sign(b"seed-msg");
    let x_sk = X25519SecretKey::from_bytes([0x66u8; 32]);
    let x_pk = x_sk.public_key();
    let hybrid_sk = HybridPqSigningKey::from_master_seed(&[0x77u8; 32]);
    let hybrid_vk = hybrid_sk.verifying_key().clone();

    // Valid PROVE Inclusion & Erasure proofs + Compliance Bundle JSON + TAE3 Suites 1..6 seeds
    let tree = TraceMerkleTree::build(&[TraceLeafEntry {
        trace_id: "trace-fuzz-1".into(),
        tenant_id: "tenant_a".into(),
        span_count: 4,
        content_hash: [0xABu8; 32],
        sealed_at_ns: 1_770_000_000,
    }])
    .unwrap();
    let inc_proof_json = tree
        .prove_dual_signed(0, &master_key, &hybrid_sk)
        .unwrap()
        .to_json()
        .into_bytes();

    let tip = advance_audit_chain_tip(&[0x10u8; 32], b"SHRED KEY k1");
    let era_proof_json = CryptoErasureProof::issue_dual_signed(
        CryptoErasureParams {
            key_name: "k1".into(),
            key_version: 1,
            cipher_suite: "PQ_HYBRID_MLKEM768_XCHACHA20".into(),
            destroyed_key_fingerprint_blake3: compute_key_metadata_fingerprint(
                "k1",
                1,
                "PQ_HYBRID_MLKEM768_XCHACHA20",
                b"pub-meta",
            ),
            shredded_at_ns: 1_770_000_100,
            affected_tables: vec!["spans".into()],
            affected_shard_ids: vec![0],
            memtables_zeroized: true,
            query_cache_invalidated: true,
            audit_chain_tip: tip,
        },
        &master_key,
        &hybrid_sk,
    )
    .unwrap()
    .to_json()
    .into_bytes();

    let compliance_json =
        generate_compliance_evidence_bundle(SecurityPostureSnapshot::default(), &hybrid_sk)
            .unwrap()
            .to_json()
            .into_bytes();

    let tae3_s1 =
        encrypt_aead_with_suite(1, CipherSuite::Aes256Gcm, &master_key, b"aad", b"hello").unwrap();
    let tae3_s3 = encrypt_aead_with_suite(
        1,
        CipherSuite::CascadeAes256GcmXChaCha20,
        &master_key,
        b"aad",
        b"hello",
    )
    .unwrap();
    let tae3_s6 = encrypt_aead_with_suite(
        1,
        CipherSuite::PqHybridMlKem768XChaCha20,
        &master_key,
        b"aad",
        b"hello",
    )
    .unwrap();

    let mut ed_wire = Vec::with_capacity(112);
    ed_wire.extend_from_slice(ed_sk.verifying_key().as_bytes());
    ed_wire.extend_from_slice(ed_sig.as_bytes());
    ed_wire.extend_from_slice(b"seed-msg");

    let corpus = vec![
        mlkem_kp.encapsulation_key().as_bytes().to_vec(),
        mlkem_ct.as_bytes().to_vec(),
        mldsa_kp.public_key().as_bytes().to_vec(),
        mldsa_sig.as_bytes().to_vec(),
        ed_wire,
        x_pk.as_bytes().to_vec(),
        hybrid_vk.to_bytes(),
        inc_proof_json,
        era_proof_json,
        compliance_json,
        tae3_s1,
        tae3_s3,
        tae3_s6,
    ];

    for _ in 0..INPUTS_PER_SURFACE {
        let input = rng.mutate_from_corpus(&corpus, 4096);

        let _ = MlKem768EncapsulationKey::from_bytes(&input);
        let _ = MlKem768DecapsulationKey::from_bytes(&input);
        if let Ok(ct) = MlKem768Ciphertext::from_bytes(&input) {
            let _ = mlkem_kp.decapsulate_fast(&ct);
        }

        let _ = MlDsa65PublicKey::from_bytes(&input);
        let _ = MlDsa65SecretKey::from_bytes(&input);
        if let Ok(sig) = MlDsa65Signature::from_bytes(&input) {
            let _ = mldsa_kp.verify(b"seed-msg", &sig, b"");
        }

        let _ = Ed25519VerifyingKey::from_bytes(&input);
        if input.len() >= 96 {
            let _ = ed25519_verify(&input[..32], &input[96..], &input[32..96]);
        }
        if let Ok(pk) = X25519PublicKey::from_bytes(&input) {
            let _ = x_sk.diffie_hellman(&pk);
        }

        let _ = HybridPqVerifyingKey::from_bytes(&input);
        let _ = HybridPqSignature::from_bytes(&input);

        let _ = is_aead_envelope(&input);
        let _ = envelope_cipher_suite(&input);
        let _ = envelope_kdf_suite(&input);
        let _ = envelope_key_id(&input);
        let _ = decrypt_aead(&master_key, b"aad", &input);
        let _ = decrypt_aead_pq_hybrid_with_keypair(&pq_aead_kp, b"aad", &input);

        if let Ok(s) = std::str::from_utf8(&input) {
            let _ = VerifiableProof::from_json(s);
            let _ = TraceInclusionProof::from_json(s);
            let _ = CryptoErasureProof::from_json(s);
            let _ = HybridPqVerifyingKey::from_json(s);
            let _ = CryptoSelfTestReport::from_json(s);
            let _ = ComplianceEvidenceBundle::from_json(s);
            let _ = verify_compliance_bundle_json(s, &hybrid_vk);
        }
    }

    eprintln!(
        "[FUZZ 8/8 PQ/Proofs/TAE3] {INPUTS_PER_SURFACE} adversarial inputs passed (0 panics) in {:?}",
        start.elapsed()
    );
}
