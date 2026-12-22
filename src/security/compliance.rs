//! FIPS 140-3 Style Power-On Cryptographic Self-Tests (POST) & Offline-Verifiable
//! Hybrid Post-Quantum Signed Compliance Evidence Bundles (`ML-DSA-65 + Ed25519`).
//!
//! ## Power-On Self-Tests (`run_power_on_crypto_self_tests`)
//! Executes fast, deterministic Known-Answer Tests (KATs), Pair-Wise Consistency Tests (PWCT),
//! and negative tamper/malleability/rejection checks across ALL 11 cryptographic engines in TrajectDB:
//! 1. NIST FIPS 203 `ML-KEM-768` (C2SP CCTV deterministic KeyGen/Encaps/Decaps + FO implicit rejection + modulus `>= 3329` check)
//! 2. NIST FIPS 204 `ML-DSA-65` (OpenSSL 4.1.0 cross-verified KAT + Sign/Verify + tamper/ctx rejection)
//! 3. RFC 8032 `Ed25519` (§7.1 TV1 KAT + Sign/Verify + `S + L` malleability & small-order torsion rejection)
//! 4. RFC 7748 `X25519` (§5.2 & §6.1 Alice-Bob KAT + low-order Curve25519 point rejection)
//! 5. RFC 8439 + draft-irtf-cfrg-xchacha `XChaCha20-Poly1305` (official vectors + ciphertext/tag/AAD bit-flip rejection)
//! 6. NIST SP 800-38D `AES-256-GCM` (official NIST GCM Test Cases 13 & 16 + AAD/ciphertext/tag tamper rejection)
//! 7. NIST FIPS 202 `SHA3-256` / `SHA3-512` / `SHAKE128` / `SHAKE256` (official `""` & `"abc"` KAT digests)
//! 8. NIST FIPS 180-4 `SHA-512` (official `""`, `"abc"`, & 896-bit KAT digests + streaming consistency)
//! 9. RFC 6979 NIST `P-256` & `P-384` ECDSA (Appendix A.2.5 & A.2.6 KAT verification + tamper rejection + PWCT)
//! 10. `BLAKE3` (official BLAKE3-team test vectors + streaming chunked consistency)
//! 11. `TAE3` All 6 Envelope Cipher Suites (Suites 1–6 roundtrip + wrong-AAD, ciphertext-flip, header-downgrade & wrong-key fail-closed checks)
//!
//! **Fail-Closed:** If ANY check fails, returns `Err(DbError::Corruption("POST_CRYPTO_FAILURE: ..."))`
//! so TrajectDB refuses to start or report compliance in a degraded cryptographic state.
//!
//! ## Signed Compliance Evidence Bundle (`ComplianceEvidenceBundle`)
//! Produces an auditor-ready, machine-readable JSON snapshot containing build posture,
//! full 11-primitive POST results, live security posture (**strictly ZERO secrets/key material**),
//! and truthful compliance control mappings for **SOC 2 CC6.1/CC6.7**, **GDPR Art. 17/32**,
//! **EU AI Act Art. 12**, and **NIST SP 800-208 / FIPS 203-204**.
//! Signed with [`HybridPqSigningKey`] (`ML-DSA-65 + Ed25519`) and verifiable 100% offline with
//! zero server secrets via [`verify_compliance_bundle`].

use std::collections::{BTreeMap, HashSet};
use std::time::Instant;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};

use crate::codec::base64::{hex_decode, hex_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{
    CipherSuite, PqHybridKeyPair, decrypt_aead, decrypt_aead_pq_hybrid_with_keypair,
    encrypt_aead_with_suite, envelope_cipher_suite, envelope_key_id, is_aead_envelope,
};
use crate::crypto::blake3::{Blake3Hasher, hash as blake3_hash};
use crate::crypto::ed25519::{
    Ed25519Signature, Ed25519SigningKey, Ed25519VerifyingKey, Sha512, sha512,
};
use crate::crypto::mldsa65::MlDsa65KeyPair;
use crate::crypto::mlkem768::{
    MLKEM768_CT_LEN, MlKem768Ciphertext, MlKem768EncapsulationKey, MlKem768KeyPair, Shake128Xof,
    Shake256Xof, sha3_256, sha3_512, shake128, shake256,
};
use crate::crypto::proofs::{HybridPqSignature, HybridPqSigningKey, HybridPqVerifyingKey};
use crate::crypto::x25519::{X25519PublicKey, X25519SecretKey, x25519_raw};
use crate::crypto::xchacha20::{
    chacha20_poly1305_decrypt, chacha20_poly1305_encrypt, xchacha20_poly1305_decrypt,
    xchacha20_poly1305_encrypt,
};
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;
use crate::security::enterprise::ct_bytes_eq;
use crate::security::tee_attestation::{
    ecdsa_p256_public_key, ecdsa_p256_verify_sha256, ecdsa_p384_verify_sha384,
};

/// Schema version tag for [`CryptoSelfTestReport`].
pub const POST_REPORT_SCHEMA_VERSION: &str = "tdb-post-v1";
/// Schema version tag for [`ComplianceEvidenceBundle`].
pub const COMPLIANCE_BUNDLE_VERSION: &str = "tdb-compliance-evidence-v2";
const LEGACY_COMPLIANCE_BUNDLE_VERSION: &str = "tdb-compliance-evidence-v1";
/// Hybrid PQ signature domain label bound into every [`ComplianceEvidenceBundle`].
pub const DOMAIN_COMPLIANCE_EVIDENCE: &str = "compliance_evidence";
/// Exact number of pure-Rust / core cryptographic engines validated on power-on self-test.
pub const POST_PRIMITIVE_COUNT: usize = 11;
/// Hard byte cap for untrusted compliance bundle JSON parsing (fuzz/DoS guardrail).
pub const MAX_COMPLIANCE_BUNDLE_JSON_BYTES: usize = 512 * 1024;
/// Maximum bounded length for metadata string fields in compliance snapshots.
const MAX_META_STR_LEN: usize = 512;
/// Maximum number of active key version entries accepted in a posture snapshot.
const MAX_ACTIVE_KEY_VERSIONS: usize = 4096;
/// Maximum number of control entries accepted in a compliance bundle.
const MAX_CONTROL_ENTRIES: usize = 64;

/// Canonical ordered list of the 11 cryptographic primitive IDs verified by POST.
pub const CANONICAL_POST_PRIMITIVES: [&str; POST_PRIMITIVE_COUNT] = [
    "ml_kem_768",
    "ml_dsa_65",
    "ed25519",
    "x25519",
    "xchacha20_poly1305",
    "aes_256_gcm",
    "fips202_sha3_shake",
    "fips180_4_sha512",
    "ecdsa_p256_p384",
    "blake3",
    "tae3_all_6_cipher_suites",
];

// ── Fail-Closed POST Helpers ─────────────────────────────────────────────────────────────────────

fn post_fail(primitive: &str, detail: impl Into<String>) -> DbError {
    DbError::Corruption(format!("POST_CRYPTO_FAILURE: {primitive}: {}", detail.into()))
}

fn require_hex_eq(primitive: &str, check: &str, got: &[u8], expected_hex: &str) -> Result<()> {
    let got_hex = hex_encode(got);
    if !ct_bytes_eq(got_hex.as_bytes(), expected_hex.as_bytes()) {
        return Err(post_fail(
            primitive,
            format!("{check} KAT mismatch (got {got_hex}, expected {expected_hex})"),
        ));
    }
    Ok(())
}

fn require_bytes_eq(primitive: &str, check: &str, got: &[u8], expected: &[u8]) -> Result<()> {
    if !ct_bytes_eq(got, expected) {
        return Err(post_fail(primitive, format!("{check} equality check failed")));
    }
    Ok(())
}

fn require_cond(primitive: &str, check: &str, cond: bool) -> Result<()> {
    if !cond {
        return Err(post_fail(primitive, format!("{check} failed")));
    }
    Ok(())
}

fn decode_kat_hex(primitive: &str, label: &str, hex_str: &str) -> Result<Vec<u8>> {
    hex_decode(hex_str).map_err(|e| post_fail(primitive, format!("invalid {label} KAT hex: {e}")))
}

fn decode_kat_32(primitive: &str, label: &str, hex_str: &str) -> Result<[u8; 32]> {
    let v = decode_kat_hex(primitive, label, hex_str)?;
    v.try_into()
        .map_err(|_| post_fail(primitive, format!("{label} KAT must be 32 bytes")))
}

fn decode_kat_48(primitive: &str, label: &str, hex_str: &str) -> Result<[u8; 48]> {
    let v = decode_kat_hex(primitive, label, hex_str)?;
    v.try_into()
        .map_err(|_| post_fail(primitive, format!("{label} KAT must be 48 bytes")))
}

fn hash_str_framed(h: &mut Blake3Hasher, s: &str) {
    h.update(&(s.len() as u64).to_le_bytes());
    h.update(s.as_bytes());
}

fn require_bounded_str<'a>(
    obj: &'a BTreeMap<String, JsonValue>,
    field: &str,
    ctx: &str,
) -> Result<&'a str> {
    let s = obj
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| DbError::InvalidArgument(format!("{ctx} missing string field '{field}'")))?;
    if s.len() > MAX_META_STR_LEN {
        return Err(DbError::InvalidArgument(format!(
            "{ctx} field '{field}' exceeds {MAX_META_STR_LEN} byte limit"
        )));
    }
    Ok(s)
}

/// Maximum exact integer representable losslessly in IEEE-754 double-precision JSON numbers
/// (`Number.MAX_SAFE_INTEGER = 2^53 - 1 = 9_007_199_254_740_991`, RFC 8259 §6).
///
/// Any `u64` above this threshold (notably 64-bit nanosecond Unix timestamps such as
/// `executed_at_ns` and `generated_at_ns`, ~1.8e18) is serialized as a decimal string so
/// JavaScript/TypeScript/browser clients preserve all 64 bits across `JSON.parse`/`JSON.stringify`
/// without breaking offline Hybrid PQ compliance signatures (`[RT5-P1-1]`).
const MAX_SAFE_JSON_INT: u64 = (1u64 << 53) - 1;

fn u64_to_json(v: u64) -> JsonValue {
    if v <= MAX_SAFE_JSON_INT {
        JsonValue::Int(v as i64)
    } else {
        JsonValue::String(v.to_string())
    }
}

fn require_u64_field(obj: &BTreeMap<String, JsonValue>, field: &str, ctx: &str) -> Result<u64> {
    obj.get(field)
        .and_then(|v| v.as_u64())
        .ok_or_else(|| DbError::InvalidArgument(format!("{ctx} missing non-negative integer '{field}'")))
}

fn require_bool_field(obj: &BTreeMap<String, JsonValue>, field: &str, ctx: &str) -> Result<bool> {
    obj.get(field)
        .and_then(|v| v.as_bool())
        .ok_or_else(|| DbError::InvalidArgument(format!("{ctx} missing boolean '{field}'")))
}

fn reject_unknown_fields(
    obj: &BTreeMap<String, JsonValue>,
    allowed: &[&str],
    ctx: &str,
) -> Result<()> {
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return Err(DbError::InvalidArgument(format!(
                "{ctx} contains unexpected unsigned field '{key}'"
            )));
        }
    }
    Ok(())
}

// ── POST Report Data Types ───────────────────────────────────────────────────────────────────────

/// Per-primitive execution result recorded inside [`CryptoSelfTestReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoPrimitiveTestResult {
    pub primitive_id: String,
    pub standard: String,
    pub passed: bool,
    pub kat_checks: usize,
    pub elapsed_us: u64,
    pub kat_digest_hex: String,
}

impl CryptoPrimitiveTestResult {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "primitive_id".into(),
            JsonValue::String(self.primitive_id.clone()),
        );
        m.insert("standard".into(), JsonValue::String(self.standard.clone()));
        m.insert("passed".into(), JsonValue::Bool(self.passed));
        m.insert("kat_checks".into(), u64_to_json(self.kat_checks as u64));
        m.insert("elapsed_us".into(), u64_to_json(self.elapsed_us));
        m.insert(
            "kat_digest_hex".into(),
            JsonValue::String(self.kat_digest_hex.clone()),
        );
        JsonValue::Object(m)
    }

    pub fn from_json_value(v: &JsonValue) -> Result<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DbError::InvalidArgument("CryptoPrimitiveTestResult must be JSON object".into())
        })?;
        reject_unknown_fields(
            obj,
            &[
                "primitive_id",
                "standard",
                "passed",
                "kat_checks",
                "elapsed_us",
                "kat_digest_hex",
            ],
            "crypto_self_test.primitives[]",
        )?;
        let primitive_id = require_bounded_str(obj, "primitive_id", "primitive_result")?.to_string();
        let standard = require_bounded_str(obj, "standard", "primitive_result")?.to_string();
        let passed = require_bool_field(obj, "passed", "primitive_result")?;
        let kat_checks = require_u64_field(obj, "kat_checks", "primitive_result")? as usize;
        let elapsed_us = require_u64_field(obj, "elapsed_us", "primitive_result")?;
        let kat_digest_hex =
            require_bounded_str(obj, "kat_digest_hex", "primitive_result")?.to_string();
        Ok(Self {
            primitive_id,
            standard,
            passed,
            kat_checks,
            elapsed_us,
            kat_digest_hex,
        })
    }
}

/// Complete FIPS 140-3 style Power-On Cryptographic Self-Test report across all 11 engines.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoSelfTestReport {
    pub schema_version: String,
    pub all_passed: bool,
    pub passed_count: usize,
    pub total_count: usize,
    pub total_elapsed_us: u64,
    pub executed_at_ns: u64,
    pub primitives: Vec<CryptoPrimitiveTestResult>,
    pub report_digest: String,
}

impl CryptoSelfTestReport {
    /// Compute the canonical domain-separated BLAKE3-256 digest over all 11 primitive test
    /// results, exact microsecond timings, and header metadata.
    pub fn compute_report_digest(&self) -> String {
        let mut h = Blake3Hasher::new();
        h.update(b"tdb-post-report-v1\0");
        hash_str_framed(&mut h, &self.schema_version);
        h.update(&[u8::from(self.all_passed)]);
        h.update(&(self.passed_count as u64).to_le_bytes());
        h.update(&(self.total_count as u64).to_le_bytes());
        h.update(&self.total_elapsed_us.to_le_bytes());
        h.update(&self.executed_at_ns.to_le_bytes());
        h.update(&(self.primitives.len() as u64).to_le_bytes());
        for p in &self.primitives {
            hash_str_framed(&mut h, &p.primitive_id);
            hash_str_framed(&mut h, &p.standard);
            h.update(&[u8::from(p.passed)]);
            h.update(&(p.kat_checks as u64).to_le_bytes());
            h.update(&p.elapsed_us.to_le_bytes());
            hash_str_framed(&mut h, &p.kat_digest_hex);
        }
        hex_encode(&h.finalize())
    }

    /// Verify internal consistency and canonical BLAKE3 digest of this POST report.
    pub fn verify_integrity(&self) -> bool {
        if self.schema_version != POST_REPORT_SCHEMA_VERSION {
            return false;
        }
        if !self.all_passed
            || self.total_count != POST_PRIMITIVE_COUNT
            || self.passed_count != POST_PRIMITIVE_COUNT
            || self.primitives.len() != POST_PRIMITIVE_COUNT
        {
            return false;
        }
        let mut seen = HashSet::with_capacity(POST_PRIMITIVE_COUNT);
        for p in &self.primitives {
            if !p.passed || p.kat_checks == 0 || p.kat_digest_hex.len() != 64 {
                return false;
            }
            if !CANONICAL_POST_PRIMITIVES.contains(&p.primitive_id.as_str()) {
                return false;
            }
            if !seen.insert(p.primitive_id.as_str()) {
                return false;
            }
        }
        if seen.len() != POST_PRIMITIVE_COUNT {
            return false;
        }
        let expected = self.compute_report_digest();
        ct_bytes_eq(self.report_digest.as_bytes(), expected.as_bytes())
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "schema_version".into(),
            JsonValue::String(self.schema_version.clone()),
        );
        m.insert("all_passed".into(), JsonValue::Bool(self.all_passed));
        m.insert(
            "passed_count".into(),
            JsonValue::Int(self.passed_count as i64),
        );
        m.insert("total_count".into(), JsonValue::Int(self.total_count as i64));
        m.insert("total_elapsed_us".into(), u64_to_json(self.total_elapsed_us));
        m.insert("executed_at_ns".into(), u64_to_json(self.executed_at_ns));
        m.insert(
            "primitives".into(),
            JsonValue::Array(self.primitives.iter().map(|p| p.to_json_value()).collect()),
        );
        m.insert(
            "report_digest".into(),
            JsonValue::String(self.report_digest.clone()),
        );
        JsonValue::Object(m)
    }

    pub fn to_json(&self) -> String {
        self.to_json_value().to_canonical_string()
    }

    pub fn from_json_value(v: &JsonValue) -> Result<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DbError::InvalidArgument("CryptoSelfTestReport must be JSON object".into())
        })?;
        reject_unknown_fields(
            obj,
            &[
                "schema_version",
                "all_passed",
                "passed_count",
                "total_count",
                "total_elapsed_us",
                "executed_at_ns",
                "primitives",
                "report_digest",
            ],
            "crypto_self_test",
        )?;
        let schema_version =
            require_bounded_str(obj, "schema_version", "crypto_self_test")?.to_string();
        let all_passed = require_bool_field(obj, "all_passed", "crypto_self_test")?;
        let passed_count = require_u64_field(obj, "passed_count", "crypto_self_test")? as usize;
        let total_count = require_u64_field(obj, "total_count", "crypto_self_test")? as usize;
        let total_elapsed_us = require_u64_field(obj, "total_elapsed_us", "crypto_self_test")?;
        let executed_at_ns = require_u64_field(obj, "executed_at_ns", "crypto_self_test")?;
        let report_digest =
            require_bounded_str(obj, "report_digest", "crypto_self_test")?.to_string();
        let prim_arr = obj
            .get("primitives")
            .and_then(|x| x.as_array())
            .ok_or_else(|| {
                DbError::InvalidArgument("crypto_self_test missing 'primitives' array".into())
            })?;
        if prim_arr.len() > MAX_CONTROL_ENTRIES {
            return Err(DbError::InvalidArgument(
                "crypto_self_test primitives array exceeds limit".into(),
            ));
        }
        let mut primitives = Vec::with_capacity(prim_arr.len());
        for item in prim_arr {
            primitives.push(CryptoPrimitiveTestResult::from_json_value(item)?);
        }
        Ok(Self {
            schema_version,
            all_passed,
            passed_count,
            total_count,
            total_elapsed_us,
            executed_at_ns,
            primitives,
            report_digest,
        })
    }

    pub fn from_json(s: &str) -> Result<Self> {
        if s.len() > MAX_COMPLIANCE_BUNDLE_JSON_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "CryptoSelfTestReport JSON exceeds {MAX_COMPLIANCE_BUNDLE_JSON_BYTES} byte limit"
            )));
        }
        let v = json::parse(s)?;
        Self::from_json_value(&v)
    }
}

/// Fail-closed evaluator assembling a [`CryptoSelfTestReport`] from primitive test outcomes.
///
/// Rejects with `DbError::Corruption("POST_CRYPTO_FAILURE: ...")` if any primitive failed,
/// if any of the 11 canonical primitives is missing or duplicated, or if any KAT count is 0.
pub fn evaluate_self_test_results(
    primitives: Vec<CryptoPrimitiveTestResult>,
    total_elapsed_us: u64,
    executed_at_ns: u64,
) -> Result<CryptoSelfTestReport> {
    let mut seen = HashSet::with_capacity(POST_PRIMITIVE_COUNT);
    for p in &primitives {
        if !p.passed {
            return Err(post_fail(
                &p.primitive_id,
                "primitive self-test reported passed=false",
            ));
        }
        if p.kat_checks == 0 {
            return Err(post_fail(&p.primitive_id, "zero KAT checks executed"));
        }
        if !CANONICAL_POST_PRIMITIVES.contains(&p.primitive_id.as_str()) {
            return Err(post_fail(
                &p.primitive_id,
                "unrecognized POST primitive identifier",
            ));
        }
        if !seen.insert(p.primitive_id.clone()) {
            return Err(post_fail(
                &p.primitive_id,
                "duplicate POST primitive result",
            ));
        }
    }
    if primitives.len() != POST_PRIMITIVE_COUNT || seen.len() != POST_PRIMITIVE_COUNT {
        return Err(post_fail(
            "suite",
            format!(
                "expected all {POST_PRIMITIVE_COUNT} POST primitives, got {}",
                seen.len()
            ),
        ));
    }

    let mut report = CryptoSelfTestReport {
        schema_version: POST_REPORT_SCHEMA_VERSION.to_string(),
        all_passed: true,
        passed_count: primitives.len(),
        total_count: POST_PRIMITIVE_COUNT,
        total_elapsed_us,
        executed_at_ns,
        primitives,
        report_digest: String::new(),
    };
    report.report_digest = report.compute_report_digest();
    Ok(report)
}

// ── Individual Primitive KAT + PWCT + Negative Tests (1..11) ─────────────────────────────────────

/// 1. NIST FIPS 203 `ML-KEM-768` (C2SP CCTV iter-0 deterministic KAT + PWCT + FO implicit rejection + §7.2 modulus check).
fn kat_ml_kem_768() -> Result<CryptoPrimitiveTestResult> {
    const ID: &str = "ml_kem_768";
    let start = Instant::now();

    // Exact iteration-0 inputs from official NIST FIPS 203 / C2SP CCTV SHAKE128-driven vector stream
    let mut rng = Shake128Xof::new();
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    let mut m = [0u8; 32];
    let mut ct_rand = [0u8; MLKEM768_CT_LEN];
    rng.squeeze(&mut d);
    rng.squeeze(&mut z);
    rng.squeeze(&mut m);
    rng.squeeze(&mut ct_rand);

    // Deterministic KeyGen + Encaps + Decaps (PWCT)
    let kp = MlKem768KeyPair::from_seed(&d, &z);
    let ek_hash = sha3_256(kp.encapsulation_key().as_bytes());
    let (ss_enc, ct) = kp.encapsulate_internal_fast(&m);
    let ct_hash = sha3_256(ct.as_bytes());
    let ss_dec = kp.decapsulate_fast(&ct);

    require_bytes_eq(ID, "PWCT fast decaps == encaps", ss_dec.as_bytes(), ss_enc.as_bytes())?;

    // Pin exact NIST FIPS 203 C2SP CCTV iter-0 expected SHA3-256(ek), SHA3-256(ct), and shared secret
    // (independently cross-verified bit-for-bit against OpenSSL 4.1.0 ML-KEM-768!)
    require_hex_eq(
        ID,
        "FIPS 203 C2SP iter-0 SHA3-256(ek)",
        &ek_hash,
        "28b87469d4ee8906ec34dba76c68d8a8228df33ccf3a80bf156b2953a531269f",
    )?;
    require_hex_eq(
        ID,
        "FIPS 203 C2SP iter-0 SHA3-256(ct)",
        &ct_hash,
        "baa1fe3815aa2355daf4d4e80d70166eff20ae66882398df6ec38f9dc3b721c7",
    )?;
    require_hex_eq(
        ID,
        "FIPS 203 C2SP iter-0 shared secret",
        ss_enc.as_bytes(),
        "fe627621fe296186fce32243dd554bdda38971b47f18461f21323782dfe5ff89",
    )?;

    // Implicit rejection tamper test: flip 1 bit in valid ciphertext -> MUST NOT equal ss_enc
    // AND MUST equal exact FIPS 203 J(z || ct') = SHAKE256(z || ct', 32)!
    let mut tampered_ct = *ct.as_bytes();
    tampered_ct[0] ^= 0x01;
    let ss_rej = kp.decapsulate_fast(&MlKem768Ciphertext(tampered_ct));
    require_cond(
        ID,
        "implicit rejection produces distinct key on ct bit-flip",
        !ct_bytes_eq(ss_rej.as_bytes(), ss_enc.as_bytes()),
    )?;
    let mut j_xof = Shake256Xof::new();
    j_xof.absorb(&z);
    j_xof.absorb(&tampered_ct);
    let mut expected_rej = [0u8; 32];
    j_xof.squeeze(&mut expected_rej);
    require_bytes_eq(
        ID,
        "implicit rejection exact SHAKE256(z || ct')",
        ss_rej.as_bytes(),
        &expected_rej,
    )?;

    // Also verify random-ciphertext C2SP iter-0 implicit rejection output (OpenSSL 4.1.0 verified)
    let k1_rej = kp.decapsulate_fast(&MlKem768Ciphertext(ct_rand));
    require_hex_eq(
        ID,
        "FIPS 203 C2SP iter-0 implicit reject k1",
        k1_rej.as_bytes(),
        "b877da792d89f28049b590121601202d2bc8f5f1af8382bf4f3941050dd5172b",
    )?;

    // FIPS 203 §7.2 strict modulus check: coefficient 3329 (0x0D01) MUST be rejected!
    let mut bad_ek = *kp.encapsulation_key().as_bytes();
    bad_ek[0] = 0x01;
    bad_ek[1] = (bad_ek[1] & 0xF0) | 0x0D;
    require_cond(
        ID,
        "FIPS 203 §7.2 non-canonical ek coeff=3329 rejected",
        MlKem768EncapsulationKey::from_bytes(&bad_ek).is_err(),
    )?;

    let mut kat_h = Blake3Hasher::new();
    kat_h.update(b"post-mlkem768:");
    kat_h.update(&ek_hash);
    kat_h.update(&ct_hash);
    kat_h.update(ss_enc.as_bytes());
    kat_h.update(k1_rej.as_bytes());

    Ok(CryptoPrimitiveTestResult {
        primitive_id: ID.into(),
        standard: "NIST FIPS 203".into(),
        passed: true,
        kat_checks: 8,
        elapsed_us: start.elapsed().as_micros() as u64,
        kat_digest_hex: hex_encode(&kat_h.finalize()),
    })
}

/// 2. NIST FIPS 204 `ML-DSA-65` (OpenSSL 4.1.0 cross-verified KAT + Sign/Verify + tamper rejection).
fn kat_ml_dsa_65() -> Result<CryptoPrimitiveTestResult> {
    const ID: &str = "ml_dsa_65";
    let start = Instant::now();

    let seq_seed: [u8; 32] = core::array::from_fn(|i| i as u8);
    let kp = MlDsa65KeyPair::from_seed(&seq_seed);
    let pk_hash = sha3_256(kp.public_key().as_bytes());
    let sk_hash = sha3_256(kp.secret_key().as_bytes());

    require_hex_eq(
        ID,
        "OpenSSL 4.1.0 FIPS 204 SHA3-256(pk)",
        &pk_hash,
        "1800725067e388d837d911fe4f66101cc1961b1bb755030dc574272cfb00013f",
    )?;
    require_hex_eq(
        ID,
        "OpenSSL 4.1.0 FIPS 204 SHA3-256(sk)",
        &sk_hash,
        "4ecfbd119980b1090a7feda39c225539ffa3ef3ff673b239b60189bfd4541170",
    )?;

    let msg = b"TrajectDB FIPS 204 ML-DSA-65 KAT";
    let sig = kp
        .sign_deterministic(msg, b"")
        .map_err(|e| post_fail(ID, format!("sign_deterministic failed: {e}")))?;
    let sig_hash = sha3_256(sig.as_bytes());

    require_hex_eq(
        ID,
        "OpenSSL 4.1.0 FIPS 204 SHA3-256(sig)",
        &sig_hash,
        "4d9581078e07c5a1c475486eb8a37fc87efe6706fbf866e32adc77caca2e26eb",
    )?;
    require_hex_eq(
        ID,
        "FIPS 204 c_tilde commitment prefix",
        &sig.as_bytes()[..48],
        "ceea60ae9fd726f9a0700b55fe4e1b49813e8ed5230153cdc2c3ee4d0e09778f29c071dcc261142b01c82a4529951783",
    )?;

    // PWCT verify + tampered message + 1-bit flipped signature rejection
    require_cond(ID, "PWCT verify valid signature", kp.verify(msg, &sig, b""))?;
    require_cond(
        ID,
        "reject tampered message",
        !kp.verify(b"TrajectDB FIPS 204 ML-DSA-65 TAMPER", &sig, b""),
    )?;
    let mut bad_sig = *sig.as_bytes();
    bad_sig[0] ^= 0x01;
    require_cond(
        ID,
        "reject 1-bit flipped signature",
        !kp.public_key().verify_bytes(msg, &bad_sig, b""),
    )?;

    let mut kat_h = Blake3Hasher::new();
    kat_h.update(b"post-mldsa65:");
    kat_h.update(&pk_hash);
    kat_h.update(&sig_hash);

    Ok(CryptoPrimitiveTestResult {
        primitive_id: ID.into(),
        standard: "NIST FIPS 204".into(),
        passed: true,
        kat_checks: 7,
        elapsed_us: start.elapsed().as_micros() as u64,
        kat_digest_hex: hex_encode(&kat_h.finalize()),
    })
}

/// 3. RFC 8032 `Ed25519` (§7.1 TV1 KAT + Sign/Verify + `S + L` malleability & small-order rejection).
fn kat_ed25519() -> Result<CryptoPrimitiveTestResult> {
    const ID: &str = "ed25519";
    let start = Instant::now();

    let seed = decode_kat_32(
        ID,
        "RFC 8032 TV1 seed",
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
    )?;
    let sk = Ed25519SigningKey::from_bytes(seed);
    let vk = sk.verifying_key();
    require_hex_eq(
        ID,
        "RFC 8032 §7.1 TV1 public key",
        vk.as_bytes(),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
    )?;

    let sig = sk.sign(b"");
    require_hex_eq(
        ID,
        "RFC 8032 §7.1 TV1 signature",
        sig.as_bytes(),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
    )?;
    require_cond(ID, "PWCT verify TV1", vk.verify(b"", &sig))?;
    require_cond(ID, "reject tampered message", !vk.verify(b"x", &sig))?;

    // Strict malleability check: S + L (where L = 2^252 + 27742317777372353535851937790883648493) MUST fail!
    const ED25519_L_WORDS: [u64; 4] = [
        0x5812_631a_5cf5_d3ed,
        0x14de_f9de_a2f7_9cd6,
        0x0000_0000_0000_0000,
        0x1000_0000_0000_0000,
    ];
    let mut s_words = [0u64; 4];
    for (i, w) in s_words.iter_mut().enumerate() {
        *w = u64::from_le_bytes(sig.as_bytes()[32 + i * 8..32 + (i + 1) * 8].try_into().unwrap());
    }
    let mut carry = 0u128;
    for i in 0..4 {
        let sum = (s_words[i] as u128) + (ED25519_L_WORDS[i] as u128) + carry;
        s_words[i] = sum as u64;
        carry = sum >> 64;
    }
    let mut malleable = *sig.as_bytes();
    for (i, w) in s_words.iter().enumerate() {
        malleable[32 + i * 8..32 + (i + 1) * 8].copy_from_slice(&w.to_le_bytes());
    }
    require_cond(
        ID,
        "reject malleable S + L signature",
        !vk.verify(b"", &Ed25519Signature(malleable)),
    )?;

    // Small-order torsion identity public key MUST be rejected
    let identity_pt = decode_kat_32(
        ID,
        "identity point",
        "0100000000000000000000000000000000000000000000000000000000000000",
    )?;
    require_cond(
        ID,
        "reject small-order identity public key",
        Ed25519VerifyingKey::from_bytes(&identity_pt).is_err(),
    )?;

    let mut kat_h = Blake3Hasher::new();
    kat_h.update(b"post-ed25519:");
    kat_h.update(vk.as_bytes());
    kat_h.update(sig.as_bytes());

    Ok(CryptoPrimitiveTestResult {
        primitive_id: ID.into(),
        standard: "RFC 8032".into(),
        passed: true,
        kat_checks: 6,
        elapsed_us: start.elapsed().as_micros() as u64,
        kat_digest_hex: hex_encode(&kat_h.finalize()),
    })
}

/// 4. RFC 7748 `X25519` (§5.2 & §6.1 scalar-mult KAT + low-order Curve25519 point rejection).
fn kat_x25519() -> Result<CryptoPrimitiveTestResult> {
    const ID: &str = "x25519";
    let start = Instant::now();

    // RFC 7748 §5.2 Vector 1
    let k1 = decode_kat_32(
        ID,
        "RFC 7748 §5.2 k1",
        "a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4",
    )?;
    let u1 = decode_kat_32(
        ID,
        "RFC 7748 §5.2 u1",
        "e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c",
    )?;
    let res1 = x25519_raw(&k1, &u1);
    require_hex_eq(
        ID,
        "RFC 7748 §5.2 scalar-mult Vector 1",
        &res1,
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552",
    )?;

    // RFC 7748 §6.1 Alice-Bob Diffie-Hellman KAT
    let alice_sk = X25519SecretKey::from_bytes(decode_kat_32(
        ID,
        "RFC 7748 §6.1 alice_sk",
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    )?);
    let bob_sk = X25519SecretKey::from_bytes(decode_kat_32(
        ID,
        "RFC 7748 §6.1 bob_sk",
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    )?);
    let alice_pk = alice_sk.public_key();
    let bob_pk = bob_sk.public_key();
    require_hex_eq(
        ID,
        "RFC 7748 §6.1 alice_pk",
        alice_pk.as_bytes(),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a",
    )?;
    require_hex_eq(
        ID,
        "RFC 7748 §6.1 bob_pk",
        bob_pk.as_bytes(),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f",
    )?;

    let ss_a = alice_sk
        .diffie_hellman(&bob_pk)
        .map_err(|e| post_fail(ID, format!("alice DH failed: {e}")))?;
    let ss_b = bob_sk
        .diffie_hellman(&alice_pk)
        .map_err(|e| post_fail(ID, format!("bob DH failed: {e}")))?;
    require_hex_eq(
        ID,
        "RFC 7748 §6.1 shared secret",
        ss_a.as_bytes(),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742",
    )?;
    require_bytes_eq(ID, "DH symmetry ss_a == ss_b", ss_a.as_bytes(), ss_b.as_bytes())?;

    // Low-order Curve25519 points MUST be rejected (RFC 7748 §6.1 contributory check)
    let low_order_zero = X25519PublicKey([0u8; 32]);
    let low_order_one = X25519PublicKey(decode_kat_32(
        ID,
        "low-order point 1",
        "0100000000000000000000000000000000000000000000000000000000000000",
    )?);
    let low_order_torsion = X25519PublicKey(decode_kat_32(
        ID,
        "low-order torsion point",
        "e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800",
    )?);
    require_cond(
        ID,
        "reject all-zero low-order point",
        alice_sk.diffie_hellman(&low_order_zero).is_err(),
    )?;
    require_cond(
        ID,
        "reject order-2 low-order point",
        alice_sk.diffie_hellman(&low_order_one).is_err(),
    )?;
    require_cond(
        ID,
        "reject order-8 torsion point",
        alice_sk.diffie_hellman(&low_order_torsion).is_err(),
    )?;

    let mut kat_h = Blake3Hasher::new();
    kat_h.update(b"post-x25519:");
    kat_h.update(&res1);
    kat_h.update(ss_a.as_bytes());

    Ok(CryptoPrimitiveTestResult {
        primitive_id: ID.into(),
        standard: "RFC 7748".into(),
        passed: true,
        kat_checks: 8,
        elapsed_us: start.elapsed().as_micros() as u64,
        kat_digest_hex: hex_encode(&kat_h.finalize()),
    })
}

/// 5. RFC 8439 + draft-irtf-cfrg-xchacha `XChaCha20-Poly1305` (official KAT vectors + bit-flip tag/AAD rejection).
fn kat_xchacha20_poly1305() -> Result<CryptoPrimitiveTestResult> {
    const ID: &str = "xchacha20_poly1305";
    let start = Instant::now();

    let key = decode_kat_32(
        ID,
        "RFC 8439 key",
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f",
    )?;
    let aad = decode_kat_hex(ID, "RFC 8439 aad", "50515253c0c1c2c3c4c5c6c7")?;
    let pt = b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it.";

    // RFC 8439 §2.8.2 ChaCha20-Poly1305 official vector
    let nonce12: [u8; 12] = decode_kat_hex(ID, "nonce12", "070000004041424344454647")?
        .try_into()
        .map_err(|_| post_fail(ID, "nonce12 len"))?;
    let sealed12 = chacha20_poly1305_encrypt(&key, &nonce12, &aad, pt);
    require_hex_eq(
        ID,
        "RFC 8439 §2.8.2 ciphertext",
        &sealed12[..pt.len()],
        "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
    )?;
    require_hex_eq(
        ID,
        "RFC 8439 §2.8.2 Poly1305 tag",
        &sealed12[pt.len()..],
        "1ae10b594f09e26a7e902ecbd0600691",
    )?;
    let opened12 = chacha20_poly1305_decrypt(&key, &nonce12, &aad, &sealed12)
        .map_err(|e| post_fail(ID, format!("RFC 8439 decrypt failed: {e}")))?;
    require_bytes_eq(ID, "RFC 8439 decrypt roundtrip", &opened12, pt)?;

    // draft-irtf-cfrg-xchacha §A.3.1 XChaCha20-Poly1305 official vector
    let nonce24: [u8; 24] = decode_kat_hex(
        ID,
        "nonce24",
        "404142434445464748494a4b4c4d4e4f5051525354555657",
    )?
    .try_into()
    .map_err(|_| post_fail(ID, "nonce24 len"))?;
    let sealed24 = xchacha20_poly1305_encrypt(&key, &nonce24, &aad, pt);
    require_hex_eq(
        ID,
        "draft-irtf-cfrg-xchacha §A.3.1 ciphertext",
        &sealed24[..pt.len()],
        "bd6d179d3e83d43b9576579493c0e939572a1700252bfaccbed2902c21396cbb731c7f1b0b4aa6440bf3a82f4eda7e39ae64c6708c54c216cb96b72e1213b4522f8c9ba40db5d945b11b69b982c1bb9e3f3fac2bc369488f76b2383565d3fff921f9664c97637da9768812f615c68b13b52e",
    )?;
    require_hex_eq(
        ID,
        "draft-irtf-cfrg-xchacha §A.3.1 Poly1305 tag",
        &sealed24[pt.len()..],
        "c0875924c1c7987947deafd8780acf49",
    )?;
    let opened24 = xchacha20_poly1305_decrypt(&key, &nonce24, &aad, &sealed24)
        .map_err(|e| post_fail(ID, format!("XChaCha20 decrypt failed: {e}")))?;
    require_bytes_eq(ID, "XChaCha20 decrypt roundtrip", &opened24, pt)?;

    // Negative tests: 1-bit flip in tag, ciphertext, and AAD MUST fail closed!
    let mut bad_tag = sealed24.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0x01;
    require_cond(
        ID,
        "reject 1-bit flipped Poly1305 tag",
        xchacha20_poly1305_decrypt(&key, &nonce24, &aad, &bad_tag).is_err(),
    )?;
    let mut bad_ct = sealed24.clone();
    bad_ct[0] ^= 0x80;
    require_cond(
        ID,
        "reject 1-bit flipped ciphertext",
        xchacha20_poly1305_decrypt(&key, &nonce24, &aad, &bad_ct).is_err(),
    )?;
    let mut bad_aad = aad.clone();
    bad_aad[0] ^= 0x01;
    require_cond(
        ID,
        "reject 1-bit flipped AAD",
        xchacha20_poly1305_decrypt(&key, &nonce24, &bad_aad, &sealed24).is_err(),
    )?;

    let mut kat_h = Blake3Hasher::new();
    kat_h.update(b"post-xchacha20:");
    kat_h.update(&sealed12);
    kat_h.update(&sealed24);

    Ok(CryptoPrimitiveTestResult {
        primitive_id: ID.into(),
        standard: "RFC 8439 / draft-irtf-cfrg-xchacha".into(),
        passed: true,
        kat_checks: 9,
        elapsed_us: start.elapsed().as_micros() as u64,
        kat_digest_hex: hex_encode(&kat_h.finalize()),
    })
}

/// 6. NIST SP 800-38D `AES-256-GCM` (official NIST Test Cases 13 & 16 + AAD/ct/tag tamper rejection).
fn kat_aes_256_gcm() -> Result<CryptoPrimitiveTestResult> {
    const ID: &str = "aes_256_gcm";
    let start = Instant::now();

    // NIST GCM Test Case 13: all-zero 256-bit key, 96-bit zero IV, empty PT/AAD
    let zero_key = [0u8; 32];
    let zero_iv = [0u8; 12];
    let c13 = Aes256Gcm::new_from_slice(&zero_key)
        .map_err(|e| post_fail(ID, format!("TC13 init failed: {e}")))?;
    let out13 = c13
        .encrypt(Nonce::from_slice(&zero_iv), Payload { msg: b"", aad: b"" })
        .map_err(|_| post_fail(ID, "TC13 encrypt failed"))?;
    require_hex_eq(
        ID,
        "NIST SP 800-38D TC13 empty tag",
        &out13,
        "530f8afbc74536b9a963b4f1c4cb738b",
    )?;

    // NIST GCM Test Case 16: 256-bit key, 96-bit IV, 60-byte PT, 20-byte AAD
    let key16 = decode_kat_32(
        ID,
        "TC16 key",
        "feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308",
    )?;
    let iv16 = decode_kat_hex(ID, "TC16 iv", "cafebabefacedbaddecaf888")?;
    let pt16 = decode_kat_hex(
        ID,
        "TC16 pt",
        "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
    )?;
    let aad16 = decode_kat_hex(ID, "TC16 aad", "feedfacedeadbeeffeedfacedeadbeefabaddad2")?;

    let c16 = Aes256Gcm::new_from_slice(&key16)
        .map_err(|e| post_fail(ID, format!("TC16 init failed: {e}")))?;
    let out16 = c16
        .encrypt(
            Nonce::from_slice(&iv16),
            Payload {
                msg: &pt16,
                aad: &aad16,
            },
        )
        .map_err(|_| post_fail(ID, "TC16 encrypt failed"))?;
    require_hex_eq(
        ID,
        "NIST SP 800-38D TC16 ciphertext",
        &out16[..pt16.len()],
        "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
    )?;
    require_hex_eq(
        ID,
        "NIST SP 800-38D TC16 GCM tag",
        &out16[pt16.len()..],
        "76fc6ece0f4e1768cddf8853bb2d551b",
    )?;

    let dec16 = c16
        .decrypt(
            Nonce::from_slice(&iv16),
            Payload {
                msg: &out16,
                aad: &aad16,
            },
        )
        .map_err(|_| post_fail(ID, "TC16 decrypt failed"))?;
    require_bytes_eq(ID, "TC16 decrypt roundtrip", &dec16, &pt16)?;

    // Negative tamper tests: AAD, ciphertext, and GCM tag
    let mut bad_aad = aad16.clone();
    bad_aad[0] ^= 0x01;
    require_cond(
        ID,
        "reject tampered AAD",
        c16.decrypt(
            Nonce::from_slice(&iv16),
            Payload {
                msg: &out16,
                aad: &bad_aad,
            },
        )
        .is_err(),
    )?;
    let mut bad_ct = out16.clone();
    bad_ct[5] ^= 0x01;
    require_cond(
        ID,
        "reject tampered ciphertext",
        c16.decrypt(
            Nonce::from_slice(&iv16),
            Payload {
                msg: &bad_ct,
                aad: &aad16,
            },
        )
        .is_err(),
    )?;
    let mut bad_tag = out16.clone();
    let last = bad_tag.len() - 1;
    bad_tag[last] ^= 0x01;
    require_cond(
        ID,
        "reject tampered GCM tag",
        c16.decrypt(
            Nonce::from_slice(&iv16),
            Payload {
                msg: &bad_tag,
                aad: &aad16,
            },
        )
        .is_err(),
    )?;

    let mut kat_h = Blake3Hasher::new();
    kat_h.update(b"post-aes256gcm:");
    kat_h.update(&out13);
    kat_h.update(&out16);

    Ok(CryptoPrimitiveTestResult {
        primitive_id: ID.into(),
        standard: "NIST SP 800-38D".into(),
        passed: true,
        kat_checks: 7,
        elapsed_us: start.elapsed().as_micros() as u64,
        kat_digest_hex: hex_encode(&kat_h.finalize()),
    })
}

/// 7. NIST FIPS 202 `SHA3-256` / `SHA3-512` / `SHAKE128` / `SHAKE256` (official `""` & `"abc"` KATs).
fn kat_fips202_sha3_shake() -> Result<CryptoPrimitiveTestResult> {
    const ID: &str = "fips202_sha3_shake";
    let start = Instant::now();

    let s256_empty = sha3_256(b"");
    let s256_abc = sha3_256(b"abc");
    let s512_empty = sha3_512(b"");
    let s512_abc = sha3_512(b"abc");

    require_hex_eq(
        ID,
        "SHA3-256(\"\")",
        &s256_empty,
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
    )?;
    require_hex_eq(
        ID,
        "SHA3-256(\"abc\")",
        &s256_abc,
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532",
    )?;
    require_hex_eq(
        ID,
        "SHA3-512(\"\")",
        &s512_empty,
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26",
    )?;
    require_hex_eq(
        ID,
        "SHA3-512(\"abc\")",
        &s512_abc,
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0",
    )?;

    let mut x128_empty = [0u8; 32];
    shake128(b"", &mut x128_empty);
    require_hex_eq(
        ID,
        "SHAKE128(\"\", 32)",
        &x128_empty,
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26",
    )?;

    let mut x128_abc = [0u8; 32];
    shake128(b"abc", &mut x128_abc);
    require_hex_eq(
        ID,
        "SHAKE128(\"abc\", 32)",
        &x128_abc,
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8",
    )?;

    let mut x256_empty = [0u8; 64];
    shake256(b"", &mut x256_empty);
    require_hex_eq(
        ID,
        "SHAKE256(\"\", 64)",
        &x256_empty,
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be",
    )?;

    let mut x256_abc = [0u8; 64];
    shake256(b"abc", &mut x256_abc);
    require_hex_eq(
        ID,
        "SHAKE256(\"abc\", 64)",
        &x256_abc,
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4",
    )?;

    let mut kat_h = Blake3Hasher::new();
    kat_h.update(b"post-fips202:");
    kat_h.update(&s256_empty);
    kat_h.update(&s256_abc);
    kat_h.update(&s512_abc);
    kat_h.update(&x128_abc);
    kat_h.update(&x256_abc);

    Ok(CryptoPrimitiveTestResult {
        primitive_id: ID.into(),
        standard: "NIST FIPS 202".into(),
        passed: true,
        kat_checks: 8,
        elapsed_us: start.elapsed().as_micros() as u64,
        kat_digest_hex: hex_encode(&kat_h.finalize()),
    })
}

/// 8. NIST FIPS 180-4 `SHA-512` (official `""`, `"abc"`, & 896-bit KAT digests + streaming consistency).
fn kat_fips180_4_sha512() -> Result<CryptoPrimitiveTestResult> {
    const ID: &str = "fips180_4_sha512";
    let start = Instant::now();

    let h_empty = sha512(b"");
    let h_abc = sha512(b"abc");
    let msg896 = b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu";
    let h_896 = sha512(msg896);

    require_hex_eq(
        ID,
        "SHA-512(\"\")",
        &h_empty,
        "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",
    )?;
    require_hex_eq(
        ID,
        "SHA-512(\"abc\")",
        &h_abc,
        "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
    )?;
    require_hex_eq(
        ID,
        "SHA-512(896-bit NIST message)",
        &h_896,
        "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
    )?;

    // Streaming chunked consistency across 128-byte SHA-512 block boundaries
    let mut streamer = Sha512::new();
    for chunk in msg896.chunks(7) {
        streamer.update(chunk);
    }
    require_bytes_eq(ID, "SHA-512 streaming == one-shot", &streamer.finalize(), &h_896)?;

    let mut kat_h = Blake3Hasher::new();
    kat_h.update(b"post-sha512:");
    kat_h.update(&h_empty);
    kat_h.update(&h_abc);
    kat_h.update(&h_896);

    Ok(CryptoPrimitiveTestResult {
        primitive_id: ID.into(),
        standard: "NIST FIPS 180-4".into(),
        passed: true,
        kat_checks: 4,
        elapsed_us: start.elapsed().as_micros() as u64,
        kat_digest_hex: hex_encode(&kat_h.finalize()),
    })
}

/// 9. RFC 6979 NIST `P-256` & `P-384` ECDSA (Appendix A.2.5 & A.2.6 KAT verification + invalid-signature rejection).
fn kat_ecdsa_p256_p384() -> Result<CryptoPrimitiveTestResult> {
    const ID: &str = "ecdsa_p256_p384";
    let start = Instant::now();

    // RFC 6979 Appendix A.2.6 — NIST P-384 / SHA-384, message = "sample"
    let mut p384_pub = [0u8; 96];
    p384_pub[..48].copy_from_slice(&decode_kat_48(
        ID,
        "P-384 Qx",
        "ec3a4e415b4e19a4568618029f427fa5da9a8bc4ae92e02e06aae5286b300c64def8f0ea9055866064a254515480bc13",
    )?);
    p384_pub[48..].copy_from_slice(&decode_kat_48(
        ID,
        "P-384 Qy",
        "8015d9b72d7d57244ea8ef9ac0c621896708a59367f9dfb9f54ca84b3f1c9db1288b231c3ae0d4fe7344fd2533264720",
    )?);
    let mut p384_sig = [0u8; 96];
    p384_sig[..48].copy_from_slice(&decode_kat_48(
        ID,
        "P-384 r",
        "94edbb92a5ecb8aad4736e56c691916b3f88140666ce9fa73d64c4ea95ad133c81a648152e44acf96e36dd1e80fabe46",
    )?);
    p384_sig[48..].copy_from_slice(&decode_kat_48(
        ID,
        "P-384 s",
        "99ef4aeb15f178cea1fe40db2603138f130e740a19624526203b6351d0a3a94fa329c145786e679e7b82c71a38628ac8",
    )?);

    // Run P-256 KAT, P-384 valid KAT verify, and P-384 invalid-sig rejection concurrently via
    // scoped threads so unoptimized debug POST stays comfortably < 50 ms without skipping any check.
    let (p256_res, p384_valid, p384_bad_rejected) = std::thread::scope(|s| {
        let h_p256 = s.spawn(|| -> Result<([u8; 64], [u8; 64])> {
            let p256_priv = decode_kat_32(
                ID,
                "P-256 privkey",
                "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
            )?;
            let p256_pub = ecdsa_p256_public_key(&p256_priv)
                .map_err(|e| post_fail(ID, format!("P-256 pubkey derive failed: {e}")))?;
            require_hex_eq(
                ID,
                "RFC 6979 A.2.5 P-256 Qx",
                &p256_pub[..32],
                "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
            )?;
            require_hex_eq(
                ID,
                "RFC 6979 A.2.5 P-256 Qy",
                &p256_pub[32..],
                "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
            )?;
            let mut p256_sig = [0u8; 64];
            p256_sig[..32].copy_from_slice(&decode_kat_32(
                ID,
                "P-256 r",
                "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716",
            )?);
            p256_sig[32..].copy_from_slice(&decode_kat_32(
                ID,
                "P-256 s",
                "f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8",
            )?);
            require_cond(
                ID,
                "RFC 6979 A.2.5 P-256 verify",
                ecdsa_p256_verify_sha256(&p256_pub, b"sample", &p256_sig),
            )?;
            let mut bad_p256_sig = p256_sig;
            bad_p256_sig[0] ^= 0x01;
            require_cond(
                ID,
                "P-256 reject flipped signature",
                !ecdsa_p256_verify_sha256(&p256_pub, b"sample", &bad_p256_sig),
            )?;
            require_cond(
                ID,
                "P-256 reject tampered message",
                !ecdsa_p256_verify_sha256(&p256_pub, b"tamper", &p256_sig),
            )?;
            Ok((p256_pub, p256_sig))
        });

        let h_p384_bad = s.spawn(|| {
            let mut bad_p384_sig = p384_sig;
            bad_p384_sig[95] ^= 0x01;
            !ecdsa_p384_verify_sha384(&p384_pub, b"sample", &bad_p384_sig)
        });

        let p384_ok = ecdsa_p384_verify_sha384(&p384_pub, b"sample", &p384_sig);
        let p256_out = h_p256
            .join()
            .map_err(|_| post_fail(ID, "P-256 worker panicked"))?;
        let bad_ok = h_p384_bad
            .join()
            .map_err(|_| post_fail(ID, "P-384 negative worker panicked"))?;
        Ok::<_, DbError>((p256_out?, p384_ok, bad_ok))
    })?;
    let (p256_pub, p256_sig) = p256_res;
    require_cond(ID, "RFC 6979 A.2.6 P-384 verify", p384_valid)?;
    require_cond(ID, "P-384 reject flipped signature", p384_bad_rejected)?;

    let mut kat_h = Blake3Hasher::new();
    kat_h.update(b"post-ecdsa:");
    kat_h.update(&p256_pub);
    kat_h.update(&p256_sig);
    kat_h.update(&p384_pub);
    kat_h.update(&p384_sig);

    Ok(CryptoPrimitiveTestResult {
        primitive_id: ID.into(),
        standard: "RFC 6979 / FIPS 186-5 (P-256 & P-384)".into(),
        passed: true,
        kat_checks: 7,
        elapsed_us: start.elapsed().as_micros() as u64,
        kat_digest_hex: hex_encode(&kat_h.finalize()),
    })
}

/// 10. `BLAKE3` (official BLAKE3-team test vectors across single-chunk & multi-chunk Merkle tree).
fn kat_blake3() -> Result<CryptoPrimitiveTestResult> {
    const ID: &str = "blake3";
    let start = Instant::now();

    let vectors: &[(usize, &str)] = &[
        (
            0,
            "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262",
        ),
        (
            1,
            "2d3adedff11b61f14c886e35afa036736dcd87a74d27b5c1510225d0f592e213",
        ),
        (
            64,
            "4eed7141ea4a5cd4b788606bd23f46e212af9cacebacdc7d1f4c6dc7f2511b98",
        ),
        (
            1024,
            "42214739f095a406f3fc83deb889744ac00df831c10daa55189b5d121c855af7",
        ),
        (
            1025,
            "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444",
        ),
        (
            2048,
            "e776b6028c7cd22a4d0ba182a8bf62205d2ef576467e838ed6f2529b85fba24a",
        ),
    ];

    let mut kat_h = Blake3Hasher::new();
    kat_h.update(b"post-blake3:");
    for &(len, expected) in vectors {
        let input: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let digest = blake3_hash(&input);
        require_hex_eq(ID, &format!("BLAKE3 len={len}"), &digest, expected)?;
        let mut h = Blake3Hasher::new();
        for chunk in input.chunks(73) {
            h.update(chunk);
        }
        require_bytes_eq(
            ID,
            &format!("BLAKE3 streaming len={len}"),
            &h.finalize(),
            &digest,
        )?;
        kat_h.update(&digest);
    }

    Ok(CryptoPrimitiveTestResult {
        primitive_id: ID.into(),
        standard: "BLAKE3".into(),
        passed: true,
        kat_checks: vectors.len() * 2,
        elapsed_us: start.elapsed().as_micros() as u64,
        kat_digest_hex: hex_encode(&kat_h.finalize()),
    })
}

/// 11. `TAE3` All 6 Envelope Cipher Suites (Suites 1–6 roundtrip + wrong-AAD, ciphertext-flip,
///     header-downgrade & wrong-key fail-closed checks).
fn kat_tae3_all_6_cipher_suites() -> Result<CryptoPrimitiveTestResult> {
    const ID: &str = "tae3_all_6_cipher_suites";
    let start = Instant::now();

    let master_key: [u8; 32] = core::array::from_fn(|i| 0xA5u8.wrapping_add(i as u8));
    let wrong_key: [u8; 32] = core::array::from_fn(|i| 0x5Au8.wrapping_add(i as u8));
    let aad = b"trajectdb:post:tae3:aad:v1";
    let wrong_aad = b"trajectdb:post:tae3:aad:v2";
    let plaintext = b"TrajectDB TAE3 Power-On Self-Test payload across all 6 cipher suites";

    let all_suites = [
        (1u32, CipherSuite::Aes256Gcm),
        (2u32, CipherSuite::XChaCha20Poly1305),
        (3u32, CipherSuite::CascadeAes256GcmXChaCha20),
        (4u32, CipherSuite::SivXChaCha20Blake3),
        (5u32, CipherSuite::AppleDataProtectionHybrid),
        (6u32, CipherSuite::PqHybridMlKem768XChaCha20),
    ];

    let mut kat_h = Blake3Hasher::new();
    kat_h.update(b"post-tae3-suites:");

    // Pre-derive PQ hybrid keypairs once for Suite 6 so negative checks stay sub-millisecond
    let pq_kp = PqHybridKeyPair::from_master_key(&master_key);
    let wrong_pq_kp = PqHybridKeyPair::from_master_key(&wrong_key);

    for (kid, suite) in all_suites {
        let suite_name = suite.as_str();
        let sealed = encrypt_aead_with_suite(kid, suite, &master_key, aad, plaintext)
            .map_err(|e| post_fail(ID, format!("{suite_name} encrypt failed: {e}")))?;

        require_cond(
            ID,
            &format!("{suite_name} is_aead_envelope"),
            is_aead_envelope(&sealed),
        )?;
        require_cond(
            ID,
            &format!("{suite_name} envelope_cipher_suite header"),
            envelope_cipher_suite(&sealed) == Some(suite),
        )?;
        require_cond(
            ID,
            &format!("{suite_name} envelope_key_id header"),
            envelope_key_id(&sealed) == Some(kid),
        )?;

        let decrypted = if suite == CipherSuite::PqHybridMlKem768XChaCha20 {
            decrypt_aead_pq_hybrid_with_keypair(&pq_kp, aad, &sealed)
        } else {
            decrypt_aead(&master_key, aad, &sealed)
        }
        .map_err(|e| post_fail(ID, format!("{suite_name} decrypt failed: {e}")))?;
        require_bytes_eq(
            ID,
            &format!("{suite_name} roundtrip plaintext"),
            &decrypted,
            plaintext,
        )?;

        // Fail-closed negative checks: wrong AAD, ciphertext/tag flip, header cipher-id downgrade, wrong key
        let wrong_aad_res = if suite == CipherSuite::PqHybridMlKem768XChaCha20 {
            decrypt_aead_pq_hybrid_with_keypair(&pq_kp, wrong_aad, &sealed)
        } else {
            decrypt_aead(&master_key, wrong_aad, &sealed)
        };
        require_cond(
            ID,
            &format!("{suite_name} wrong-AAD rejected"),
            wrong_aad_res.is_err(),
        )?;
        let mut flipped_tail = sealed.clone();
        let last = flipped_tail.len() - 1;
        flipped_tail[last] ^= 0x01;
        let flipped_res = if suite == CipherSuite::PqHybridMlKem768XChaCha20 {
            decrypt_aead_pq_hybrid_with_keypair(&pq_kp, aad, &flipped_tail)
        } else {
            decrypt_aead(&master_key, aad, &flipped_tail)
        };
        require_cond(
            ID,
            &format!("{suite_name} ciphertext/tag bit-flip rejected"),
            flipped_res.is_err(),
        )?;
        let mut downgraded_hdr = sealed.clone();
        downgraded_hdr[4] = if downgraded_hdr[4] == 1 { 2 } else { 1 };
        require_cond(
            ID,
            &format!("{suite_name} cipher-id header downgrade rejected"),
            decrypt_aead(&master_key, aad, &downgraded_hdr).is_err(),
        )?;
        let wrong_key_res = if suite == CipherSuite::PqHybridMlKem768XChaCha20 {
            decrypt_aead_pq_hybrid_with_keypair(&wrong_pq_kp, aad, &sealed)
        } else {
            decrypt_aead(&wrong_key, aad, &sealed)
        };
        require_cond(
            ID,
            &format!("{suite_name} wrong master key rejected"),
            wrong_key_res.is_err(),
        )?;

        // Bind deterministic suite identity (not randomized ciphertext) into kat_digest
        kat_h.update(&[suite.cipher_id()]);
        kat_h.update(suite_name.as_bytes());
        kat_h.update(&blake3_hash(&decrypted));
    }

    Ok(CryptoPrimitiveTestResult {
        primitive_id: ID.into(),
        standard: "TrajectDB TAE3 Suites 1-6".into(),
        passed: true,
        kat_checks: all_suites.len() * 8,
        elapsed_us: start.elapsed().as_micros() as u64,
        kat_digest_hex: hex_encode(&kat_h.finalize()),
    })
}

/// Execute FIPS 140-3 style Power-On Cryptographic Self-Tests (POST) across ALL 11 cryptographic
/// engines in TrajectDB.
///
/// Runs independent KAT groups concurrently via `std::thread::scope` while preserving canonical
/// deterministic ordering in [`CryptoSelfTestReport::primitives`].
///
/// Strictly **fail-closed**: returns `Err(DbError::Corruption("POST_CRYPTO_FAILURE: ..."))` if
/// ANY Known-Answer Test, Pair-Wise Consistency Test, or negative tamper check fails.
pub fn run_power_on_crypto_self_tests() -> Result<CryptoSelfTestReport> {
    let total_start = Instant::now();
    let executed_at_ns = now_unix_nanos();

    let results = std::thread::scope(|s| -> Result<Vec<CryptoPrimitiveTestResult>> {
        let h_ecdsa = s.spawn(kat_ecdsa_p256_p384);
        let h_mldsa = s.spawn(kat_ml_dsa_65);
        let h_tae3 = s.spawn(kat_tae3_all_6_cipher_suites);

        let r_mlkem = kat_ml_kem_768()?;
        let r_ed25519 = kat_ed25519()?;
        let r_x25519 = kat_x25519()?;
        let r_xchacha = kat_xchacha20_poly1305()?;
        let r_aes = kat_aes_256_gcm()?;
        let r_fips202 = kat_fips202_sha3_shake()?;
        let r_sha512 = kat_fips180_4_sha512()?;
        let r_blake3 = kat_blake3()?;

        let r_mldsa = h_mldsa
            .join()
            .map_err(|_| post_fail("ml_dsa_65", "POST worker thread panicked"))??;
        let r_ecdsa = h_ecdsa
            .join()
            .map_err(|_| post_fail("ecdsa_p256_p384", "POST worker thread panicked"))??;
        let r_tae3 = h_tae3
            .join()
            .map_err(|_| post_fail("tae3_all_6_cipher_suites", "POST worker thread panicked"))??;

        Ok(vec![
            r_mlkem, r_mldsa, r_ed25519, r_x25519, r_xchacha, r_aes, r_fips202, r_sha512, r_ecdsa,
            r_blake3, r_tae3,
        ])
    })?;

    let total_elapsed_us = total_start.elapsed().as_micros() as u64;
    evaluate_self_test_results(results, total_elapsed_us, executed_at_ns)
}

// ── Security Posture Snapshot & Controls Mapping (Strictly ZERO Secrets!) ────────────────────────

/// Active runtime security posture captured inside a [`ComplianceEvidenceBundle`].
///
/// **Invariant:** Contains ONLY non-secret booleans, counters, provider kinds, public audit chain
/// hashes, and `(key_name -> integer_version)` metadata — strictly **ZERO** key material, seeds,
/// passwords, or API keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityPostureSnapshot {
    pub tde_enabled: bool,
    pub pq_tls_enabled: bool,
    pub kms_provider_kind: String,
    /// Reports set this only for successful, explicitly requested quote
    /// verification (`verify_compliance_with_tee`). Older writers reported
    /// attachment alone.
    pub tee_attestation_verified: bool,
    pub audit_chain_head_hash: String,
    pub audit_entries_count: u64,
    pub rls_enabled: bool,
    pub geo_residency_policies_count: usize,
    pub active_key_versions: BTreeMap<String, u32>,
}

impl Default for SecurityPostureSnapshot {
    fn default() -> Self {
        Self {
            tde_enabled: false,
            pq_tls_enabled: false,
            kms_provider_kind: "none".to_string(),
            tee_attestation_verified: false,
            audit_chain_head_hash: crate::security::enterprise::AUDIT_GENESIS_HASH.to_string(),
            audit_entries_count: 0,
            rls_enabled: false,
            geo_residency_policies_count: 0,
            active_key_versions: BTreeMap::new(),
        }
    }
}

impl SecurityPostureSnapshot {
    /// Enforce strict non-secret hygiene on all posture metadata fields before signing.
    pub fn validate_no_secrets(&self) -> Result<()> {
        if self.kms_provider_kind.is_empty() || self.kms_provider_kind.len() > 64 {
            return Err(DbError::InvalidArgument(
                "kms_provider_kind must be 1..=64 ASCII bytes".into(),
            ));
        }
        if !self
            .kms_provider_kind
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(DbError::InvalidArgument(
                "kms_provider_kind contains disallowed characters".into(),
            ));
        }
        if self.audit_chain_head_hash.len() != 64
            || !self
                .audit_chain_head_hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit())
        {
            return Err(DbError::InvalidArgument(
                "audit_chain_head_hash must be a 64-character hex digest".into(),
            ));
        }
        if self.active_key_versions.len() > MAX_ACTIVE_KEY_VERSIONS {
            return Err(DbError::InvalidArgument(format!(
                "active_key_versions exceeds {MAX_ACTIVE_KEY_VERSIONS} entry cap"
            )));
        }
        for (name, &ver) in &self.active_key_versions {
            if name.is_empty() || name.len() > 128 {
                return Err(DbError::InvalidArgument(
                    "active_key_versions key name must be 1..=128 bytes".into(),
                ));
            }
            if !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
            {
                return Err(DbError::InvalidArgument(format!(
                    "active_key_versions key name '{name}' contains disallowed characters"
                )));
            }
            if ver == 0 {
                return Err(DbError::InvalidArgument(format!(
                    "active_key_versions key '{name}' must have version >= 1"
                )));
            }
        }
        Ok(())
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("tde_enabled".into(), JsonValue::Bool(self.tde_enabled));
        m.insert(
            "pq_tls_enabled".into(),
            JsonValue::Bool(self.pq_tls_enabled),
        );
        m.insert(
            "kms_provider_kind".into(),
            JsonValue::String(self.kms_provider_kind.clone()),
        );
        m.insert(
            "tee_attestation_verified".into(),
            JsonValue::Bool(self.tee_attestation_verified),
        );
        m.insert(
            "audit_chain_head_hash".into(),
            JsonValue::String(self.audit_chain_head_hash.clone()),
        );
        m.insert(
            "audit_entries_count".into(),
            u64_to_json(self.audit_entries_count),
        );
        m.insert("rls_enabled".into(), JsonValue::Bool(self.rls_enabled));
        m.insert(
            "geo_residency_policies_count".into(),
            JsonValue::Int(self.geo_residency_policies_count as i64),
        );
        let mut kv_obj = BTreeMap::new();
        for (k, &v) in &self.active_key_versions {
            kv_obj.insert(k.clone(), JsonValue::Int(v as i64));
        }
        m.insert("active_key_versions".into(), JsonValue::Object(kv_obj));
        JsonValue::Object(m)
    }

    pub fn from_json_value(v: &JsonValue) -> Result<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DbError::InvalidArgument("SecurityPostureSnapshot must be JSON object".into())
        })?;
        reject_unknown_fields(
            obj,
            &[
                "tde_enabled",
                "pq_tls_enabled",
                "kms_provider_kind",
                "tee_attestation_verified",
                "audit_chain_head_hash",
                "audit_entries_count",
                "rls_enabled",
                "geo_residency_policies_count",
                "active_key_versions",
            ],
            "security_posture",
        )?;
        let tde_enabled = require_bool_field(obj, "tde_enabled", "security_posture")?;
        let pq_tls_enabled = require_bool_field(obj, "pq_tls_enabled", "security_posture")?;
        let kms_provider_kind =
            require_bounded_str(obj, "kms_provider_kind", "security_posture")?.to_string();
        let tee_attestation_verified =
            require_bool_field(obj, "tee_attestation_verified", "security_posture")?;
        let audit_chain_head_hash =
            require_bounded_str(obj, "audit_chain_head_hash", "security_posture")?.to_string();
        let audit_entries_count =
            require_u64_field(obj, "audit_entries_count", "security_posture")?;
        let rls_enabled = require_bool_field(obj, "rls_enabled", "security_posture")?;
        let geo_residency_policies_count =
            require_u64_field(obj, "geo_residency_policies_count", "security_posture")? as usize;
        let kv_map = obj
            .get("active_key_versions")
            .and_then(|x| x.as_object())
            .ok_or_else(|| {
                DbError::InvalidArgument(
                    "security_posture missing 'active_key_versions' object".into(),
                )
            })?;
        if kv_map.len() > MAX_ACTIVE_KEY_VERSIONS {
            return Err(DbError::InvalidArgument(
                "active_key_versions exceeds limit".into(),
            ));
        }
        let mut active_key_versions = BTreeMap::new();
        for (k, val) in kv_map {
            let ver = val.as_u64().ok_or_else(|| {
                DbError::InvalidArgument(format!(
                    "active_key_versions['{k}'] must be non-negative integer"
                ))
            })?;
            let ver_u32 = u32::try_from(ver).map_err(|_| {
                DbError::InvalidArgument(format!("active_key_versions['{k}'] overflows u32"))
            })?;
            active_key_versions.insert(k.clone(), ver_u32);
        }
        let snap = Self {
            tde_enabled,
            pq_tls_enabled,
            kms_provider_kind,
            tee_attestation_verified,
            audit_chain_head_hash,
            audit_entries_count,
            rls_enabled,
            geo_residency_policies_count,
            active_key_versions,
        };
        snap.validate_no_secrets()?;
        Ok(snap)
    }
}

/// Auditor-facing control mapping entry inside [`ComplianceEvidenceBundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceControlAssessment {
    pub framework: String,
    pub control_id: String,
    pub title: String,
    pub status: String,
    pub evidence: String,
}

impl ComplianceControlAssessment {
    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("framework".into(), JsonValue::String(self.framework.clone()));
        m.insert(
            "control_id".into(),
            JsonValue::String(self.control_id.clone()),
        );
        m.insert("title".into(), JsonValue::String(self.title.clone()));
        m.insert("status".into(), JsonValue::String(self.status.clone()));
        m.insert("evidence".into(), JsonValue::String(self.evidence.clone()));
        JsonValue::Object(m)
    }

    pub fn from_json_value(v: &JsonValue) -> Result<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DbError::InvalidArgument("ComplianceControlAssessment must be JSON object".into())
        })?;
        reject_unknown_fields(
            obj,
            &["framework", "control_id", "title", "status", "evidence"],
            "controls[]",
        )?;
        Ok(Self {
            framework: require_bounded_str(obj, "framework", "control")?.to_string(),
            control_id: require_bounded_str(obj, "control_id", "control")?.to_string(),
            title: require_bounded_str(obj, "title", "control")?.to_string(),
            status: require_bounded_str(obj, "status", "control")?.to_string(),
            evidence: require_bounded_str(obj, "evidence", "control")?.to_string(),
        })
    }
}

/// Compute truthful compliance control assessments for SOC 2, GDPR, EU AI Act, and NIST PQ
/// based on the verified [`CryptoSelfTestReport`] and active [`SecurityPostureSnapshot`].
pub fn evaluate_compliance_controls(
    report: &CryptoSelfTestReport,
    posture: &SecurityPostureSnapshot,
) -> Vec<ComplianceControlAssessment> {
    let post_ok = report.all_passed && report.passed_count == POST_PRIMITIVE_COUNT;
    let kms_active = posture.kms_provider_kind != "none" && !posture.kms_provider_kind.is_empty();

    let soc2_cc61_status = if post_ok && posture.tde_enabled && posture.rls_enabled {
        "satisfied"
    } else if post_ok && (posture.tde_enabled || posture.rls_enabled) {
        "partial"
    } else {
        "advisory"
    };

    let soc2_cc67_status = if post_ok && posture.pq_tls_enabled {
        "satisfied"
    } else if post_ok {
        "partial"
    } else {
        "advisory"
    };

    // Local receipts cannot establish removal from retained backup copies.
    let gdpr_art17_status = if post_ok && posture.tde_enabled {
        "partial"
    } else {
        "advisory"
    };

    let gdpr_art32_status = if post_ok && posture.tde_enabled && kms_active {
        "satisfied"
    } else if post_ok && (posture.tde_enabled || kms_active) {
        "partial"
    } else {
        "advisory"
    };

    let eu_ai_art12_status = if post_ok && posture.audit_entries_count > 0 {
        "satisfied"
    } else if post_ok {
        "partial"
    } else {
        "advisory"
    };

    let nist_pq_status = if post_ok && posture.pq_tls_enabled {
        "satisfied"
    } else if post_ok {
        "partial"
    } else {
        "advisory"
    };

    vec![
        ComplianceControlAssessment {
            framework: "SOC 2".into(),
            control_id: "CC6.1".into(),
            title: "Logical Access Controls & Encryption at Rest".into(),
            status: soc2_cc61_status.into(),
            evidence: format!(
                "POST={}/{}, tde_enabled={}, rls_enabled={}, kms_provider={}",
                report.passed_count,
                report.total_count,
                posture.tde_enabled,
                posture.rls_enabled,
                posture.kms_provider_kind
            ),
        },
        ComplianceControlAssessment {
            framework: "SOC 2".into(),
            control_id: "CC6.7".into(),
            title: "Transmission Security & Cryptographic Integrity".into(),
            status: soc2_cc67_status.into(),
            evidence: format!(
                "pq_tls_enabled={}, tae3_6_suites_verified={}, tee_attestation_verified={}",
                posture.pq_tls_enabled, post_ok, posture.tee_attestation_verified
            ),
        },
        ComplianceControlAssessment {
            framework: "GDPR".into(),
            control_id: "Art. 17".into(),
            title: "Right to Erasure and Local Named-Key Retirement".into(),
            status: gdpr_art17_status.into(),
            evidence: format!(
                "tde_enabled={}, active_named_keys={}, geo_residency_policies={}. Local retirement reserves the name. Retained pre-shred backups still hold the sealed key. Backup expiry and separately held FROM SECRET inputs are unverified.",
                posture.tde_enabled,
                posture.active_key_versions.len(),
                posture.geo_residency_policies_count
            ),
        },
        ComplianceControlAssessment {
            framework: "GDPR".into(),
            control_id: "Art. 32".into(),
            title: "Security of Processing, Key Versioning & Immutable Audit Chain".into(),
            status: gdpr_art32_status.into(),
            evidence: format!(
                "tde_enabled={}, kms_provider={}, audit_entries={}, audit_head_prefix={}",
                posture.tde_enabled,
                posture.kms_provider_kind,
                posture.audit_entries_count,
                &posture.audit_chain_head_hash[..16.min(posture.audit_chain_head_hash.len())]
            ),
        },
        ComplianceControlAssessment {
            framework: "EU AI Act".into(),
            control_id: "Art. 12".into(),
            title: "Automatic Record-Keeping & Tamper-Evident Merkle-DAG Audit Trails".into(),
            status: eu_ai_art12_status.into(),
            evidence: format!(
                "audit_entries={}, hybrid_pq_attestation=ML-DSA-65+Ed25519, tee_verified={}",
                posture.audit_entries_count, posture.tee_attestation_verified
            ),
        },
        ComplianceControlAssessment {
            framework: "NIST SP 800-208 / FIPS 203-204".into(),
            control_id: "FIPS-203-204-POST".into(),
            title: "Post-Quantum ML-KEM-768, ML-DSA-65 & Power-On Crypto Self-Tests".into(),
            status: nist_pq_status.into(),
            evidence: format!(
                "all_11_kats_passed={}, total_post_us={}, pq_tls_x25519mlkem768={}",
                post_ok, report.total_elapsed_us, posture.pq_tls_enabled
            ),
        },
    ]
}

// ── Offline-Verifiable Signed Compliance Evidence Bundle ─────────────────────────────────────────

/// Default list of Post-Quantum cryptographic suites enabled in TrajectDB builds.
pub fn default_pq_suites_enabled() -> Vec<String> {
    vec![
        "ML-KEM-768 (NIST FIPS 203)".to_string(),
        "ML-DSA-65 (NIST FIPS 204)".to_string(),
        "Hybrid ML-DSA-65 + Ed25519 Offline Attestation".to_string(),
        "X25519MLKEM768 (IETF TLS 1.3 0x11ec)".to_string(),
        "TAE3 Suite 6 (PQ_HYBRID_MLKEM768_XCHACHA20)".to_string(),
    ]
}

/// Machine-readable, auditor-ready Compliance Evidence Bundle attested with a dual hybrid
/// Post-Quantum signature (`ML-DSA-65 + Ed25519`) verifiable 100% offline with zero server secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ComplianceEvidenceBundle {
    pub bundle_version: String,
    pub bundle_id: String,
    pub generated_at_ns: u64,
    pub trajectdb_version: String,
    // Only for reproducing the signed bytes of archived v1 evidence. The old
    // producer did not measure this value. Never include it in new evidence.
    legacy_cve_count: Option<u32>,
    pub pure_rust_crypto_primitives: usize,
    pub pq_suites_enabled: Vec<String>,
    pub crypto_self_test: CryptoSelfTestReport,
    pub security_posture: SecurityPostureSnapshot,
    pub controls: Vec<ComplianceControlAssessment>,
    pub bundle_digest: String,
    pub signer_key_id: String,
    pub signature: HybridPqSignature,
}

impl ComplianceEvidenceBundle {
    /// Build canonical unsigned payload JSON covered by `bundle_digest` and the hybrid signature.
    pub fn canonical_payload_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "bundle_version".into(),
            JsonValue::String(self.bundle_version.clone()),
        );
        m.insert("bundle_id".into(), JsonValue::String(self.bundle_id.clone()));
        m.insert("generated_at_ns".into(), u64_to_json(self.generated_at_ns));
        m.insert(
            "trajectdb_version".into(),
            JsonValue::String(self.trajectdb_version.clone()),
        );
        if self.bundle_version == LEGACY_COMPLIANCE_BUNDLE_VERSION
            && let Some(count) = self.legacy_cve_count
        {
            m.insert("external_crypto_cves".into(), JsonValue::Int(i64::from(count)));
        }
        m.insert(
            "pure_rust_crypto_primitives".into(),
            JsonValue::Int(self.pure_rust_crypto_primitives as i64),
        );
        m.insert(
            "pq_suites_enabled".into(),
            JsonValue::Array(
                self.pq_suites_enabled
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
        m.insert(
            "crypto_self_test".into(),
            self.crypto_self_test.to_json_value(),
        );
        m.insert(
            "security_posture".into(),
            self.security_posture.to_json_value(),
        );
        m.insert(
            "controls".into(),
            JsonValue::Array(self.controls.iter().map(|c| c.to_json_value()).collect()),
        );
        JsonValue::Object(m)
    }

    /// Compute the 32-byte domain-separated BLAKE3-256 digest over all payload fields.
    pub fn compute_canonical_digest(&self) -> [u8; 32] {
        let canonical = self.canonical_payload_json_value().to_canonical_string();
        let mut h = Blake3Hasher::new();
        h.update(b"tdb-compliance-bundle-v1\0");
        h.update(&(canonical.len() as u64).to_le_bytes());
        h.update(canonical.as_bytes());
        h.finalize()
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut obj = match self.canonical_payload_json_value() {
            JsonValue::Object(m) => m,
            _ => BTreeMap::new(),
        };
        obj.insert(
            "bundle_digest".into(),
            JsonValue::String(self.bundle_digest.clone()),
        );
        obj.insert(
            "signer_key_id".into(),
            JsonValue::String(self.signer_key_id.clone()),
        );
        obj.insert("signature".into(), self.signature.to_json_value());
        JsonValue::Object(obj)
    }

    pub fn to_json(&self) -> String {
        self.to_json_value().to_canonical_string()
    }

    pub fn from_json_value(v: &JsonValue) -> Result<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DbError::InvalidArgument("ComplianceEvidenceBundle must be JSON object".into())
        })?;
        let bundle_version =
            require_bounded_str(obj, "bundle_version", "compliance_bundle")?.to_string();
        let bundle_id = require_bounded_str(obj, "bundle_id", "compliance_bundle")?.to_string();
        let generated_at_ns = require_u64_field(obj, "generated_at_ns", "compliance_bundle")?;
        let trajectdb_version =
            require_bounded_str(obj, "trajectdb_version", "compliance_bundle")?.to_string();
        let legacy_cve_count = if bundle_version == LEGACY_COMPLIANCE_BUNDLE_VERSION {
            let count = require_u64_field(obj, "external_crypto_cves", "compliance_bundle")?;
            Some(u32::try_from(count).map_err(|_| {
                DbError::InvalidArgument("external_crypto_cves overflows u32".into())
            })?)
        } else {
            // Do not silently accept the retired claim as unsigned metadata.
            if obj.contains_key("external_crypto_cves") {
                return Err(DbError::InvalidArgument(
                    "external_crypto_cves is only valid in legacy compliance evidence".into(),
                ));
            }
            None
        };
        if bundle_version == LEGACY_COMPLIANCE_BUNDLE_VERSION {
            reject_unknown_fields(
                obj,
                &[
                    "bundle_version",
                    "bundle_id",
                    "generated_at_ns",
                    "trajectdb_version",
                    "external_crypto_cves",
                    "pure_rust_crypto_primitives",
                    "pq_suites_enabled",
                    "crypto_self_test",
                    "security_posture",
                    "controls",
                    "bundle_digest",
                    "signer_key_id",
                    "signature",
                ],
                "compliance_bundle",
            )?;
        } else {
            reject_unknown_fields(
                obj,
                &[
                    "bundle_version",
                    "bundle_id",
                    "generated_at_ns",
                    "trajectdb_version",
                    "pure_rust_crypto_primitives",
                    "pq_suites_enabled",
                    "crypto_self_test",
                    "security_posture",
                    "controls",
                    "bundle_digest",
                    "signer_key_id",
                    "signature",
                ],
                "compliance_bundle",
            )?;
        }
        let pure_rust_crypto_primitives =
            require_u64_field(obj, "pure_rust_crypto_primitives", "compliance_bundle")? as usize;

        let suites_arr = obj
            .get("pq_suites_enabled")
            .and_then(|x| x.as_array())
            .ok_or_else(|| {
                DbError::InvalidArgument("compliance_bundle missing 'pq_suites_enabled'".into())
            })?;
        if suites_arr.len() > MAX_CONTROL_ENTRIES {
            return Err(DbError::InvalidArgument(
                "pq_suites_enabled exceeds limit".into(),
            ));
        }
        let mut pq_suites_enabled = Vec::with_capacity(suites_arr.len());
        for s in suites_arr {
            let st = s.as_str().ok_or_else(|| {
                DbError::InvalidArgument("pq_suites_enabled elements must be strings".into())
            })?;
            if st.len() > MAX_META_STR_LEN {
                return Err(DbError::InvalidArgument(
                    "pq_suites_enabled entry exceeds length limit".into(),
                ));
            }
            pq_suites_enabled.push(st.to_string());
        }

        let crypto_self_test = CryptoSelfTestReport::from_json_value(
            obj.get("crypto_self_test").ok_or_else(|| {
                DbError::InvalidArgument("compliance_bundle missing 'crypto_self_test'".into())
            })?,
        )?;
        let security_posture = SecurityPostureSnapshot::from_json_value(
            obj.get("security_posture").ok_or_else(|| {
                DbError::InvalidArgument("compliance_bundle missing 'security_posture'".into())
            })?,
        )?;

        let controls_arr = obj
            .get("controls")
            .and_then(|x| x.as_array())
            .ok_or_else(|| {
                DbError::InvalidArgument("compliance_bundle missing 'controls'".into())
            })?;
        if controls_arr.len() > MAX_CONTROL_ENTRIES {
            return Err(DbError::InvalidArgument("controls exceeds limit".into()));
        }
        let mut controls = Vec::with_capacity(controls_arr.len());
        for c in controls_arr {
            controls.push(ComplianceControlAssessment::from_json_value(c)?);
        }

        let bundle_digest =
            require_bounded_str(obj, "bundle_digest", "compliance_bundle")?.to_string();
        let signer_key_id =
            require_bounded_str(obj, "signer_key_id", "compliance_bundle")?.to_string();
        let signature = HybridPqSignature::from_json_value_strict(obj.get("signature").ok_or_else(
            || DbError::InvalidArgument("compliance_bundle missing 'signature'".into()),
        )?)?;

        Ok(Self {
            bundle_version,
            bundle_id,
            generated_at_ns,
            trajectdb_version,
            legacy_cve_count,
            pure_rust_crypto_primitives,
            pq_suites_enabled,
            crypto_self_test,
            security_posture,
            controls,
            bundle_digest,
            signer_key_id,
            signature,
        })
    }

    pub fn from_json(s: &str) -> Result<Self> {
        if s.len() > MAX_COMPLIANCE_BUNDLE_JSON_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "ComplianceEvidenceBundle JSON exceeds {MAX_COMPLIANCE_BUNDLE_JSON_BYTES} byte limit"
            )));
        }
        let v = json::parse(s)?;
        Self::from_json_value(&v)
    }
}

/// Run Power-On Crypto Self-Tests (fail-closed) and generate an offline-verifiable
/// dual hybrid signed [`ComplianceEvidenceBundle`] (`ML-DSA-65 + Ed25519`).
pub fn generate_compliance_evidence_bundle(
    posture: SecurityPostureSnapshot,
    signing_key: &HybridPqSigningKey,
) -> Result<ComplianceEvidenceBundle> {
    let report = run_power_on_crypto_self_tests()?;
    sign_compliance_evidence_bundle(report, posture, signing_key)
}

/// Assemble and sign a [`ComplianceEvidenceBundle`] from an already-executed
/// [`CryptoSelfTestReport`] and [`SecurityPostureSnapshot`].
///
/// Strictly **fail-closed**: refuses to sign if `crypto_self_test.verify_integrity()` is false
/// or if `posture.validate_no_secrets()` fails!
pub fn sign_compliance_evidence_bundle(
    crypto_self_test: CryptoSelfTestReport,
    security_posture: SecurityPostureSnapshot,
    signing_key: &HybridPqSigningKey,
) -> Result<ComplianceEvidenceBundle> {
    if !crypto_self_test.verify_integrity() {
        return Err(post_fail(
            "compliance_bundle",
            "refusing to sign compliance bundle with failed or tampered POST report",
        ));
    }
    security_posture.validate_no_secrets()?;

    let generated_at_ns = now_unix_nanos();
    let controls = evaluate_compliance_controls(&crypto_self_test, &security_posture);

    // Deterministic unique bundle ID derived from timestamp + POST digest + audit chain head
    let mut id_h = Blake3Hasher::new();
    id_h.update(b"tdb-compliance-id-v1\0");
    id_h.update(&generated_at_ns.to_le_bytes());
    id_h.update(crypto_self_test.report_digest.as_bytes());
    id_h.update(security_posture.audit_chain_head_hash.as_bytes());
    let id_bytes = id_h.finalize();
    let bundle_id = format!("tdb-ceb-{}", hex_encode(&id_bytes[..16]));

    let mut bundle = ComplianceEvidenceBundle {
        bundle_version: COMPLIANCE_BUNDLE_VERSION.to_string(),
        bundle_id,
        generated_at_ns,
        trajectdb_version: env!("CARGO_PKG_VERSION").to_string(),
        legacy_cve_count: None,
        pure_rust_crypto_primitives: POST_PRIMITIVE_COUNT,
        pq_suites_enabled: default_pq_suites_enabled(),
        crypto_self_test,
        security_posture,
        controls,
        bundle_digest: String::new(),
        signer_key_id: signing_key.key_id(),
        signature: HybridPqSignature {
            ed25519_sig: [0u8; 64],
            mldsa65_sig: Vec::new(),
        },
    };

    let digest_bytes = bundle.compute_canonical_digest();
    bundle.bundle_digest = hex_encode(&digest_bytes);
    bundle.signature = signing_key.sign(DOMAIN_COMPLIANCE_EVIDENCE, &digest_bytes)?;
    Ok(bundle)
}

/// Verify a [`ComplianceEvidenceBundle`] **100% offline** using ONLY the auditor's pinned
/// public [`HybridPqVerifyingKey`] (`ML-DSA-65 + Ed25519`, zero server secrets required!).
///
/// Returns `Ok(true)` ONLY when:
/// 1. The schema matches current or archived evidence. A v1 signature attests
///    to historical bytes, not to an independent advisory assessment.
/// 2. `security_posture` passes strict zero-secret schema validation
/// 3. `crypto_self_test.verify_integrity()` passes (all 11 KATs passed & `report_digest` matches)
/// 4. `bundle_digest` matches the recomputed canonical BLAKE3-256 digest of every payload field
/// 5. `signer_key_id` matches `public_key.key_id()` in constant time
/// 6. BOTH the RFC 8032 `Ed25519` AND NIST FIPS 204 `ML-DSA-65` signatures verify cleanly!
///
/// Any 1-byte tamper of ANY field or signature returns `Ok(false)`.
pub fn verify_compliance_bundle(
    bundle: &ComplianceEvidenceBundle,
    public_key: &HybridPqVerifyingKey,
) -> Result<bool> {
    if !matches!(
        (bundle.bundle_version.as_str(), bundle.legacy_cve_count),
        (COMPLIANCE_BUNDLE_VERSION, None) | (LEGACY_COMPLIANCE_BUNDLE_VERSION, Some(_))
    ) {
        return Ok(false);
    }
    if bundle.security_posture.validate_no_secrets().is_err() {
        return Ok(false);
    }
    if !bundle.crypto_self_test.verify_integrity() {
        return Ok(false);
    }
    let expected_digest_bytes = bundle.compute_canonical_digest();
    let expected_digest_hex = hex_encode(&expected_digest_bytes);
    if !ct_bytes_eq(
        bundle.bundle_digest.as_bytes(),
        expected_digest_hex.as_bytes(),
    ) {
        return Ok(false);
    }
    let expected_key_id = public_key.key_id();
    if !ct_bytes_eq(bundle.signer_key_id.as_bytes(), expected_key_id.as_bytes()) {
        return Ok(false);
    }
    Ok(public_key.verify(
        DOMAIN_COMPLIANCE_EVIDENCE,
        &expected_digest_bytes,
        &bundle.signature,
    ))
}

/// Strict error-returning wrapper around [`verify_compliance_bundle`].
pub fn verify_compliance_bundle_strict(
    bundle: &ComplianceEvidenceBundle,
    public_key: &HybridPqVerifyingKey,
) -> Result<()> {
    if verify_compliance_bundle(bundle, public_key)? {
        Ok(())
    } else {
        Err(DbError::PermissionDenied(
            "ComplianceEvidenceBundle offline hybrid PQ verification failed".into(),
        ))
    }
}

/// Parse an untrusted compliance bundle JSON document and verify it 100% offline.
pub fn verify_compliance_bundle_json(
    bundle_json: &str,
    public_key: &HybridPqVerifyingKey,
) -> Result<bool> {
    let bundle = ComplianceEvidenceBundle::from_json(bundle_json)?;
    verify_compliance_bundle(&bundle, public_key)
}

/// Signature scheme label included in `/api/v1/security/compliance-report` envelopes.
pub const COMPLIANCE_SIGNATURE_SCHEME: &str = "ML-DSA-65+Ed25519";

/// Build the canonical unsigned top-level summary fields of a `/api/v1/security/compliance-report`
/// HTTP envelope from a verified [`ComplianceEvidenceBundle`].
pub fn canonical_compliance_envelope_fields(
    bundle: &ComplianceEvidenceBundle,
) -> BTreeMap<String, JsonValue> {
    let mut m = BTreeMap::new();
    m.insert(
        "all_passed".into(),
        JsonValue::Bool(bundle.crypto_self_test.all_passed),
    );
    m.insert(
        "primitives_tested".into(),
        JsonValue::Int(bundle.crypto_self_test.total_count as i64),
    );
    m.insert(
        "passed_count".into(),
        JsonValue::Int(bundle.crypto_self_test.passed_count as i64),
    );
    m.insert(
        "elapsed_us".into(),
        JsonValue::Int(bundle.crypto_self_test.total_elapsed_us as i64),
    );
    m.insert(
        "report_digest".into(),
        JsonValue::String(bundle.crypto_self_test.report_digest.clone()),
    );
    m.insert("bundle_id".into(), JsonValue::String(bundle.bundle_id.clone()));
    m.insert(
        "bundle_digest".into(),
        JsonValue::String(bundle.bundle_digest.clone()),
    );
    m.insert(
        "signer_key_id".into(),
        JsonValue::String(bundle.signer_key_id.clone()),
    );
    m.insert(
        "signature_scheme".into(),
        JsonValue::String(COMPLIANCE_SIGNATURE_SCHEME.into()),
    );
    m.insert(
        "controls_count".into(),
        JsonValue::Int(bundle.controls.len() as i64),
    );
    m
}

/// Validate every unsigned top-level field of a `/api/v1/security/compliance-report` envelope
/// against the parsed [`ComplianceEvidenceBundle`]. Rejects any unexpected or mismatched
/// top-level field fail-closed.
pub fn validate_compliance_envelope_fields(
    envelope: &JsonValue,
    bundle: &ComplianceEvidenceBundle,
) -> Result<JsonValue> {
    let JsonValue::Object(map) = envelope else {
        return Err(DbError::InvalidArgument(
            "compliance verification failed: envelope must be a JSON object".into(),
        ));
    };
    if !map.contains_key("bundle") {
        return Err(DbError::InvalidArgument(
            "compliance verification failed: envelope missing signed 'bundle' object".into(),
        ));
    }
    let mut expected = canonical_compliance_envelope_fields(bundle);
    for (k, v) in map {
        if k == "bundle" {
            continue;
        }
        let Some(exp) = expected.get(k) else {
            return Err(DbError::InvalidArgument(format!(
                "compliance verification failed: unexpected unsigned top-level envelope field '{k}'"
            )));
        };
        if v != exp {
            return Err(DbError::InvalidArgument(format!(
                "compliance verification failed: unsigned top-level envelope field '{k}' does not match verified signed bundle (envelope={}, signed_bundle={})",
                v.to_canonical_string(),
                exp.to_canonical_string()
            )));
        }
    }
    expected.insert("bundle".into(), bundle.to_json_value());
    Ok(JsonValue::Object(expected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_post_all_11_primitives_and_fail_closed() {
        let report = run_power_on_crypto_self_tests().expect("all 11 POST KATs must pass");
        assert!(report.all_passed);
        assert_eq!(report.passed_count, 11);
        assert_eq!(report.total_count, 11);
        assert_eq!(report.primitives.len(), 11);
        assert!(report.verify_integrity());

        // Fail-closed check when any primitive reports passed = false
        let mut tampered = report.primitives.clone();
        tampered[0].passed = false;
        let err = evaluate_self_test_results(tampered, 100, 1).unwrap_err();
        assert!(
            err.to_string().contains("POST_CRYPTO_FAILURE"),
            "expected POST_CRYPTO_FAILURE, got {err}"
        );
    }

    #[test]
    fn test_compliance_bundle_sign_verify_offline_and_tamper() {
        let sk = HybridPqSigningKey::from_master_seed(&[0x42u8; 32]);
        let vk = sk.verifying_key().clone();
        let mut posture = SecurityPostureSnapshot {
            tde_enabled: true,
            pq_tls_enabled: true,
            kms_provider_kind: "kmip_hsm".into(),
            tee_attestation_verified: true,
            audit_entries_count: 42,
            rls_enabled: true,
            geo_residency_policies_count: 3,
            ..SecurityPostureSnapshot::default()
        };
        posture.active_key_versions.insert("eu_pii".into(), 2);

        let bundle = generate_compliance_evidence_bundle(posture, &sk).unwrap();
        assert!(verify_compliance_bundle(&bundle, &vk).unwrap());

        let json_str = bundle.to_json();
        assert!(verify_compliance_bundle_json(&json_str, &vk).unwrap());

        // Tamper 1 field -> MUST reject!
        let mut bad = bundle.clone();
        bad.security_posture.audit_entries_count += 1;
        assert!(!verify_compliance_bundle(&bad, &vk).unwrap());
    }
}
