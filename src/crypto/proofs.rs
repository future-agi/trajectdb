//! Trace inclusion proofs and signed local key retirement receipts.
//! Offline verification covers the recorded event. Pre-shred backups and
//! independently retained FROM SECRET inputs remain outside its scope.
//!
//! Cryptographic design:
//! - **Domain-Separated Binary BLAKE3 Merkle Trees** (`\x00` leaf prefix, `\x01` internal node
//!   prefix, RFC 6962-style unpaired-node promotion — immune to second-preimage and
//!   CVE-2012-2459 duplicate-last-leaf malleability).
//! - **Quantum-Resistant Hybrid Attestation Tags** combining keyed `SHA3-256` (NIST FIPS 202)
//!   and keyed `BLAKE3-256` with constant-time tag verification.
//! - **Canonical JSON Serialization** (`to_json()` / `from_json()`) for deterministic offline
//!   auditing, SQL (`PROVE TRACE`, `PROVE ERASURE`, `VERIFY PROOF`), and REST/gRPC APIs.

use std::collections::BTreeMap;

use crate::codec::base64::{hex_decode, hex_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::blake3::Blake3Hasher;
use crate::crypto::ed25519::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SEED_LEN, ED25519_SIGNATURE_LEN, Ed25519Signature,
    Ed25519SigningKey, Ed25519VerifyingKey,
};
use crate::crypto::mldsa65::{
    MLDSA65_PK_LEN, MLDSA65_SEED_LEN, MLDSA65_SIG_LEN, MLDSA65_SK_LEN, MlDsa65KeyPair,
    MlDsa65PublicKey, MlDsa65SecretKey,
};
use crate::crypto::mlkem768::{Shake256Xof, sha3_256};
use crate::crypto::xchacha20::zeroize_bytes;
use crate::error::{DbError, Result};

/// Canonical schema version for [`TraceInclusionProof`].
pub const INCLUSION_PROOF_VERSION: &str = "tdb-merkle-inclusion-v1";
/// Canonical schema version for [`CryptoErasureProof`].
pub const ERASURE_PROOF_VERSION: &str = "tdb-crypto-erasure-v1";
/// Canonical schema version for serialized [`HybridPqVerifyingKey`].
pub const HYBRID_PQ_PK_VERSION: &str = "tdb-pq-pk-v1";
/// Canonical schema version & FIPS 204 context prefix for [`HybridPqSignature`].
pub const HYBRID_PQ_SIG_VERSION: &str = "tdb-hybrid-sig-v1";
/// Raw serialized byte length of [`HybridPqVerifyingKey`] (`32 + 1952 = 1984`).
pub const HYBRID_PQ_PK_LEN: usize = ED25519_PUBLIC_KEY_LEN + MLDSA65_PK_LEN;
/// Raw serialized byte length of [`HybridPqSigningKey`] (`32 + 4032 = 4064`).
pub const HYBRID_PQ_SK_LEN: usize = ED25519_SEED_LEN + MLDSA65_SK_LEN;
/// Raw serialized byte length of [`HybridPqSignature`] (`64 + 3309 = 3373`).
pub const HYBRID_PQ_SIG_LEN: usize = ED25519_SIGNATURE_LEN + MLDSA65_SIG_LEN;
/// Maximum domain label length accepted for hybrid PQ signatures (keeps FIPS 204 `ctx <= 255 B`).
pub const MAX_HYBRID_DOMAIN_LABEL_LEN: usize = 200;
/// Domain separation label for offline-verifiable [`TraceInclusionProof`] signatures.
pub const DOMAIN_TRACE_INCLUSION: &str = "trace-inclusion-v1";
/// Domain separation label for offline-verifiable [`CryptoErasureProof`] signatures.
pub const DOMAIN_CRYPTO_ERASURE: &str = "crypto-erasure-v1";
/// Domain separation label for asymmetric edge flight-recorder OTA policy signatures.
pub const DOMAIN_FLIGHT_TRIGGER_POLICY: &str = "flight-trigger-policy-v1";

/// Maximum serialized proof JSON size accepted by `from_json` (256 KiB DoS cap).
pub const MAX_PROOF_JSON_BYTES: usize = 256 * 1024;
/// Maximum number of Merkle sibling hashes accepted in an inclusion proof (depth <= 64).
pub const MAX_MERKLE_SIBLINGS: usize = 64;
/// Maximum number of `affected_tables` accepted in a crypto-erasure proof.
pub const MAX_ERASURE_AFFECTED_TABLES: usize = 4096;
/// Maximum number of `affected_shard_ids` accepted in a crypto-erasure proof.
pub const MAX_ERASURE_SHARD_IDS: usize = 4096;
/// Maximum byte length of string metadata fields in proof JSON.
pub const MAX_PROOF_STR_LEN: usize = 512;

// ── Constant-Time & Encoding Helpers ─────────────────────────────────────────────────────────────

#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= core::hint::black_box(a[i] ^ b[i]);
    }
    core::hint::black_box(diff) == 0
}

/// Maximum exact integer representable losslessly in IEEE-754 double-precision JSON numbers
/// (`Number.MAX_SAFE_INTEGER = 2^53 - 1 = 9_007_199_254_740_991`, RFC 8259 §6).
///
/// Any `u64` above this threshold (notably 64-bit nanosecond Unix timestamps such as
/// `sealed_at_ns` and `shredded_at_ns`, ~1.8e18) is serialized as a decimal string so
/// JavaScript/TypeScript/browser clients preserve all 64 bits across `JSON.parse`/`JSON.stringify`
/// without corrupting Merkle leaf digests or hybrid attestation MACs. `from_json_value` accepts
/// both JSON integers and decimal strings for full backward compatibility.
const MAX_SAFE_JSON_INT: u64 = (1u64 << 53) - 1;

fn u64_to_json(v: u64) -> JsonValue {
    if v <= MAX_SAFE_JSON_INT {
        JsonValue::Int(v as i64)
    } else {
        JsonValue::String(v.to_string())
    }
}

fn parse_hex_32(val: &JsonValue, field: &str) -> Result<[u8; 32]> {
    let s = val
        .as_str()
        .ok_or_else(|| DbError::InvalidArgument(format!("proof field '{field}' must be hex string")))?;
    let bytes = hex_decode(s.trim())
        .map_err(|e| DbError::InvalidArgument(format!("invalid hex in proof field '{field}': {e}")))?;
    if bytes.len() != 32 {
        return Err(DbError::InvalidArgument(format!(
            "proof field '{field}' must be 32 bytes (64 hex chars), got {}",
            bytes.len()
        )));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&bytes);
    Ok(arr)
}

fn require_field<'a>(obj: &'a BTreeMap<String, JsonValue>, name: &str) -> Result<&'a JsonValue> {
    obj.get(name)
        .ok_or_else(|| DbError::InvalidArgument(format!("proof JSON missing required field '{name}'")))
}

fn require_bounded_str(obj: &BTreeMap<String, JsonValue>, name: &str, label: &str) -> Result<String> {
    let s = require_field(obj, name)?
        .as_str()
        .ok_or_else(|| DbError::InvalidArgument(format!("{label} '{name}' must be string")))?;
    if s.len() > MAX_PROOF_STR_LEN {
        return Err(DbError::InvalidArgument(format!(
            "{label} '{name}' length {} exceeds MAX_PROOF_STR_LEN ({MAX_PROOF_STR_LEN})",
            s.len()
        )));
    }
    Ok(s.to_string())
}

fn check_proof_json_size(s: &str) -> Result<()> {
    if s.len() > MAX_PROOF_JSON_BYTES {
        return Err(DbError::PayloadTooLarge(format!(
            "proof JSON size {} bytes exceeds MAX_PROOF_JSON_BYTES ({MAX_PROOF_JSON_BYTES})",
            s.len()
        )));
    }
    Ok(())
}

// ── Hybrid Post-Quantum Signatures (ML-DSA-65 + Ed25519) ─────────────────────────────────────────

fn build_hybrid_context(domain_label: &str) -> Result<Vec<u8>> {
    if domain_label.len() > MAX_HYBRID_DOMAIN_LABEL_LEN {
        return Err(DbError::InvalidArgument(format!(
            "hybrid PQ domain label length {} exceeds maximum ({MAX_HYBRID_DOMAIN_LABEL_LEN})",
            domain_label.len()
        )));
    }
    if domain_label.as_bytes().contains(&0) {
        return Err(DbError::InvalidArgument(
            "hybrid PQ domain label must not contain NUL bytes".into(),
        ));
    }
    let prefix = HYBRID_PQ_SIG_VERSION.as_bytes();
    let mut ctx = Vec::with_capacity(prefix.len() + 1 + domain_label.len());
    ctx.extend_from_slice(prefix);
    if !domain_label.is_empty() {
        ctx.push(b':');
        ctx.extend_from_slice(domain_label.as_bytes());
    }
    Ok(ctx)
}

fn build_hybrid_signing_input(
    pk_fingerprint: &[u8; 32],
    domain_label: &str,
    message: &[u8],
) -> Vec<u8> {
    let mut buf = Vec::with_capacity(
        HYBRID_PQ_SIG_VERSION.len() + 1 + 32 + 4 + domain_label.len() + 8 + message.len(),
    );
    buf.extend_from_slice(HYBRID_PQ_SIG_VERSION.as_bytes());
    buf.push(0u8);
    buf.extend_from_slice(pk_fingerprint);
    buf.extend_from_slice(&(domain_label.len() as u32).to_le_bytes());
    buf.extend_from_slice(domain_label.as_bytes());
    buf.extend_from_slice(&(message.len() as u64).to_le_bytes());
    buf.extend_from_slice(message);
    buf
}

/// Combined Post-Quantum + Classical Digital Signature (`Ed25519` 64 B + `ML-DSA-65` 3,309 B).
///
/// Verification succeeds ONLY when **BOTH** the RFC 8032 `Ed25519` signature AND the NIST
/// FIPS 204 `ML-DSA-65` signature verify cleanly over the domain-separated, key-bound transcript.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPqSignature {
    pub ed25519_sig: [u8; ED25519_SIGNATURE_LEN],
    pub mldsa65_sig: Vec<u8>,
}

impl std::fmt::Debug for HybridPqSignature {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridPqSignature")
            .field("ed25519_prefix", &&self.ed25519_sig[..4])
            .field("mldsa65_len", &self.mldsa65_sig.len())
            .finish()
    }
}

impl HybridPqSignature {
    /// Serialize to canonical `3,373` raw bytes (`ed25519_sig (64) || mldsa65_sig (3309)`).
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        if self.mldsa65_sig.len() != MLDSA65_SIG_LEN {
            return Err(DbError::InvalidArgument(format!(
                "HybridPqSignature mldsa65_sig must be {MLDSA65_SIG_LEN} bytes, got {}",
                self.mldsa65_sig.len()
            )));
        }
        let mut out = Vec::with_capacity(HYBRID_PQ_SIG_LEN);
        out.extend_from_slice(&self.ed25519_sig);
        out.extend_from_slice(&self.mldsa65_sig);
        Ok(out)
    }

    /// Deserialize from exact `3,373` raw bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != HYBRID_PQ_SIG_LEN {
            return Err(DbError::InvalidArgument(format!(
                "HybridPqSignature must be {HYBRID_PQ_SIG_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mut ed = [0u8; ED25519_SIGNATURE_LEN];
        ed.copy_from_slice(&bytes[..ED25519_SIGNATURE_LEN]);
        let ml = bytes[ED25519_SIGNATURE_LEN..].to_vec();
        Ok(Self {
            ed25519_sig: ed,
            mldsa65_sig: ml,
        })
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("version".into(), JsonValue::String(HYBRID_PQ_SIG_VERSION.into()));
        m.insert(
            "ed25519_sig".into(),
            JsonValue::String(hex_encode(&self.ed25519_sig)),
        );
        m.insert(
            "mldsa65_sig".into(),
            JsonValue::String(hex_encode(&self.mldsa65_sig)),
        );
        JsonValue::Object(m)
    }

    pub fn from_json_value(v: &JsonValue) -> Result<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DbError::InvalidArgument("HybridPqSignature JSON must be an object".into())
        })?;
        let ver = require_bounded_str(obj, "version", "hybrid_pq_signature")?;
        if ver != HYBRID_PQ_SIG_VERSION {
            return Err(DbError::InvalidArgument(format!(
                "unsupported HybridPqSignature version '{ver}' (expected '{HYBRID_PQ_SIG_VERSION}')"
            )));
        }
        let ed_hex = require_field(obj, "ed25519_sig")?
            .as_str()
            .ok_or_else(|| DbError::InvalidArgument("ed25519_sig must be hex string".into()))?;
        let ed_bytes = hex_decode(ed_hex.trim())
            .map_err(|e| DbError::InvalidArgument(format!("invalid ed25519_sig hex: {e}")))?;
        if ed_bytes.len() != ED25519_SIGNATURE_LEN {
            return Err(DbError::InvalidArgument(format!(
                "ed25519_sig must be {ED25519_SIGNATURE_LEN} bytes, got {}",
                ed_bytes.len()
            )));
        }
        let mut ed25519_sig = [0u8; ED25519_SIGNATURE_LEN];
        ed25519_sig.copy_from_slice(&ed_bytes);

        let ml_hex = require_field(obj, "mldsa65_sig")?
            .as_str()
            .ok_or_else(|| DbError::InvalidArgument("mldsa65_sig must be hex string".into()))?;
        let mldsa65_sig = hex_decode(ml_hex.trim())
            .map_err(|e| DbError::InvalidArgument(format!("invalid mldsa65_sig hex: {e}")))?;
        if mldsa65_sig.len() != MLDSA65_SIG_LEN {
            return Err(DbError::InvalidArgument(format!(
                "mldsa65_sig must be {MLDSA65_SIG_LEN} bytes, got {}",
                mldsa65_sig.len()
            )));
        }
        Ok(Self {
            ed25519_sig,
            mldsa65_sig,
        })
    }

    /// Strict schema variant of [`Self::from_json_value`] used by compliance evidence bundle
    /// verification: rejects any unexpected unsigned JSON key before delegating to the standard
    /// signature parser.
    pub fn from_json_value_strict(v: &JsonValue) -> Result<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DbError::InvalidArgument("HybridPqSignature JSON must be an object".into())
        })?;
        for key in obj.keys() {
            if !matches!(key.as_str(), "version" | "ed25519_sig" | "mldsa65_sig") {
                return Err(DbError::InvalidArgument(format!(
                    "hybrid_pq_signature contains unexpected unsigned field '{key}'"
                )));
            }
        }
        Self::from_json_value(v)
    }
}

/// Public Hybrid Post-Quantum Verifying Key (`Ed25519` 32 B + `ML-DSA-65` 1,952 B = 1,984 B).
///
/// Safe to distribute publicly, embed in edge vehicles/robots, or publish for third-party
/// offline auditing of `TraceInclusionProof` and `CryptoErasureProof` receipts.
#[derive(Clone, PartialEq, Eq)]
pub struct HybridPqVerifyingKey {
    ed25519_pk: Ed25519VerifyingKey,
    mldsa65_pk: MlDsa65PublicKey,
}

impl std::fmt::Debug for HybridPqVerifyingKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridPqVerifyingKey")
            .field("key_id", &self.key_id())
            .finish()
    }
}

impl HybridPqVerifyingKey {
    pub fn new(ed25519_pk: Ed25519VerifyingKey, mldsa65_pk: MlDsa65PublicKey) -> Self {
        Self {
            ed25519_pk,
            mldsa65_pk,
        }
    }

    pub fn ed25519_pk(&self) -> &Ed25519VerifyingKey {
        &self.ed25519_pk
    }

    pub fn mldsa65_pk(&self) -> &MlDsa65PublicKey {
        &self.mldsa65_pk
    }

    /// Compute the 32-byte BLAKE3-256 fingerprint binding both `Ed25519` and `ML-DSA-65` public keys.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"tdb-pq-pk-v1\0");
        h.update(self.ed25519_pk.as_bytes());
        h.update(self.mldsa65_pk.as_bytes());
        h.finalize()
    }

    /// Canonical 64-char lowercase hex BLAKE3-256 fingerprint (`signer_public_key_id`).
    pub fn key_id(&self) -> String {
        hex_encode(&self.fingerprint())
    }

    /// Serialize to `1,984` raw bytes (`ed25519_pk (32) || mldsa65_pk (1952)`).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_PQ_PK_LEN);
        out.extend_from_slice(self.ed25519_pk.as_bytes());
        out.extend_from_slice(self.mldsa65_pk.as_bytes());
        out
    }

    /// Deserialize and validate from `1,984` raw bytes (strict Ed25519 non-small-order + ML-DSA-65 length).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != HYBRID_PQ_PK_LEN {
            return Err(DbError::InvalidArgument(format!(
                "HybridPqVerifyingKey must be {HYBRID_PQ_PK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let ed25519_pk = Ed25519VerifyingKey::from_bytes(&bytes[..ED25519_PUBLIC_KEY_LEN])?;
        let mldsa65_pk = MlDsa65PublicKey::from_bytes(&bytes[ED25519_PUBLIC_KEY_LEN..])?;
        Ok(Self {
            ed25519_pk,
            mldsa65_pk,
        })
    }

    pub fn to_hex(&self) -> String {
        hex_encode(&self.to_bytes())
    }

    pub fn from_hex(hex: &str) -> Result<Self> {
        let bytes = hex_decode(hex.trim())
            .map_err(|e| DbError::InvalidArgument(format!("invalid HybridPqVerifyingKey hex: {e}")))?;
        Self::from_bytes(&bytes)
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("version".into(), JsonValue::String(HYBRID_PQ_PK_VERSION.into()));
        m.insert("key_id".into(), JsonValue::String(self.key_id()));
        m.insert(
            "ed25519_pk".into(),
            JsonValue::String(hex_encode(self.ed25519_pk.as_bytes())),
        );
        m.insert(
            "mldsa65_pk".into(),
            JsonValue::String(hex_encode(self.mldsa65_pk.as_bytes())),
        );
        JsonValue::Object(m)
    }

    pub fn to_json(&self) -> String {
        self.to_json_value().to_canonical_string()
    }

    pub fn from_json_value(v: &JsonValue) -> Result<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DbError::InvalidArgument("HybridPqVerifyingKey JSON must be an object".into())
        })?;
        let ver = require_bounded_str(obj, "version", "verifying_key")?;
        if ver != HYBRID_PQ_PK_VERSION {
            return Err(DbError::InvalidArgument(format!(
                "unsupported HybridPqVerifyingKey version '{ver}' (expected '{HYBRID_PQ_PK_VERSION}')"
            )));
        }
        let ed_hex = require_field(obj, "ed25519_pk")?
            .as_str()
            .ok_or_else(|| DbError::InvalidArgument("ed25519_pk must be hex string".into()))?;
        let ed_bytes = hex_decode(ed_hex.trim())
            .map_err(|e| DbError::InvalidArgument(format!("invalid ed25519_pk hex: {e}")))?;
        let ed25519_pk = Ed25519VerifyingKey::from_bytes(&ed_bytes)?;

        let ml_hex = require_field(obj, "mldsa65_pk")?
            .as_str()
            .ok_or_else(|| DbError::InvalidArgument("mldsa65_pk must be hex string".into()))?;
        let ml_bytes = hex_decode(ml_hex.trim())
            .map_err(|e| DbError::InvalidArgument(format!("invalid mldsa65_pk hex: {e}")))?;
        let mldsa65_pk = MlDsa65PublicKey::from_bytes(&ml_bytes)?;

        let vk = Self {
            ed25519_pk,
            mldsa65_pk,
        };
        if let Some(kid_val) = obj.get("key_id") {
            let kid = kid_val
                .as_str()
                .ok_or_else(|| DbError::InvalidArgument("key_id must be string".into()))?;
            if kid != vk.key_id() {
                return Err(DbError::InvalidArgument(
                    "HybridPqVerifyingKey key_id does not match public key BLAKE3 fingerprint".into(),
                ));
            }
        }
        Ok(vk)
    }

    pub fn from_json(s: &str) -> Result<Self> {
        check_proof_json_size(s)?;
        let v = json::parse(s)?;
        Self::from_json_value(&v)
    }

    /// Verify a [`HybridPqSignature`] under strict domain separation (`ctx = "tdb-hybrid-sig-v1:<domain>"`).
    ///
    /// Returns `true` ONLY if **BOTH** the RFC 8032 `Ed25519` signature AND the NIST FIPS 204
    /// `ML-DSA-65` signature verify cleanly.
    pub fn verify(&self, domain_label: &str, message: &[u8], sig: &HybridPqSignature) -> bool {
        if sig.mldsa65_sig.len() != MLDSA65_SIG_LEN {
            return false;
        }
        let Ok(ctx) = build_hybrid_context(domain_label) else {
            return false;
        };
        let fp = self.fingerprint();
        let input = build_hybrid_signing_input(&fp, domain_label, message);
        let ed_ok = self
            .ed25519_pk
            .verify(&input, &Ed25519Signature(sig.ed25519_sig));
        let ml_ok = self
            .mldsa65_pk
            .verify_bytes(&input, &sig.mldsa65_sig, &ctx);
        ed_ok && ml_ok
    }
}

/// Private Hybrid Post-Quantum Signing Key (`Ed25519` 32 B seed + `ML-DSA-65` 4,032 B sk).
///
/// All secret key material is automatically volatile-zeroized on `Drop`.
#[derive(Clone)]
pub struct HybridPqSigningKey {
    ed25519_sk: Ed25519SigningKey,
    mldsa65_sk: MlDsa65SecretKey,
    verifying_key: HybridPqVerifyingKey,
}

impl std::fmt::Debug for HybridPqSigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HybridPqSigningKey")
            .field("key_id", &self.verifying_key.key_id())
            .field("secret", &"<REDACTED>")
            .finish()
    }
}

impl HybridPqSigningKey {
    /// Construct deterministically from independent 32-byte `Ed25519` and `ML-DSA-65` seeds.
    pub fn from_seeds(
        mut ed25519_seed: [u8; ED25519_SEED_LEN],
        mut mldsa65_seed: [u8; MLDSA65_SEED_LEN],
    ) -> Self {
        let ed25519_sk = Ed25519SigningKey::from_bytes(ed25519_seed);
        let mldsa_kp = MlDsa65KeyPair::from_seed(&mldsa65_seed);
        zeroize_bytes(&mut ed25519_seed);
        zeroize_bytes(&mut mldsa65_seed);
        let verifying_key =
            HybridPqVerifyingKey::new(ed25519_sk.verifying_key(), mldsa_kp.public_key().clone());
        Self {
            ed25519_sk,
            mldsa65_sk: mldsa_kp.secret_key().clone(),
            verifying_key,
        }
    }

    /// Derive both `Ed25519` and `ML-DSA-65` keypairs deterministically from one 32-byte master seed
    /// using domain-separated `SHAKE256`.
    pub fn from_master_seed(master_seed: &[u8; 32]) -> Self {
        let mut ed_seed = [0u8; ED25519_SEED_LEN];
        {
            let mut xof = Shake256Xof::new();
            xof.absorb(b"tdb-hybrid-keygen-ed25519-v1\0");
            xof.absorb(master_seed);
            xof.squeeze(&mut ed_seed);
        }
        let mut ml_seed = [0u8; MLDSA65_SEED_LEN];
        {
            let mut xof = Shake256Xof::new();
            xof.absorb(b"tdb-hybrid-keygen-mldsa65-v1\0");
            xof.absorb(master_seed);
            xof.squeeze(&mut ml_seed);
        }
        Self::from_seeds(ed_seed, ml_seed)
    }

    /// Generate a fresh `HybridPqSigningKey` from OS CSPRNG (`getrandom`).
    #[cfg(feature = "full")]
    pub fn generate() -> Result<Self> {
        let mut seeds = [0u8; ED25519_SEED_LEN + MLDSA65_SEED_LEN];
        getrandom::getrandom(&mut seeds).map_err(|e| {
            DbError::Io(std::io::Error::other(format!(
                "OS CSPRNG getrandom failed for HybridPqSigningKey generation: {e}"
            )))
        })?;
        let mut ed_seed = [0u8; ED25519_SEED_LEN];
        let mut ml_seed = [0u8; MLDSA65_SEED_LEN];
        ed_seed.copy_from_slice(&seeds[..ED25519_SEED_LEN]);
        ml_seed.copy_from_slice(&seeds[ED25519_SEED_LEN..]);
        zeroize_bytes(&mut seeds);
        Ok(Self::from_seeds(ed_seed, ml_seed))
    }

    /// Deserialize from `4,064` raw secret bytes (`ed25519_seed (32) || mldsa65_sk (4032)`).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != HYBRID_PQ_SK_LEN {
            return Err(DbError::InvalidArgument(format!(
                "HybridPqSigningKey must be {HYBRID_PQ_SK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let ed25519_sk = Ed25519SigningKey::from_slice(&bytes[..ED25519_SEED_LEN])?;
        let mldsa65_sk = MlDsa65SecretKey::from_bytes(&bytes[ED25519_SEED_LEN..])?;
        let verifying_key =
            HybridPqVerifyingKey::new(ed25519_sk.verifying_key(), mldsa65_sk.public_key());
        Ok(Self {
            ed25519_sk,
            mldsa65_sk,
            verifying_key,
        })
    }

    /// Export raw secret bytes (`ed25519_seed (32) || mldsa65_sk (4032)`). Caller must zeroize after use.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HYBRID_PQ_SK_LEN);
        out.extend_from_slice(self.ed25519_sk.as_bytes());
        out.extend_from_slice(self.mldsa65_sk.as_bytes());
        out
    }

    pub fn verifying_key(&self) -> &HybridPqVerifyingKey {
        &self.verifying_key
    }

    pub fn key_id(&self) -> String {
        self.verifying_key.key_id()
    }

    /// Sign `message` with strict domain separation (`ctx = "tdb-hybrid-sig-v1:<domain>"`).
    ///
    /// Uses hedged randomized `ML-DSA-65` under `feature = "full"` and deterministic `ML-DSA-65`
    /// on bare `edge`/`wasm32` targets.
    pub fn sign(&self, domain_label: &str, message: &[u8]) -> Result<HybridPqSignature> {
        let ctx = build_hybrid_context(domain_label)?;
        let fp = self.verifying_key.fingerprint();
        let input = build_hybrid_signing_input(&fp, domain_label, message);
        let ed_sig = self.ed25519_sk.sign(&input);
        #[cfg(feature = "full")]
        let ml_sig = self.mldsa65_sk.sign_hedged(&input, &ctx)?;
        #[cfg(not(feature = "full"))]
        let ml_sig = self.mldsa65_sk.sign_deterministic(&input, &ctx)?;
        Ok(HybridPqSignature {
            ed25519_sig: ed_sig.0,
            mldsa65_sig: ml_sig.to_vec(),
        })
    }

    /// Deterministically sign `message` (`ML-DSA-65` `rnd = [0u8; 32]` + RFC 8032 `Ed25519`).
    pub fn sign_deterministic(&self, domain_label: &str, message: &[u8]) -> Result<HybridPqSignature> {
        let ctx = build_hybrid_context(domain_label)?;
        let fp = self.verifying_key.fingerprint();
        let input = build_hybrid_signing_input(&fp, domain_label, message);
        let ed_sig = self.ed25519_sk.sign(&input);
        let ml_sig = self.mldsa65_sk.sign_deterministic(&input, &ctx)?;
        Ok(HybridPqSignature {
            ed25519_sig: ed_sig.0,
            mldsa65_sig: ml_sig.to_vec(),
        })
    }
}

// ── Merkle Tree Primitives (Domain-Separated BLAKE3) ─────────────────────────────────────────────

/// Compute the domain-separated BLAKE3-256 leaf digest for a trace entry.
///
/// Prefix byte `\x00` prevents second-preimage confusion with internal Merkle nodes (`\x01`).
pub fn compute_trace_leaf_hash(
    trace_id: &str,
    tenant_id: &str,
    span_count: u64,
    content_hash: &[u8; 32],
    sealed_at_ns: u64,
) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"\x00tdb-merkle-leaf-v1\0");
    h.update(&(trace_id.len() as u64).to_le_bytes());
    h.update(trace_id.as_bytes());
    h.update(&(tenant_id.len() as u64).to_le_bytes());
    h.update(tenant_id.as_bytes());
    h.update(&span_count.to_le_bytes());
    h.update(content_hash);
    h.update(&sealed_at_ns.to_le_bytes());
    h.finalize()
}

/// Compute the domain-separated BLAKE3-256 internal Merkle node digest for `(left, right)`.
#[inline]
pub fn hash_merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"\x01tdb-merkle-node-v1\0");
    h.update(left);
    h.update(right);
    h.finalize()
}

/// Compute the domain-separated BLAKE3-256 published Merkle root committing `tree_size` and `top_node`.
///
/// Binding `tree_size` into the published root with a distinct `\x02` prefix prevents offline
/// `(leaf_index, tree_size)` malleability across promoted odd-width Merkle trees.
#[inline]
pub fn commit_merkle_root(tree_size: u64, top_node: &[u8; 32]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    if tree_size == 0 {
        h.update(b"\x02tdb-merkle-empty-root-v1\0");
    } else {
        h.update(b"\x02tdb-merkle-root-v1\0");
        h.update(&tree_size.to_le_bytes());
        h.update(top_node);
    }
    h.finalize()
}

/// A single trace commitment leaf inside a [`TraceMerkleTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceLeafEntry {
    pub trace_id: String,
    pub tenant_id: String,
    pub span_count: u64,
    pub content_hash: [u8; 32],
    pub sealed_at_ns: u64,
}

impl TraceLeafEntry {
    pub fn leaf_hash(&self) -> [u8; 32] {
        compute_trace_leaf_hash(
            &self.trace_id,
            &self.tenant_id,
            self.span_count,
            &self.content_hash,
            self.sealed_at_ns,
        )
    }
}

/// Compute the deterministic `(span_count, content_hash, sealed_at_ns)` leaf commitment over a
/// trace's surviving live spans for one tenant.
///
/// Sorts `spans` by `(start_ns, span_id, step_index)` and uses a content digest to break ties,
/// so the commitment is independent of physical segment/memtable order.
#[cfg(feature = "full")]
pub(crate) fn compute_trace_leaf_commitment(
    spans: &mut [&crate::model::span::Span],
) -> (u64, [u8; 32], u64) {
    spans.sort_by_key(|s| (s.start_ns, s.span_id.0, s.step_index));
    let update_str = |h: &mut Blake3Hasher, s: &str| {
        h.update(&(s.len() as u64).to_le_bytes());
        h.update(s.as_bytes());
    };
    let update_opt_hash = |h: &mut Blake3Hasher, opt: Option<crate::model::ids::Hash256>| {
        if let Some(v) = opt {
            h.update(&[1u8]);
            h.update(&v.0);
        } else {
            h.update(&[0u8]);
        }
    };
    // Keep this byte sequence stable. It is used both for the final commitment and as the
    // deterministic tie-break digest below.
    let hash_span = |hasher: &mut Blake3Hasher, sp: &crate::model::span::Span| {
        hasher.update(&sp.span_id.0);
        hasher.update(&sp.start_ns.to_le_bytes());
        hasher.update(&sp.end_ns.to_le_bytes());
        update_str(hasher, &sp.name);
        update_str(hasher, &sp.operation_name);
        hasher.update(&[sp.kind as u8]);
        hasher.update(&[sp.status as u8]);
        update_str(hasher, &sp.status_message);
        update_str(hasher, &sp.finish_reason);
        hasher.update(&sp.input_tokens.to_le_bytes());
        hasher.update(&sp.output_tokens.to_le_bytes());
        hasher.update(&sp.cache_read_tokens.to_le_bytes());
        hasher.update(&sp.cache_write_tokens.to_le_bytes());
        hasher.update(&sp.reasoning_tokens.to_le_bytes());
        let norm_cost = if sp.cost_usd == 0.0 { 0.0 } else { sp.cost_usd };
        hasher.update(&norm_cost.to_bits().to_le_bytes());
        hasher.update(&sp.step_index.to_le_bytes());
        update_str(hasher, &sp.provider);
        update_str(hasher, &sp.model);
        update_str(hasher, &sp.user_id);
        update_str(hasher, &sp.agent_name);
        update_str(hasher, &sp.tool_name);
        update_str(hasher, &sp.mcp_method);
        update_str(hasher, &sp.mcp_resource_uri);
        let effective_dag_head = sp.context_dag_head.or_else(|| {
            crate::storage::merkle_dag::DagNode::inline_head(&sp.input_messages)
        });
        update_opt_hash(hasher, effective_dag_head);
        update_opt_hash(hasher, sp.output_blob_ref);
        update_opt_hash(hasher, sp.tool_args_ref);
        update_opt_hash(hasher, sp.tool_result_ref);
        update_str(hasher, &sp.output_text);
        update_str(hasher, &sp.tool_args);
        update_str(hasher, &sp.tool_result);
        hasher.update(&(sp.attributes.len() as u64).to_le_bytes());
        for (ak, av) in &sp.attributes {
            update_str(hasher, ak);
            let canon = av.to_canonical_string();
            update_str(hasher, &canon);
        }
        hasher.update(&(sp.events.len() as u64).to_le_bytes());
        for ev in &sp.events {
            hasher.update(&ev.timestamp_ns.to_le_bytes());
            update_str(hasher, &ev.name);
            hasher.update(&(ev.attributes.len() as u64).to_le_bytes());
            for (ek, ev_val) in &ev.attributes {
                update_str(hasher, ek);
                let canon = ev_val.to_canonical_string();
                update_str(hasher, &canon);
            }
        }
    };

    let mut i = 0;
    while i < spans.len() {
        let key = (spans[i].start_ns, spans[i].span_id.0, spans[i].step_index);
        let mut end = i + 1;
        while end < spans.len()
            && (spans[end].start_ns, spans[end].span_id.0, spans[end].step_index) == key
        {
            end += 1;
        }
        if end - i > 1 {
            spans[i..end].sort_by_cached_key(|sp| {
                let mut digest = Blake3Hasher::new();
                hash_span(&mut digest, sp);
                digest.finalize()
            });
        }
        i = end;
    }

    let mut hasher = Blake3Hasher::new();
    hasher.update(b"tdb-trace-content-v2\0");
    hasher.update(&(spans.len() as u64).to_le_bytes());
    let mut sealed_at_ns = 0u64;
    for sp in spans.iter() {
        sealed_at_ns = sealed_at_ns.max(sp.end_ns.max(sp.start_ns));
        hash_span(&mut hasher, sp);
    }
    (spans.len() as u64, hasher.finalize(), sealed_at_ns)
}

/// In-memory binary BLAKE3 Merkle tree over sealed trace commitments (`O(N)` build, `O(log N)` prove).
#[derive(Debug, Clone)]
pub struct TraceMerkleTree {
    entries: Vec<TraceLeafEntry>,
    layers: Vec<Vec<[u8; 32]>>,
}

impl TraceMerkleTree {
    /// Build a binary BLAKE3 Merkle tree over `entries` (requires at least 1 entry).
    ///
    /// Unpaired right-most nodes on odd-width levels are promoted directly to the next level
    /// (preventing duplicate-last-leaf malleability).
    pub fn build(entries: &[TraceLeafEntry]) -> Result<Self> {
        if entries.is_empty() {
            return Err(DbError::InvalidArgument(
                "cannot build TraceMerkleTree from empty entries".into(),
            ));
        }
        let leaves: Vec<[u8; 32]> = entries.iter().map(TraceLeafEntry::leaf_hash).collect();
        Self::build_with_leaf_hashes(entries.to_vec(), leaves)
    }

    /// Build a binary BLAKE3 Merkle tree from pre-computed `leaf_hashes` aligned 1:1 with
    /// `entries` (avoids re-hashing unchanged leaves when patching incremental updates).
    pub(crate) fn build_with_leaf_hashes(
        entries: Vec<TraceLeafEntry>,
        leaves: Vec<[u8; 32]>,
    ) -> Result<Self> {
        if entries.is_empty() {
            return Err(DbError::InvalidArgument(
                "cannot build TraceMerkleTree from empty entries".into(),
            ));
        }
        if entries.len() != leaves.len() {
            return Err(DbError::InvalidArgument(
                "TraceMerkleTree entries/leaf_hashes length mismatch".into(),
            ));
        }
        let mut layers = Vec::new();
        layers.push(leaves);

        while layers.last().unwrap().len() > 1 {
            let prev = layers.last().unwrap();
            let next_len = prev.len().div_ceil(2);
            let mut next = Vec::with_capacity(next_len);
            let mut i = 0usize;
            while i < prev.len() {
                if i + 1 < prev.len() {
                    next.push(hash_merkle_node(&prev[i], &prev[i + 1]));
                } else {
                    // Promote unpaired odd node without duplicating it
                    next.push(prev[i]);
                }
                i += 2;
            }
            layers.push(next);
        }

        Ok(Self { entries, layers })
    }

    /// Return the 32-byte BLAKE3 Merkle root committing `tree_size` and every leaf in this tree.
    pub fn root(&self) -> [u8; 32] {
        let top = self.layers.last().unwrap()[0];
        commit_merkle_root(self.entries.len() as u64, &top)
    }

    /// Return the total number of committed trace leaves.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Generate a verifiable [`TraceInclusionProof`] for leaf `leaf_index` signed with `attestation_key`.
    pub fn prove(
        &self,
        leaf_index: usize,
        attestation_key: &[u8; 32],
    ) -> Result<TraceInclusionProof> {
        let entry = self.entries.get(leaf_index).ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "leaf_index {leaf_index} out of bounds for tree_size {}",
                self.entries.len()
            ))
        })?;
        let leaf_hash = self.layers[0][leaf_index];
        let merkle_root = self.root();
        let mut siblings = Vec::with_capacity(self.layers.len().saturating_sub(1));

        let mut idx = leaf_index;
        for layer in &self.layers[..self.layers.len() - 1] {
            if idx.is_multiple_of(2) {
                if idx + 1 < layer.len() {
                    siblings.push((true, layer[idx + 1]));
                }
            } else {
                siblings.push((false, layer[idx - 1]));
            }
            idx /= 2;
        }

        let mut proof = TraceInclusionProof {
            version: INCLUSION_PROOF_VERSION.to_string(),
            leaf_hash,
            siblings,
            merkle_root,
            leaf_index: leaf_index as u64,
            tree_size: self.entries.len() as u64,
            trace_id: entry.trace_id.clone(),
            tenant_id: entry.tenant_id.clone(),
            span_count: entry.span_count,
            content_hash: entry.content_hash,
            sealed_at_ns: entry.sealed_at_ns,
            attestation_mac: [0u8; 32],
            hybrid_pq_signature: None,
            signer_public_key_id: None,
        };
        proof.attestation_mac = compute_inclusion_attestation_mac(&proof, attestation_key);
        Ok(proof)
    }

    /// Generate an offline-verifiable [`TraceInclusionProof`] signed with an asymmetric Hybrid PQ
    /// (`ML-DSA-65 + Ed25519`) signing key — verifiable by third parties with ZERO server secrets!
    pub fn prove_hybrid_signed(
        &self,
        leaf_index: usize,
        signing_key: &HybridPqSigningKey,
    ) -> Result<TraceInclusionProof> {
        let entry = self.entries.get(leaf_index).ok_or_else(|| {
            DbError::InvalidArgument(format!(
                "leaf_index {leaf_index} out of bounds for tree_size {}",
                self.entries.len()
            ))
        })?;
        let leaf_hash = self.layers[0][leaf_index];
        let merkle_root = self.root();
        let mut siblings = Vec::with_capacity(self.layers.len().saturating_sub(1));

        let mut idx = leaf_index;
        for layer in &self.layers[..self.layers.len() - 1] {
            if idx.is_multiple_of(2) {
                if idx + 1 < layer.len() {
                    siblings.push((true, layer[idx + 1]));
                }
            } else {
                siblings.push((false, layer[idx - 1]));
            }
            idx /= 2;
        }

        let mut proof = TraceInclusionProof {
            version: INCLUSION_PROOF_VERSION.to_string(),
            leaf_hash,
            siblings,
            merkle_root,
            leaf_index: leaf_index as u64,
            tree_size: self.entries.len() as u64,
            trace_id: entry.trace_id.clone(),
            tenant_id: entry.tenant_id.clone(),
            span_count: entry.span_count,
            content_hash: entry.content_hash,
            sealed_at_ns: entry.sealed_at_ns,
            attestation_mac: [0u8; 32],
            hybrid_pq_signature: None,
            signer_public_key_id: None,
        };
        proof.attach_hybrid_signature(signing_key)?;
        Ok(proof)
    }

    /// Generate a dual-signed [`TraceInclusionProof`] with BOTH an asymmetric Hybrid PQ
    /// (`ML-DSA-65 + Ed25519`) signature AND a symmetric (`SHA3-256 + BLAKE3`) attestation MAC
    /// cryptographically bound to `signer_public_key_id` (prevents PQ signature stripping).
    pub fn prove_dual_signed(
        &self,
        leaf_index: usize,
        attestation_key: &[u8; 32],
        signing_key: &HybridPqSigningKey,
    ) -> Result<TraceInclusionProof> {
        let mut proof = self.prove_hybrid_signed(leaf_index, signing_key)?;
        proof.recompute_attestation_mac(attestation_key);
        Ok(proof)
    }

    /// Locate a trace by `(trace_id, tenant_id)` and generate a dual-signed [`TraceInclusionProof`]
    /// whose symmetric MAC is cryptographically bound to `signer_public_key_id`.
    pub fn prove_by_trace_id_dual_signed(
        &self,
        trace_id: &str,
        tenant_id: &str,
        attestation_key: &[u8; 32],
        signing_key: &HybridPqSigningKey,
    ) -> Result<TraceInclusionProof> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.trace_id == trace_id && e.tenant_id == tenant_id)
            .ok_or_else(|| {
                DbError::NotFound(format!(
                    "trace '{trace_id}' for tenant '{tenant_id}' not found in Merkle batch"
                ))
            })?;
        self.prove_dual_signed(idx, attestation_key, signing_key)
    }

    /// Locate a trace by `(trace_id, tenant_id)` and generate an offline-verifiable
    /// Hybrid PQ signed [`TraceInclusionProof`].
    pub fn prove_by_trace_id_hybrid_signed(
        &self,
        trace_id: &str,
        tenant_id: &str,
        signing_key: &HybridPqSigningKey,
    ) -> Result<TraceInclusionProof> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.trace_id == trace_id && e.tenant_id == tenant_id)
            .ok_or_else(|| {
                DbError::NotFound(format!(
                    "trace '{trace_id}' for tenant '{tenant_id}' not found in Merkle batch"
                ))
            })?;
        self.prove_hybrid_signed(idx, signing_key)
    }

    /// Locate a trace by `(trace_id, tenant_id)` and generate its [`TraceInclusionProof`].
    pub fn prove_by_trace_id(
        &self,
        trace_id: &str,
        tenant_id: &str,
        attestation_key: &[u8; 32],
    ) -> Result<TraceInclusionProof> {
        let idx = self
            .entries
            .iter()
            .position(|e| e.trace_id == trace_id && e.tenant_id == tenant_id)
            .ok_or_else(|| {
                DbError::NotFound(format!(
                    "trace '{trace_id}' for tenant '{tenant_id}' not found in Merkle batch"
                ))
            })?;
        self.prove(idx, attestation_key)
    }
}

// ── TraceInclusionProof (PROVE TRACE / VERIFY PROOF) ─────────────────────────────────────────────

/// Verifiable binary BLAKE3 Merkle inclusion proof binding a trace to a committed Merkle root
/// and server attestation key (`PROVE TRACE` / `VERIFY PROOF`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraceInclusionProof {
    pub version: String,
    pub leaf_hash: [u8; 32],
    /// `(is_right_sibling, sibling_hash)` from leaf level up to root.
    pub siblings: Vec<(bool, [u8; 32])>,
    pub merkle_root: [u8; 32],
    pub leaf_index: u64,
    pub tree_size: u64,
    pub trace_id: String,
    pub tenant_id: String,
    pub span_count: u64,
    pub content_hash: [u8; 32],
    pub sealed_at_ns: u64,
    pub attestation_mac: [u8; 32],
    /// Optional asymmetric Hybrid Post-Quantum (`ML-DSA-65 + Ed25519`) signature enabling
    /// third-party offline verification without any server secret key.
    pub hybrid_pq_signature: Option<HybridPqSignature>,
    /// BLAKE3-256 fingerprint (`key_id`) of the [`HybridPqVerifyingKey`] that issued `hybrid_pq_signature`.
    pub signer_public_key_id: Option<String>,
}

fn serialize_inclusion_statement(proof: &TraceInclusionProof) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256 + proof.siblings.len() * 33);
    buf.extend_from_slice(b"tdb-inclusion-mac-v1\0");
    buf.extend_from_slice(&(proof.version.len() as u64).to_le_bytes());
    buf.extend_from_slice(proof.version.as_bytes());
    buf.extend_from_slice(&proof.leaf_hash);
    buf.extend_from_slice(&proof.merkle_root);
    buf.extend_from_slice(&proof.leaf_index.to_le_bytes());
    buf.extend_from_slice(&proof.tree_size.to_le_bytes());
    buf.extend_from_slice(&(proof.trace_id.len() as u64).to_le_bytes());
    buf.extend_from_slice(proof.trace_id.as_bytes());
    buf.extend_from_slice(&(proof.tenant_id.len() as u64).to_le_bytes());
    buf.extend_from_slice(proof.tenant_id.as_bytes());
    buf.extend_from_slice(&proof.span_count.to_le_bytes());
    buf.extend_from_slice(&proof.content_hash);
    buf.extend_from_slice(&proof.sealed_at_ns.to_le_bytes());
    buf.extend_from_slice(&(proof.siblings.len() as u64).to_le_bytes());
    for &(is_right, ref hash) in &proof.siblings {
        buf.push(u8::from(is_right));
        buf.extend_from_slice(hash);
    }
    buf
}

fn append_pq_signer_binding(buf: &mut Vec<u8>, signer_public_key_id: Option<&str>) {
    if let Some(kid) = signer_public_key_id {
        buf.extend_from_slice(b"tdb-pq-bound-v1\0");
        buf.extend_from_slice(&(kid.len() as u64).to_le_bytes());
        buf.extend_from_slice(kid.as_bytes());
    }
}

/// Compute the quantum-resistant hybrid (`SHA3-256` + `BLAKE3-256`) attestation MAC over a [`TraceInclusionProof`].
///
/// When `proof.signer_public_key_id` is `Some(kid)`, binds `b"tdb-pq-bound-v1\0" || len(kid) || kid`
/// into BOTH SHA3-256 and BLAKE3 MAC inputs so stripping or swapping Hybrid PQ signature metadata
/// invalidates the symmetric MAC (while preserving legacy verification for `signer_public_key_id == None`).
pub fn compute_inclusion_attestation_mac(
    proof: &TraceInclusionProof,
    attestation_key: &[u8; 32],
) -> [u8; 32] {
    let mut stmt = serialize_inclusion_statement(proof);
    append_pq_signer_binding(&mut stmt, proof.signer_public_key_id.as_deref());
    let mut sha3_in = Vec::with_capacity(32 + stmt.len() + 32);
    sha3_in.extend_from_slice(attestation_key);
    sha3_in.extend_from_slice(&stmt);
    sha3_in.extend_from_slice(attestation_key);
    let mut sha3_mac = sha3_256(&sha3_in);
    crate::crypto::xchacha20::zeroize_bytes(&mut sha3_in);

    let mut b3 = Blake3Hasher::new();
    b3.update(b"tdb-inclusion-hybrid-mac-v1\0");
    b3.update(attestation_key);
    b3.update(&sha3_mac);
    b3.update(&stmt);
    b3.update(attestation_key);
    crate::crypto::xchacha20::zeroize_bytes(&mut sha3_mac);
    b3.finalize()
}

/// Verify ONLY the cryptographic Merkle path and leaf commitment (no secret attestation key required).
///
/// Checks:
/// 1. Schema version, `tree_size >= 1 && leaf_index < tree_size`, and `siblings.len() <= MAX_MERKLE_SIBLINGS`.
/// 2. Recomputed `compute_trace_leaf_hash(...) == proof.leaf_hash`.
/// 3. Exact sibling path length & left/right orientation match `(leaf_index, tree_size)`.
/// 4. Committed root (`commit_merkle_root(tree_size, top_node)`) equals BOTH `proof.merkle_root` AND `expected_root`.
pub fn verify_inclusion_proof_merkle_only(
    proof: &TraceInclusionProof,
    expected_root: &[u8; 32],
) -> Result<bool> {
    if proof.version != INCLUSION_PROOF_VERSION {
        return Ok(false);
    }
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return Ok(false);
    }
    if proof.trace_id.is_empty() {
        return Ok(false);
    }
    if proof.siblings.len() > MAX_MERKLE_SIBLINGS {
        return Ok(false);
    }

    // 1. Recompute leaf hash from committed metadata (detects any trace/tenant/span/timestamp tamper)
    let recomputed_leaf = compute_trace_leaf_hash(
        &proof.trace_id,
        &proof.tenant_id,
        proof.span_count,
        &proof.content_hash,
        proof.sealed_at_ns,
    );
    if !ct_eq_32(&recomputed_leaf, &proof.leaf_hash) {
        return Ok(false);
    }

    // 2. Verify exact sibling geometry for (leaf_index, tree_size)
    let mut expected_dirs = Vec::with_capacity(proof.siblings.len().min(MAX_MERKLE_SIBLINGS));
    let mut idx = proof.leaf_index;
    let mut width = proof.tree_size;
    while width > 1 {
        if idx.is_multiple_of(2) {
            if idx + 1 < width {
                expected_dirs.push(true);
            }
        } else {
            expected_dirs.push(false);
        }
        idx /= 2;
        width = width.div_ceil(2);
    }
    if expected_dirs.len() != proof.siblings.len() {
        return Ok(false);
    }

    // 3. Walk path from leaf to top node, then bind tree_size into final published root
    let mut cur = proof.leaf_hash;
    for (&expected_is_right, &(actual_is_right, ref sibling)) in
        expected_dirs.iter().zip(proof.siblings.iter())
    {
        if expected_is_right != actual_is_right {
            return Ok(false);
        }
        cur = if actual_is_right {
            hash_merkle_node(&cur, sibling)
        } else {
            hash_merkle_node(sibling, &cur)
        };
    }

    let committed_root = commit_merkle_root(proof.tree_size, &cur);
    Ok(ct_eq_32(&committed_root, &proof.merkle_root) && ct_eq_32(&committed_root, expected_root))
}

/// Full standalone verification of a [`TraceInclusionProof`] against `expected_root` and `verify_key`.
///
/// Rejects ANY forged sibling, leaf, root, trace_id, tenant_id, span_count, timestamp, or MAC tamper!
pub fn verify_inclusion_proof(
    proof: &TraceInclusionProof,
    expected_root: &[u8; 32],
    verify_key: &[u8; 32],
) -> Result<bool> {
    if proof.hybrid_pq_signature.is_some() != proof.signer_public_key_id.is_some() {
        return Ok(false);
    }
    if !verify_inclusion_proof_merkle_only(proof, expected_root)? {
        return Ok(false);
    }
    let expected_mac = compute_inclusion_attestation_mac(proof, verify_key);
    Ok(ct_eq_32(&expected_mac, &proof.attestation_mac))
}

/// 100% offline third-party verification of a [`TraceInclusionProof`] using ONLY the public
/// [`HybridPqVerifyingKey`] (ZERO server secrets required!).
///
/// Verifies:
/// 1. Complete domain-separated BLAKE3 Merkle path & leaf commitment against `expected_root`.
/// 2. Presence of `hybrid_pq_signature` AND matching `signer_public_key_id == verifying_key.key_id()`.
/// 3. BOTH RFC 8032 `Ed25519` AND NIST FIPS 204 `ML-DSA-65` signatures over the canonical statement.
pub fn verify_inclusion_proof_offline(
    proof: &TraceInclusionProof,
    expected_root: &[u8; 32],
    verifying_key: &HybridPqVerifyingKey,
) -> Result<bool> {
    if !verify_inclusion_proof_merkle_only(proof, expected_root)? {
        return Ok(false);
    }
    let Some(ref sig) = proof.hybrid_pq_signature else {
        return Ok(false);
    };
    let expected_kid = verifying_key.key_id();
    if proof.signer_public_key_id.as_deref() != Some(expected_kid.as_str()) {
        return Ok(false);
    }
    let stmt = serialize_inclusion_statement(proof);
    Ok(verifying_key.verify(DOMAIN_TRACE_INCLUSION, &stmt, sig))
}

impl TraceInclusionProof {
    /// Attach an asymmetric Hybrid PQ (`ML-DSA-65 + Ed25519`) signature to this proof for
    /// offline public-key auditing.
    ///
    /// Note: Callers issuing dual-signed proofs (symmetric MAC + Hybrid PQ signature) should
    /// call [`Self::recompute_attestation_mac`] (or [`Self::attach_hybrid_signature_and_recompute_mac`])
    /// afterwards so `signer_public_key_id` is cryptographically bound into `attestation_mac`.
    pub fn attach_hybrid_signature(&mut self, signing_key: &HybridPqSigningKey) -> Result<()> {
        let stmt = serialize_inclusion_statement(self);
        let sig = signing_key.sign(DOMAIN_TRACE_INCLUSION, &stmt)?;
        self.hybrid_pq_signature = Some(sig);
        self.signer_public_key_id = Some(signing_key.key_id());
        Ok(())
    }

    /// Recompute `attestation_mac` under `attestation_key`, cryptographically binding
    /// `signer_public_key_id` (when present) into both SHA3-256 and BLAKE3 MAC inputs.
    pub fn recompute_attestation_mac(&mut self, attestation_key: &[u8; 32]) {
        self.attestation_mac = compute_inclusion_attestation_mac(self, attestation_key);
    }

    /// Attach a Hybrid PQ signature AND recompute `attestation_mac` bound to `signer_public_key_id`.
    pub fn attach_hybrid_signature_and_recompute_mac(
        &mut self,
        signing_key: &HybridPqSigningKey,
        attestation_key: &[u8; 32],
    ) -> Result<()> {
        self.attach_hybrid_signature(signing_key)?;
        self.recompute_attestation_mac(attestation_key);
        Ok(())
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("proof_type".into(), JsonValue::String("trace_inclusion".into()));
        m.insert("version".into(), JsonValue::String(self.version.clone()));
        m.insert("leaf_hash".into(), JsonValue::String(hex_encode(&self.leaf_hash)));
        let sibs: Vec<JsonValue> = self
            .siblings
            .iter()
            .map(|(is_right, h)| {
                let mut sm = BTreeMap::new();
                sm.insert("is_right".into(), JsonValue::Bool(*is_right));
                sm.insert("hash".into(), JsonValue::String(hex_encode(h)));
                JsonValue::Object(sm)
            })
            .collect();
        m.insert("siblings".into(), JsonValue::Array(sibs));
        m.insert("merkle_root".into(), JsonValue::String(hex_encode(&self.merkle_root)));
        m.insert("leaf_index".into(), u64_to_json(self.leaf_index));
        m.insert("tree_size".into(), u64_to_json(self.tree_size));
        m.insert("trace_id".into(), JsonValue::String(self.trace_id.clone()));
        m.insert("tenant_id".into(), JsonValue::String(self.tenant_id.clone()));
        m.insert("span_count".into(), u64_to_json(self.span_count));
        m.insert("content_hash".into(), JsonValue::String(hex_encode(&self.content_hash)));
        m.insert("sealed_at_ns".into(), u64_to_json(self.sealed_at_ns));
        m.insert(
            "attestation_mac".into(),
            JsonValue::String(hex_encode(&self.attestation_mac)),
        );
        if let Some(ref sig) = self.hybrid_pq_signature {
            m.insert("hybrid_pq_signature".into(), sig.to_json_value());
        }
        if let Some(ref kid) = self.signer_public_key_id {
            m.insert("signer_public_key_id".into(), JsonValue::String(kid.clone()));
        }
        JsonValue::Object(m)
    }

    pub fn to_json(&self) -> String {
        self.to_json_value().to_canonical_string()
    }

    pub fn from_json_value(v: &JsonValue) -> Result<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DbError::InvalidArgument("TraceInclusionProof JSON must be an object".into())
        })?;
        let version = require_bounded_str(obj, "version", "proof")?;
        let leaf_hash = parse_hex_32(require_field(obj, "leaf_hash")?, "leaf_hash")?;
        let merkle_root = parse_hex_32(require_field(obj, "merkle_root")?, "merkle_root")?;
        let content_hash = parse_hex_32(require_field(obj, "content_hash")?, "content_hash")?;
        let attestation_mac =
            parse_hex_32(require_field(obj, "attestation_mac")?, "attestation_mac")?;

        let leaf_index = require_field(obj, "leaf_index")?
            .as_u64()
            .ok_or_else(|| DbError::InvalidArgument("proof 'leaf_index' must be u64".into()))?;
        let tree_size = require_field(obj, "tree_size")?
            .as_u64()
            .ok_or_else(|| DbError::InvalidArgument("proof 'tree_size' must be u64".into()))?;
        let trace_id = require_bounded_str(obj, "trace_id", "proof")?;
        let tenant_id = require_bounded_str(obj, "tenant_id", "proof")?;
        let span_count = require_field(obj, "span_count")?
            .as_u64()
            .ok_or_else(|| DbError::InvalidArgument("proof 'span_count' must be u64".into()))?;
        let sealed_at_ns = require_field(obj, "sealed_at_ns")?
            .as_u64()
            .ok_or_else(|| DbError::InvalidArgument("proof 'sealed_at_ns' must be u64".into()))?;

        let sib_arr = require_field(obj, "siblings")?
            .as_array()
            .ok_or_else(|| DbError::InvalidArgument("proof 'siblings' must be array".into()))?;
        if sib_arr.len() > MAX_MERKLE_SIBLINGS {
            return Err(DbError::InvalidArgument(format!(
                "proof 'siblings' length {} exceeds MAX_MERKLE_SIBLINGS ({MAX_MERKLE_SIBLINGS})",
                sib_arr.len()
            )));
        }
        let mut siblings = Vec::with_capacity(sib_arr.len());
        for entry in sib_arr {
            let sm = entry.as_object().ok_or_else(|| {
                DbError::InvalidArgument("proof sibling entry must be object".into())
            })?;
            let is_right = require_field(sm, "is_right")?
                .as_bool()
                .ok_or_else(|| DbError::InvalidArgument("sibling 'is_right' must be bool".into()))?;
            let hash = parse_hex_32(require_field(sm, "hash")?, "siblings[].hash")?;
            siblings.push((is_right, hash));
        }

        let hybrid_pq_signature = match obj.get("hybrid_pq_signature") {
            None | Some(JsonValue::Null) => None,
            Some(v) => Some(HybridPqSignature::from_json_value(v)?),
        };
        let signer_public_key_id = match obj.get("signer_public_key_id") {
            None | Some(JsonValue::Null) => None,
            Some(v) => {
                let s = v.as_str().ok_or_else(|| {
                    DbError::InvalidArgument("proof 'signer_public_key_id' must be string".into())
                })?;
                if s.len() > MAX_PROOF_STR_LEN {
                    return Err(DbError::InvalidArgument(format!(
                        "proof 'signer_public_key_id' length {} exceeds MAX_PROOF_STR_LEN ({MAX_PROOF_STR_LEN})",
                        s.len()
                    )));
                }
                Some(s.to_string())
            }
        };

        Ok(Self {
            version,
            leaf_hash,
            siblings,
            merkle_root,
            leaf_index,
            tree_size,
            trace_id,
            tenant_id,
            span_count,
            content_hash,
            sealed_at_ns,
            attestation_mac,
            hybrid_pq_signature,
            signer_public_key_id,
        })
    }

    pub fn from_json(s: &str) -> Result<Self> {
        check_proof_json_size(s)?;
        let v = json::parse(s)?;
        Self::from_json_value(&v)
    }
}

// ── CryptoErasureProof (PROVE ERASURE / VERIFY PROOF) ────────────────────────────────────────────

/// Compute a non-secret BLAKE3-256 fingerprint of a destroyed KMS key's public metadata.
///
/// SECURITY: Pass ONLY public key bytes (e.g., ML-KEM `ek` / X25519 `pk`) or public key metadata
/// salt — NEVER raw secret key bytes!
pub fn compute_key_metadata_fingerprint(
    key_name: &str,
    key_version: u32,
    cipher_suite: &str,
    public_key_or_metadata: &[u8],
) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"tdb-destroyed-key-fingerprint-v1\0");
    h.update(&(key_name.len() as u64).to_le_bytes());
    h.update(key_name.as_bytes());
    h.update(&key_version.to_le_bytes());
    h.update(&(cipher_suite.len() as u64).to_le_bytes());
    h.update(cipher_suite.as_bytes());
    h.update(&(public_key_or_metadata.len() as u64).to_le_bytes());
    h.update(public_key_or_metadata);
    h.finalize()
}

/// Advance a tamper-evident BLAKE3-256 audit hash chain by linking `event_payload` to `prev_tip`.
pub fn advance_audit_chain_tip(prev_tip: &[u8; 32], event_payload: &[u8]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"tdb-audit-chain-v1\0");
    h.update(prev_tip);
    h.update(&(event_payload.len() as u64).to_le_bytes());
    h.update(event_payload);
    h.finalize()
}

/// Signed retirement event for the named key in this catalog. Pre-shred
/// backups retain earlier sealed keys. An offline verifier cannot assess
/// those copies or separately held FROM SECRET inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoErasureProof {
    pub version: String,
    pub key_name: String,
    pub key_version: u32,
    pub cipher_suite: String,
    /// Public metadata/public-key BLAKE3 fingerprint (NEVER derived from raw secret key material).
    pub destroyed_key_fingerprint_blake3: [u8; 32],
    pub shredded_at_ns: u64,
    pub affected_tables: Vec<String>,
    pub affected_shard_ids: Vec<u32>,
    pub memtables_zeroized: bool,
    pub query_cache_invalidated: bool,
    pub audit_chain_tip: [u8; 32],
    pub pq_or_hmac_receipt_tag: [u8; 32],
    /// Optional asymmetric Hybrid Post-Quantum (`ML-DSA-65 + Ed25519`) signature enabling
    /// third-party offline verification without any server secret key.
    pub hybrid_pq_signature: Option<HybridPqSignature>,
    /// BLAKE3-256 fingerprint (`key_id`) of the [`HybridPqVerifyingKey`] that issued `hybrid_pq_signature`.
    pub signer_public_key_id: Option<String>,
}

fn serialize_erasure_statement(proof: &CryptoErasureProof) -> Vec<u8> {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(b"tdb-erasure-receipt-v1\0");
    buf.extend_from_slice(&(proof.version.len() as u64).to_le_bytes());
    buf.extend_from_slice(proof.version.as_bytes());
    buf.extend_from_slice(&(proof.key_name.len() as u64).to_le_bytes());
    buf.extend_from_slice(proof.key_name.as_bytes());
    buf.extend_from_slice(&proof.key_version.to_le_bytes());
    buf.extend_from_slice(&(proof.cipher_suite.len() as u64).to_le_bytes());
    buf.extend_from_slice(proof.cipher_suite.as_bytes());
    buf.extend_from_slice(&proof.destroyed_key_fingerprint_blake3);
    buf.extend_from_slice(&proof.shredded_at_ns.to_le_bytes());
    buf.extend_from_slice(&(proof.affected_tables.len() as u64).to_le_bytes());
    for tbl in &proof.affected_tables {
        buf.extend_from_slice(&(tbl.len() as u64).to_le_bytes());
        buf.extend_from_slice(tbl.as_bytes());
    }
    buf.extend_from_slice(&(proof.affected_shard_ids.len() as u64).to_le_bytes());
    for &sid in &proof.affected_shard_ids {
        buf.extend_from_slice(&sid.to_le_bytes());
    }
    buf.push(u8::from(proof.memtables_zeroized));
    buf.push(u8::from(proof.query_cache_invalidated));
    buf.extend_from_slice(&proof.audit_chain_tip);
    buf
}

/// Compute the hybrid quantum-resistant receipt MAC (`SHA3-256` + `BLAKE3-256`) over a [`CryptoErasureProof`].
///
/// When `proof.signer_public_key_id` is `Some(kid)`, binds `b"tdb-pq-bound-v1\0" || len(kid) || kid`
/// into BOTH SHA3-256 and BLAKE3 MAC inputs so stripping or swapping Hybrid PQ signature metadata
/// invalidates the symmetric MAC (while preserving legacy verification for `signer_public_key_id == None`).
pub fn compute_erasure_receipt_tag(
    proof: &CryptoErasureProof,
    receipt_signing_key: &[u8; 32],
) -> [u8; 32] {
    let mut stmt = serialize_erasure_statement(proof);
    append_pq_signer_binding(&mut stmt, proof.signer_public_key_id.as_deref());
    let mut sha3_in = Vec::with_capacity(32 + stmt.len() + 32);
    sha3_in.extend_from_slice(receipt_signing_key);
    sha3_in.extend_from_slice(&stmt);
    sha3_in.extend_from_slice(receipt_signing_key);
    let mut sha3_tag = sha3_256(&sha3_in);
    crate::crypto::xchacha20::zeroize_bytes(&mut sha3_in);

    let mut b3 = Blake3Hasher::new();
    b3.update(b"tdb-erasure-hybrid-tag-v1\0");
    b3.update(receipt_signing_key);
    b3.update(&sha3_tag);
    b3.update(&stmt);
    b3.update(receipt_signing_key);
    crate::crypto::xchacha20::zeroize_bytes(&mut sha3_tag);
    b3.finalize()
}

/// Parameters for issuing a signed [`CryptoErasureProof`].
#[derive(Debug, Clone)]
pub struct CryptoErasureParams {
    pub key_name: String,
    pub key_version: u32,
    pub cipher_suite: String,
    pub destroyed_key_fingerprint_blake3: [u8; 32],
    pub shredded_at_ns: u64,
    pub affected_tables: Vec<String>,
    pub affected_shard_ids: Vec<u32>,
    pub memtables_zeroized: bool,
    pub query_cache_invalidated: bool,
    pub audit_chain_tip: [u8; 32],
}

impl CryptoErasureProof {
    fn build_unsigned(params: CryptoErasureParams) -> Result<Self> {
        if params.key_name.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "CryptoErasureProof key_name must not be empty".into(),
            ));
        }
        if params.key_name.len() > MAX_PROOF_STR_LEN {
            return Err(DbError::InvalidArgument(format!(
                "CryptoErasureProof key_name exceeds MAX_PROOF_STR_LEN ({MAX_PROOF_STR_LEN})"
            )));
        }
        if params.cipher_suite.len() > MAX_PROOF_STR_LEN {
            return Err(DbError::InvalidArgument(format!(
                "CryptoErasureProof cipher_suite exceeds MAX_PROOF_STR_LEN ({MAX_PROOF_STR_LEN})"
            )));
        }
        if params.key_version == 0 {
            return Err(DbError::InvalidArgument(
                "CryptoErasureProof key_version must be >= 1".into(),
            ));
        }
        if params.destroyed_key_fingerprint_blake3 == [0u8; 32] {
            return Err(DbError::InvalidArgument(
                "CryptoErasureProof destroyed_key_fingerprint_blake3 must be non-zero".into(),
            ));
        }
        let mut affected_tables = params.affected_tables;
        affected_tables.sort();
        affected_tables.dedup();
        if affected_tables.len() > MAX_ERASURE_AFFECTED_TABLES {
            return Err(DbError::InvalidArgument(format!(
                "CryptoErasureProof affected_tables length {} exceeds MAX_ERASURE_AFFECTED_TABLES ({MAX_ERASURE_AFFECTED_TABLES})",
                affected_tables.len()
            )));
        }
        for tbl in &affected_tables {
            if tbl.len() > MAX_PROOF_STR_LEN {
                return Err(DbError::InvalidArgument(format!(
                    "CryptoErasureProof affected_tables entry exceeds MAX_PROOF_STR_LEN ({MAX_PROOF_STR_LEN})"
                )));
            }
        }
        let mut affected_shard_ids = params.affected_shard_ids;
        affected_shard_ids.sort_unstable();
        affected_shard_ids.dedup();
        if affected_shard_ids.len() > MAX_ERASURE_SHARD_IDS {
            return Err(DbError::InvalidArgument(format!(
                "CryptoErasureProof affected_shard_ids length {} exceeds MAX_ERASURE_SHARD_IDS ({MAX_ERASURE_SHARD_IDS})",
                affected_shard_ids.len()
            )));
        }

        Ok(Self {
            version: ERASURE_PROOF_VERSION.to_string(),
            key_name: params.key_name,
            key_version: params.key_version,
            cipher_suite: params.cipher_suite,
            destroyed_key_fingerprint_blake3: params.destroyed_key_fingerprint_blake3,
            shredded_at_ns: params.shredded_at_ns,
            affected_tables,
            affected_shard_ids,
            memtables_zeroized: params.memtables_zeroized,
            query_cache_invalidated: params.query_cache_invalidated,
            audit_chain_tip: params.audit_chain_tip,
            pq_or_hmac_receipt_tag: [0u8; 32],
            hybrid_pq_signature: None,
            signer_public_key_id: None,
        })
    }

    /// Construct and cryptographically sign a cluster-wide GDPR crypto-erasure receipt.
    pub fn issue(params: CryptoErasureParams, receipt_signing_key: &[u8; 32]) -> Result<Self> {
        let mut proof = Self::build_unsigned(params)?;
        proof.pq_or_hmac_receipt_tag = compute_erasure_receipt_tag(&proof, receipt_signing_key);
        Ok(proof)
    }

    /// Construct and asymmetrically sign a cluster-wide GDPR crypto-erasure receipt using
    /// Hybrid Post-Quantum (`ML-DSA-65 + Ed25519`) keys for 100% offline third-party verification.
    pub fn issue_hybrid_signed(
        params: CryptoErasureParams,
        signing_key: &HybridPqSigningKey,
    ) -> Result<Self> {
        let mut proof = Self::build_unsigned(params)?;
        proof.attach_hybrid_signature(signing_key)?;
        Ok(proof)
    }

    /// Construct a dual-signed GDPR crypto-erasure receipt carrying BOTH a Hybrid PQ
    /// (`ML-DSA-65 + Ed25519`) signature AND a symmetric MAC bound to `signer_public_key_id`.
    pub fn issue_dual_signed(
        params: CryptoErasureParams,
        receipt_signing_key: &[u8; 32],
        signing_key: &HybridPqSigningKey,
    ) -> Result<Self> {
        let mut proof = Self::issue_hybrid_signed(params, signing_key)?;
        proof.recompute_receipt_tag(receipt_signing_key);
        Ok(proof)
    }

    /// Attach an asymmetric Hybrid PQ (`ML-DSA-65 + Ed25519`) signature to this erasure receipt.
    ///
    /// Note: Callers issuing dual-signed receipts should call [`Self::recompute_receipt_tag`]
    /// (or [`Self::attach_hybrid_signature_and_recompute_tag`]) afterwards so `signer_public_key_id`
    /// is cryptographically bound into `pq_or_hmac_receipt_tag`.
    pub fn attach_hybrid_signature(&mut self, signing_key: &HybridPqSigningKey) -> Result<()> {
        let stmt = serialize_erasure_statement(self);
        let sig = signing_key.sign(DOMAIN_CRYPTO_ERASURE, &stmt)?;
        self.hybrid_pq_signature = Some(sig);
        self.signer_public_key_id = Some(signing_key.key_id());
        Ok(())
    }

    /// Recompute `pq_or_hmac_receipt_tag` under `receipt_signing_key`, cryptographically binding
    /// `signer_public_key_id` (when present) into both SHA3-256 and BLAKE3 MAC inputs.
    pub fn recompute_receipt_tag(&mut self, receipt_signing_key: &[u8; 32]) {
        self.pq_or_hmac_receipt_tag = compute_erasure_receipt_tag(self, receipt_signing_key);
    }

    /// Attach a Hybrid PQ signature AND recompute `pq_or_hmac_receipt_tag` bound to `signer_public_key_id`.
    pub fn attach_hybrid_signature_and_recompute_tag(
        &mut self,
        signing_key: &HybridPqSigningKey,
        receipt_signing_key: &[u8; 32],
    ) -> Result<()> {
        self.attach_hybrid_signature(signing_key)?;
        self.recompute_receipt_tag(receipt_signing_key);
        Ok(())
    }

    pub fn to_json_value(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("proof_type".into(), JsonValue::String("crypto_erasure".into()));
        m.insert("version".into(), JsonValue::String(self.version.clone()));
        m.insert("key_name".into(), JsonValue::String(self.key_name.clone()));
        m.insert("key_version".into(), JsonValue::Int(self.key_version as i64));
        m.insert("cipher_suite".into(), JsonValue::String(self.cipher_suite.clone()));
        m.insert(
            "destroyed_key_fingerprint_blake3".into(),
            JsonValue::String(hex_encode(&self.destroyed_key_fingerprint_blake3)),
        );
        m.insert("shredded_at_ns".into(), u64_to_json(self.shredded_at_ns));
        m.insert(
            "affected_tables".into(),
            JsonValue::Array(
                self.affected_tables
                    .iter()
                    .map(|t| JsonValue::String(t.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "affected_shard_ids".into(),
            JsonValue::Array(
                self.affected_shard_ids
                    .iter()
                    .map(|&s| JsonValue::Int(s as i64))
                    .collect(),
            ),
        );
        m.insert(
            "memtables_zeroized".into(),
            JsonValue::Bool(self.memtables_zeroized),
        );
        m.insert(
            "query_cache_invalidated".into(),
            JsonValue::Bool(self.query_cache_invalidated),
        );
        m.insert(
            "audit_chain_tip".into(),
            JsonValue::String(hex_encode(&self.audit_chain_tip)),
        );
        m.insert(
            "pq_or_hmac_receipt_tag".into(),
            JsonValue::String(hex_encode(&self.pq_or_hmac_receipt_tag)),
        );
        if let Some(ref sig) = self.hybrid_pq_signature {
            m.insert("hybrid_pq_signature".into(), sig.to_json_value());
        }
        if let Some(ref kid) = self.signer_public_key_id {
            m.insert("signer_public_key_id".into(), JsonValue::String(kid.clone()));
        }
        JsonValue::Object(m)
    }

    pub fn to_json(&self) -> String {
        self.to_json_value().to_canonical_string()
    }

    pub fn from_json_value(v: &JsonValue) -> Result<Self> {
        let obj = v.as_object().ok_or_else(|| {
            DbError::InvalidArgument("CryptoErasureProof JSON must be an object".into())
        })?;
        let version = require_bounded_str(obj, "version", "erasure proof")?;
        let key_name = require_bounded_str(obj, "key_name", "erasure proof")?;
        let key_version_u64 = require_field(obj, "key_version")?
            .as_u64()
            .ok_or_else(|| DbError::InvalidArgument("erasure proof 'key_version' must be u32".into()))?;
        let key_version = u32::try_from(key_version_u64).map_err(|_| {
            DbError::InvalidArgument("erasure proof 'key_version' exceeds u32::MAX".into())
        })?;
        let cipher_suite = require_bounded_str(obj, "cipher_suite", "erasure proof")?;
        let destroyed_key_fingerprint_blake3 = parse_hex_32(
            require_field(obj, "destroyed_key_fingerprint_blake3")?,
            "destroyed_key_fingerprint_blake3",
        )?;
        let shredded_at_ns = require_field(obj, "shredded_at_ns")?
            .as_u64()
            .ok_or_else(|| {
                DbError::InvalidArgument("erasure proof 'shredded_at_ns' must be u64".into())
            })?;

        let tbl_arr = require_field(obj, "affected_tables")?
            .as_array()
            .ok_or_else(|| {
                DbError::InvalidArgument("erasure proof 'affected_tables' must be array".into())
            })?;
        if tbl_arr.len() > MAX_ERASURE_AFFECTED_TABLES {
            return Err(DbError::InvalidArgument(format!(
                "erasure proof 'affected_tables' length {} exceeds MAX_ERASURE_AFFECTED_TABLES ({MAX_ERASURE_AFFECTED_TABLES})",
                tbl_arr.len()
            )));
        }
        let mut affected_tables = Vec::with_capacity(tbl_arr.len());
        for t in tbl_arr {
            let s = t.as_str().ok_or_else(|| {
                DbError::InvalidArgument("affected_tables entries must be strings".into())
            })?;
            if s.len() > MAX_PROOF_STR_LEN {
                return Err(DbError::InvalidArgument(format!(
                    "affected_tables entry length {} exceeds MAX_PROOF_STR_LEN ({MAX_PROOF_STR_LEN})",
                    s.len()
                )));
            }
            affected_tables.push(s.to_string());
        }

        let shard_arr = require_field(obj, "affected_shard_ids")?
            .as_array()
            .ok_or_else(|| {
                DbError::InvalidArgument("erasure proof 'affected_shard_ids' must be array".into())
            })?;
        if shard_arr.len() > MAX_ERASURE_SHARD_IDS {
            return Err(DbError::InvalidArgument(format!(
                "erasure proof 'affected_shard_ids' length {} exceeds MAX_ERASURE_SHARD_IDS ({MAX_ERASURE_SHARD_IDS})",
                shard_arr.len()
            )));
        }
        let mut affected_shard_ids = Vec::with_capacity(shard_arr.len());
        for s in shard_arr {
            let id_u64 = s.as_u64().ok_or_else(|| {
                DbError::InvalidArgument("affected_shard_ids entries must be u32".into())
            })?;
            let id = u32::try_from(id_u64).map_err(|_| {
                DbError::InvalidArgument("affected_shard_ids entry exceeds u32::MAX".into())
            })?;
            affected_shard_ids.push(id);
        }

        let memtables_zeroized = require_field(obj, "memtables_zeroized")?
            .as_bool()
            .ok_or_else(|| {
                DbError::InvalidArgument("erasure proof 'memtables_zeroized' must be bool".into())
            })?;
        let query_cache_invalidated = require_field(obj, "query_cache_invalidated")?
            .as_bool()
            .ok_or_else(|| {
                DbError::InvalidArgument(
                    "erasure proof 'query_cache_invalidated' must be bool".into(),
                )
            })?;
        let audit_chain_tip =
            parse_hex_32(require_field(obj, "audit_chain_tip")?, "audit_chain_tip")?;
        let pq_or_hmac_receipt_tag = parse_hex_32(
            require_field(obj, "pq_or_hmac_receipt_tag")?,
            "pq_or_hmac_receipt_tag",
        )?;

        let hybrid_pq_signature = match obj.get("hybrid_pq_signature") {
            None | Some(JsonValue::Null) => None,
            Some(v) => Some(HybridPqSignature::from_json_value(v)?),
        };
        let signer_public_key_id = match obj.get("signer_public_key_id") {
            None | Some(JsonValue::Null) => None,
            Some(v) => {
                let s = v.as_str().ok_or_else(|| {
                    DbError::InvalidArgument(
                        "erasure proof 'signer_public_key_id' must be string".into(),
                    )
                })?;
                if s.len() > MAX_PROOF_STR_LEN {
                    return Err(DbError::InvalidArgument(format!(
                        "erasure proof 'signer_public_key_id' length {} exceeds MAX_PROOF_STR_LEN ({MAX_PROOF_STR_LEN})",
                        s.len()
                    )));
                }
                Some(s.to_string())
            }
        };

        Ok(Self {
            version,
            key_name,
            key_version,
            cipher_suite,
            destroyed_key_fingerprint_blake3,
            shredded_at_ns,
            affected_tables,
            affected_shard_ids,
            memtables_zeroized,
            query_cache_invalidated,
            audit_chain_tip,
            pq_or_hmac_receipt_tag,
            hybrid_pq_signature,
            signer_public_key_id,
        })
    }

    pub fn from_json(s: &str) -> Result<Self> {
        check_proof_json_size(s)?;
        let v = json::parse(s)?;
        Self::from_json_value(&v)
    }
}

/// Standalone verification of a [`CryptoErasureProof`] receipt against the cluster attestation key
/// and (optionally) the expected BLAKE3 SIEM `audit_chain_tip`.
///
/// Rejects:
/// - invalid schema version, empty key name, `key_version == 0`, or zero fingerprint,
/// - incomplete erasure receipts where `!memtables_zeroized || !query_cache_invalidated`,
/// - audit chain tip mismatch (when `expected_audit_chain_tip` is `Some`),
/// - any field tampering or wrong `verify_key` (constant-time hybrid MAC check).
pub fn verify_erasure_proof(
    proof: &CryptoErasureProof,
    expected_audit_chain_tip: Option<&[u8; 32]>,
    verify_key: &[u8; 32],
) -> Result<bool> {
    if proof.hybrid_pq_signature.is_some() != proof.signer_public_key_id.is_some() {
        return Ok(false);
    }
    if proof.version != ERASURE_PROOF_VERSION {
        return Ok(false);
    }
    if proof.key_name.trim().is_empty() || proof.key_version == 0 {
        return Ok(false);
    }
    if proof.destroyed_key_fingerprint_blake3 == [0u8; 32] {
        return Ok(false);
    }
    if !proof.memtables_zeroized || !proof.query_cache_invalidated {
        return Ok(false);
    }
    if let Some(tip) = expected_audit_chain_tip
        && !ct_eq_32(&proof.audit_chain_tip, tip)
    {
        return Ok(false);
    }
    let expected_tag = compute_erasure_receipt_tag(proof, verify_key);
    Ok(ct_eq_32(&expected_tag, &proof.pq_or_hmac_receipt_tag))
}

/// 100% offline third-party verification of a [`CryptoErasureProof`] receipt using ONLY the
/// public [`HybridPqVerifyingKey`] (ZERO server secrets required!).
pub fn verify_erasure_proof_offline(
    proof: &CryptoErasureProof,
    expected_audit_chain_tip: Option<&[u8; 32]>,
    verifying_key: &HybridPqVerifyingKey,
) -> Result<bool> {
    if proof.version != ERASURE_PROOF_VERSION {
        return Ok(false);
    }
    if proof.key_name.trim().is_empty() || proof.key_version == 0 {
        return Ok(false);
    }
    if proof.destroyed_key_fingerprint_blake3 == [0u8; 32] {
        return Ok(false);
    }
    if !proof.memtables_zeroized || !proof.query_cache_invalidated {
        return Ok(false);
    }
    if let Some(tip) = expected_audit_chain_tip
        && !ct_eq_32(&proof.audit_chain_tip, tip)
    {
        return Ok(false);
    }
    let Some(ref sig) = proof.hybrid_pq_signature else {
        return Ok(false);
    };
    let expected_kid = verifying_key.key_id();
    if proof.signer_public_key_id.as_deref() != Some(expected_kid.as_str()) {
        return Ok(false);
    }
    let stmt = serialize_erasure_statement(proof);
    Ok(verifying_key.verify(DOMAIN_CRYPTO_ERASURE, &stmt, sig))
}

// ── Unified VerifiableProof Wrapper (for SQL `VERIFY PROOF '<json>'`) ────────────────────────────

/// Unified envelope for offline `VERIFY PROOF` parsing of either inclusion or erasure proofs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiableProof {
    Inclusion(TraceInclusionProof),
    Erasure(CryptoErasureProof),
}

impl VerifiableProof {
    pub fn to_json(&self) -> String {
        match self {
            Self::Inclusion(p) => p.to_json(),
            Self::Erasure(p) => p.to_json(),
        }
    }

    pub fn from_json(s: &str) -> Result<Self> {
        check_proof_json_size(s)?;
        let v = json::parse(s)?;
        let proof_type = v
            .get("proof_type")
            .and_then(|x| x.as_str())
            .ok_or_else(|| {
                DbError::InvalidArgument("VerifiableProof JSON missing 'proof_type'".into())
            })?;
        match proof_type {
            "trace_inclusion" => Ok(Self::Inclusion(TraceInclusionProof::from_json_value(&v)?)),
            "crypto_erasure" => Ok(Self::Erasure(CryptoErasureProof::from_json_value(&v)?)),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported proof_type '{other}' (expected 'trace_inclusion' or 'crypto_erasure')"
            ))),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_inclusion_proof_roundtrip_and_tamper() {
        let key = [0x42u8; 32];
        let entries: Vec<TraceLeafEntry> = (0..7u64)
            .map(|i| TraceLeafEntry {
                trace_id: format!("trace-{i:08x}"),
                tenant_id: "tenant_alpha".into(),
                span_count: 10 + i,
                content_hash: [i as u8; 32],
                sealed_at_ns: 1_770_000_000_000_000_000 + i,
            })
            .collect();
        let tree = TraceMerkleTree::build(&entries).unwrap();
        let root = tree.root();

        for i in 0..entries.len() {
            let proof = tree.prove(i, &key).unwrap();
            assert!(verify_inclusion_proof(&proof, &root, &key).unwrap());
            let json = proof.to_json();
            let parsed = TraceInclusionProof::from_json(&json).unwrap();
            assert_eq!(parsed, proof);
            assert!(verify_inclusion_proof(&parsed, &root, &key).unwrap());
        }

        // Tamper checks
        let mut forged = tree.prove(3, &key).unwrap();
        forged.tenant_id = "tenant_evil".into();
        assert!(!verify_inclusion_proof(&forged, &root, &key).unwrap());
    }

    #[test]
    fn test_erasure_proof_roundtrip_and_tamper() {
        let key = [0x99u8; 32];
        let fp = compute_key_metadata_fingerprint(
            "eu_pii",
            2,
            "PQ_HYBRID_MLKEM768_XCHACHA20",
            b"public-ek-metadata-commitment",
        );
        let tip = advance_audit_chain_tip(&[0x11u8; 32], b"SHRED KEY eu_pii v2");
        let receipt = CryptoErasureProof::issue(
            CryptoErasureParams {
                key_name: "eu_pii".into(),
                key_version: 2,
                cipher_suite: "PQ_HYBRID_MLKEM768_XCHACHA20".into(),
                destroyed_key_fingerprint_blake3: fp,
                shredded_at_ns: 1_770_000_123_456_789_000,
                affected_tables: vec!["patients".into(), "billing".into()],
                affected_shard_ids: vec![2, 0, 1],
                memtables_zeroized: true,
                query_cache_invalidated: true,
                audit_chain_tip: tip,
            },
            &key,
        )
        .unwrap();

        assert!(verify_erasure_proof(&receipt, Some(&tip), &key).unwrap());
        let json = receipt.to_json();
        let parsed = VerifiableProof::from_json(&json).unwrap();
        assert_eq!(parsed, VerifiableProof::Erasure(receipt.clone()));

        let mut tampered = receipt;
        tampered.affected_shard_ids.push(99);
        assert!(!verify_erasure_proof(&tampered, Some(&tip), &key).unwrap());
    }

    #[test]
    fn test_proof_json_preserves_64bit_nanosecond_timestamps_across_js_f64_boundary() {
        let key = [0x5Au8; 32];
        // Non-IEEE-754-exact 64-bit nanosecond timestamps (> Number.MAX_SAFE_INTEGER = 2^53 - 1)
        // that V8/Node.js `JSON.parse()` silently rounds if emitted as raw JSON numbers.
        let sealed_ns: u64 = 1_796_687_961_629_123_457;
        let shredded_ns: u64 = 1_796_687_961_629_987_653;

        let tree = TraceMerkleTree::build(&[TraceLeafEntry {
            trace_id: "trace-js-ns".into(),
            tenant_id: "tenant_js".into(),
            span_count: 3,
            content_hash: [0xABu8; 32],
            sealed_at_ns: sealed_ns,
        }])
        .unwrap();
        let root = tree.root();
        let inc = tree.prove(0, &key).unwrap();
        let inc_val = inc.to_json_value();
        assert_eq!(
            inc_val.get("sealed_at_ns"),
            Some(&JsonValue::String(sealed_ns.to_string())),
            "sealed_at_ns > 2^53-1 must serialize as lossless decimal string"
        );
        assert_eq!(
            inc_val.get("span_count"),
            Some(&JsonValue::Int(3)),
            "small u64 counters stay native JSON integers"
        );
        let inc_json = inc.to_json();
        let inc_rt = TraceInclusionProof::from_json(&inc_json).unwrap();
        assert_eq!(inc_rt, inc);
        assert!(verify_inclusion_proof(&inc_rt, &root, &key).unwrap());

        // Backward compatibility: integer-encoded sealed_at_ns JSON still parses and verifies.
        let legacy_inc_json = inc_json.replace(
            &format!("\"sealed_at_ns\":\"{sealed_ns}\""),
            &format!("\"sealed_at_ns\":{sealed_ns}"),
        );
        let legacy_inc = TraceInclusionProof::from_json(&legacy_inc_json).unwrap();
        assert_eq!(legacy_inc.sealed_at_ns, sealed_ns);
        assert!(verify_inclusion_proof(&legacy_inc, &root, &key).unwrap());

        let fp = compute_key_metadata_fingerprint(
            "js_pii_k",
            1,
            "PQ_HYBRID_MLKEM768_XCHACHA20",
            b"public-ek-meta",
        );
        let tip = advance_audit_chain_tip(&[0x22u8; 32], b"SHRED KEY js_pii_k v1");
        let er = CryptoErasureProof::issue(
            CryptoErasureParams {
                key_name: "js_pii_k".into(),
                key_version: 1,
                cipher_suite: "PQ_HYBRID_MLKEM768_XCHACHA20".into(),
                destroyed_key_fingerprint_blake3: fp,
                shredded_at_ns: shredded_ns,
                affected_tables: vec!["spans".into()],
                affected_shard_ids: vec![0],
                memtables_zeroized: true,
                query_cache_invalidated: true,
                audit_chain_tip: tip,
            },
            &key,
        )
        .unwrap();
        let er_val = er.to_json_value();
        assert_eq!(
            er_val.get("shredded_at_ns"),
            Some(&JsonValue::String(shredded_ns.to_string())),
            "shredded_at_ns > 2^53-1 must serialize as lossless decimal string"
        );
        let er_json = er.to_json();
        let er_rt = CryptoErasureProof::from_json(&er_json).unwrap();
        assert_eq!(er_rt, er);
        assert!(verify_erasure_proof(&er_rt, Some(&tip), &key).unwrap());

        let legacy_er_json = er_json.replace(
            &format!("\"shredded_at_ns\":\"{shredded_ns}\""),
            &format!("\"shredded_at_ns\":{shredded_ns}"),
        );
        let legacy_er = CryptoErasureProof::from_json(&legacy_er_json).unwrap();
        assert_eq!(legacy_er.shredded_at_ns, shredded_ns);
        assert!(verify_erasure_proof(&legacy_er, Some(&tip), &key).unwrap());
    }
}

#[cfg(all(test, feature = "full"))]
mod trace_leaf_commitment_tests {
    use super::*;
    use crate::model::ids::{SpanId, TraceId};
    use crate::model::span::Span;

    /// Auditors keep trace roots, so the hash of a trace without tied spans must never change.
    #[test]
    fn trace_leaf_commitment_without_ties_is_unchanged() {
        let spans: Vec<Span> = (1..=3u32)
            .map(|n| Span {
                trace_id: TraceId::from_hex("000102030405060708090a0b0c0d0e0f").unwrap(),
                span_id: SpanId::from_hex(&format!("00000000000000{n:02x}")).unwrap(),
                name: format!("step {n}"),
                output_text: format!("out {n}"),
                start_ns: 1_700_000_000_000_000_000 + u64::from(n),
                end_ns: 1_700_000_000_000_001_000 + u64::from(n),
                step_index: n,
                ..Span::default()
            })
            .collect();
        let mut refs: Vec<&Span> = spans.iter().rev().collect();
        let (count, hash, _) = compute_trace_leaf_commitment(&mut refs);
        assert_eq!(count, 3);
        let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "5b3f550f21ac7a079a0750b8674665340a55e9067c93ad9912bb10af7249339a");
    }
}
