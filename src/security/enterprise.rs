//! Pure-Rust Enterprise Security Suite for TrajectDB v0.7+:
//!
//! - **A. OIDC / JWT SSO Verifier (`OidcConfig`, `JwkKey`, `OidcVerifier`, `VerifiedJwtClaims`)**:
//!   Strict RFC 7519 / RFC 7515 validation supporting **HS256** (constant-time HMAC-SHA256) and
//!   **RS256** (real pure-Rust RSA PKCS#1 v1.5 SHA-256 via arbitrary-precision Montgomery modular
//!   exponentiation `sig^e mod n`), compatible with Okta, Auth0, Entra ID, Google Identity, and Keycloak.
//! - **B. Cloud KMS Envelope Encryption (`KmsProvider`, `LocalKmsProvider`, `VaultTransitKmsProvider`,
//!   `AwsKmsProvider`, `GcpKmsProvider`, `KmsEnvelopeManager`)**:
//!   Zero-new-crate envelope DEK generation, caching with TTL, and zero-downtime live key rotation.
//! - **C. Tamper-Evident Hash-Chained SIEM Audit Log (`AuditLogger`, `AuditEvent`, `AuditVerifyReport`)**:
//!   Mutex-serialized durable JSONL ledger chained with BLAKE3-256 hashes + CEF (Splunk/ArcSight/Datadog) export.
//! - **D. Tenant-Scoped Blob & Media ACL Registry (`MediaAclStore`)**:
//!   Atomic persistent `media_hash -> HashSet<tenant_scope>` preserving 100% cross-tenant FastCDC/image
//!   deduplication savings with strict fail-closed cross-tenant isolation.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use hkdf::Hkdf;
use sha2::Sha256;

use crate::codec::base64::{base64_decode, base64_encode, hex_decode, hex_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::aead::{
    decrypt_aead, derive_key_from_secret, encrypt_aead_with_kid, encrypt_aead_with_suite,
    envelope_key_id, generate_random_key, hkdf_sha512_derive_256, zeroize_bytes, CipherSuite,
    KeyRing,
};
use crate::crypto::blake3::{hmac_sha256, sha256, Blake3Hasher};
use crate::crypto::tls::{MaybeTlsStream, TlsClientConfig};
use crate::error::{DbError, Result};
use crate::model::ids::{now_unix_nanos, SpanId};
use crate::security::ct_str_eq;

/// 64-hex all-zero genesis hash anchoring the SIEM audit hash chain.
pub const AUDIT_GENESIS_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

/// RFC 8017 §9.2 DER DigestInfo prefix for SHA-256 (`SEQUENCE { AlgorithmIdentifier(sha256, NULL), OCTET STRING(32) }`).
const SHA256_DIGEST_INFO_PREFIX: [u8; 19] = [
    0x30, 0x31, 0x30, 0x0d, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x05,
    0x00, 0x04, 0x20,
];

/// Constant-time byte-slice equality check (prevents timing side-channels on MACs, hashes, and RSA padding).
#[inline]
pub fn ct_bytes_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

const B64URL_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// RFC 4648 §5 Base64URL encoding without `=` padding (required by RFC 7515 / RFC 7519 JWTs).
pub fn base64url_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity((input.len() * 4).div_ceil(3));
    let mut i = 0;
    while i + 3 <= input.len() {
        let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8) | (input[i + 2] as u32);
        out.push(B64URL_TABLE[((n >> 18) & 63) as usize] as char);
        out.push(B64URL_TABLE[((n >> 12) & 63) as usize] as char);
        out.push(B64URL_TABLE[((n >> 6) & 63) as usize] as char);
        out.push(B64URL_TABLE[(n & 63) as usize] as char);
        i += 3;
    }
    match input.len() - i {
        1 => {
            let n = (input[i] as u32) << 16;
            out.push(B64URL_TABLE[((n >> 18) & 63) as usize] as char);
            out.push(B64URL_TABLE[((n >> 12) & 63) as usize] as char);
        }
        2 => {
            let n = ((input[i] as u32) << 16) | ((input[i + 1] as u32) << 8);
            out.push(B64URL_TABLE[((n >> 18) & 63) as usize] as char);
            out.push(B64URL_TABLE[((n >> 12) & 63) as usize] as char);
            out.push(B64URL_TABLE[((n >> 6) & 63) as usize] as char);
        }
        _ => {}
    }
    out
}

/// Strict RFC 4648 §5 Base64URL decoding without padding (rejects `+`, `/`, `=`, whitespace,
/// invalid lengths, and non-zero canonical trailing bits to prevent JWT malleability!).
pub fn base64url_decode(s: &str) -> Result<Vec<u8>> {
    base64url_decode_inner(s, false)
}

/// Base64URL decoder for JWK fields (tolerates optional trailing `=` padding while still rejecting non-URL alphabet).
pub fn base64url_decode_jwk(s: &str) -> Result<Vec<u8>> {
    base64url_decode_inner(s, true)
}

fn base64url_decode_inner(s: &str, allow_padding: bool) -> Result<Vec<u8>> {
    let input = if allow_padding {
        s.trim_end_matches('=')
    } else {
        s
    };
    let bytes = input.as_bytes();
    if bytes.len() % 4 == 1 {
        return Err(DbError::Codec("invalid base64url length".into()));
    }
    let mut vals = Vec::with_capacity(bytes.len());
    for &b in bytes {
        let v = match b {
            b'A'..=b'Z' => b - b'A',
            b'a'..=b'z' => b - b'a' + 26,
            b'0'..=b'9' => b - b'0' + 52,
            b'-' => 62,
            b'_' => 63,
            _ => {
                return Err(DbError::Codec(format!(
                    "invalid base64url byte: 0x{b:02x}"
                )));
            }
        };
        vals.push(v);
    }
    let mut out = Vec::with_capacity((vals.len() * 3) / 4);
    let mut i = 0;
    while i + 4 <= vals.len() {
        let n = ((vals[i] as u32) << 18)
            | ((vals[i + 1] as u32) << 12)
            | ((vals[i + 2] as u32) << 6)
            | (vals[i + 3] as u32);
        out.push((n >> 16) as u8);
        out.push((n >> 8) as u8);
        out.push(n as u8);
        i += 4;
    }
    match vals.len() - i {
        0 => {}
        2 => {
            if (vals[i + 1] & 0x0F) != 0 {
                return Err(DbError::Codec(
                    "non-canonical trailing bits in base64url".into(),
                ));
            }
            let n = ((vals[i] as u32) << 18) | ((vals[i + 1] as u32) << 12);
            out.push((n >> 16) as u8);
        }
        3 => {
            if (vals[i + 2] & 0x03) != 0 {
                return Err(DbError::Codec(
                    "non-canonical trailing bits in base64url".into(),
                ));
            }
            let n = ((vals[i] as u32) << 18)
                | ((vals[i + 1] as u32) << 12)
                | ((vals[i + 2] as u32) << 6);
            out.push((n >> 16) as u8);
            out.push((n >> 8) as u8);
        }
        _ => return Err(DbError::Codec("invalid base64url length".into())),
    }
    Ok(out)
}

// ============================================================================
// Pure-Rust BigUint + Montgomery Modular Exponentiation for RS256 (RFC 8017)
// ============================================================================

/// Minimal, zero-dependency unsigned big integer (little-endian 32-bit limbs) engineered for
/// RSA PKCS#1 v1.5 modular exponentiation (`sig^e mod n` and `em^d mod n`) using Montgomery CIOS.
#[derive(Debug, Clone, PartialEq, Eq)]
struct BigUint {
    /// Little-endian 32-bit limbs with no leading zero limbs (`0` is empty `Vec`).
    limbs: Vec<u32>,
}

impl BigUint {
    fn from_be_bytes(bytes: &[u8]) -> Self {
        let trimmed = match bytes.iter().position(|&b| b != 0) {
            Some(idx) => &bytes[idx..],
            None => return Self { limbs: Vec::new() },
        };
        let limb_count = trimmed.len().div_ceil(4);
        let mut limbs = Vec::with_capacity(limb_count);
        let mut end = trimmed.len();
        while end > 0 {
            let start = end.saturating_sub(4);
            let mut w = 0u32;
            for &b in &trimmed[start..end] {
                w = (w << 8) | (b as u32);
            }
            limbs.push(w);
            end = start;
        }
        Self::from_limbs(limbs)
    }

    fn from_limbs(mut limbs: Vec<u32>) -> Self {
        while limbs.last() == Some(&0) {
            limbs.pop();
        }
        Self { limbs }
    }

    fn is_zero(&self) -> bool {
        self.limbs.is_empty()
    }

    fn is_odd(&self) -> bool {
        self.limbs.first().is_some_and(|&w| (w & 1) == 1)
    }

    fn bit_len(&self) -> usize {
        let Some(&top) = self.limbs.last() else {
            return 0;
        };
        (self.limbs.len() - 1) * 32 + (32 - top.leading_zeros() as usize)
    }

    #[inline]
    fn get_bit(&self, idx: usize) -> bool {
        let limb_idx = idx / 32;
        if limb_idx >= self.limbs.len() {
            return false;
        }
        ((self.limbs[limb_idx] >> (idx % 32)) & 1) == 1
    }

    fn to_be_bytes_padded(&self, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        for (i, &w) in self.limbs.iter().enumerate() {
            let be = w.to_be_bytes();
            for (j, &byte) in be.iter().enumerate() {
                let byte_idx_from_lsb = i * 4 + (3 - j);
                if byte_idx_from_lsb < len {
                    out[len - 1 - byte_idx_from_lsb] = byte;
                }
            }
        }
        out
    }

    fn cmp_val(&self, other: &Self) -> Ordering {
        if self.limbs.len() != other.limbs.len() {
            return self.limbs.len().cmp(&other.limbs.len());
        }
        for i in (0..self.limbs.len()).rev() {
            let c = self.limbs[i].cmp(&other.limbs[i]);
            if c != Ordering::Equal {
                return c;
            }
        }
        Ordering::Equal
    }

    /// Compute `self^exp mod modulus` using Montgomery CIOS multiplication.
    /// Preconditions: `modulus` is odd and `>= 3`, and `self < modulus`.
    fn modpow_odd(&self, exp: &Self, modulus: &Self) -> Result<Self> {
        if !modulus.is_odd() || modulus.bit_len() < 2 {
            return Err(DbError::InvalidArgument(
                "RSA modulus must be an odd integer >= 3".into(),
            ));
        }
        if self.cmp_val(modulus) != Ordering::Less {
            return Err(DbError::InvalidArgument(
                "RSA base integer must be strictly less than modulus".into(),
            ));
        }
        if exp.is_zero() {
            return Ok(Self { limbs: vec![1] });
        }
        let n = &modulus.limbs;
        let k = n.len();
        let n0_prime = mont_n0_prime(n[0]);
        let (r_mod_n, r2_mod_n) = mont_r_and_r2(n);

        let mut base_padded = vec![0u32; k];
        base_padded[..self.limbs.len()].copy_from_slice(&self.limbs);

        let base_m = mont_mul(&base_padded, &r2_mod_n, n, n0_prime);
        let mut acc_m = r_mod_n;

        let bits = exp.bit_len();
        for bit_idx in (0..bits).rev() {
            acc_m = mont_mul(&acc_m, &acc_m, n, n0_prime);
            if exp.get_bit(bit_idx) {
                acc_m = mont_mul(&acc_m, &base_m, n, n0_prime);
            }
        }

        let mut one = vec![0u32; k];
        one[0] = 1;
        let res = mont_mul(&acc_m, &one, n, n0_prime);
        Ok(Self::from_limbs(res))
    }
}

#[inline]
fn cmp_limbs_fixed(a: &[u32], b: &[u32]) -> Ordering {
    debug_assert_eq!(a.len(), b.len());
    for i in (0..a.len()).rev() {
        let c = a[i].cmp(&b[i]);
        if c != Ordering::Equal {
            return c;
        }
    }
    Ordering::Equal
}

#[inline]
fn sub_limbs_in_place(a: &mut [u32], b: &[u32]) {
    debug_assert_eq!(a.len(), b.len());
    let mut borrow = 0u64;
    for i in 0..a.len() {
        let av = a[i] as u64;
        let bv = (b[i] as u64) + borrow;
        if av >= bv {
            a[i] = (av - bv) as u32;
            borrow = 0;
        } else {
            a[i] = ((1u64 << 32) + av - bv) as u32;
            borrow = 1;
        }
    }
}

/// Compute `n0' = -n0^{-1} mod 2^32` for odd `n0` using 5 Newton-Raphson iterations.
#[inline]
fn mont_n0_prime(n0: u32) -> u32 {
    let mut inv = 1u32;
    for _ in 0..5 {
        inv = inv.wrapping_mul(2u32.wrapping_sub(n0.wrapping_mul(inv)));
    }
    inv.wrapping_neg()
}

/// Compute `(R mod n, R^2 mod n)` where `R = 2^(32 * k)` and `k = n.len()`.
fn mont_r_and_r2(n: &[u32]) -> (Vec<u32>, Vec<u32>) {
    let k = n.len();
    let mut r = vec![0u32; k];
    r[0] = 1;
    let half_steps = 32 * k;
    let mut r_mod_n = Vec::new();
    for step in 0..(half_steps * 2) {
        let mut carry = 0u32;
        for limb in &mut r {
            let next_carry = *limb >> 31;
            *limb = (*limb << 1) | carry;
            carry = next_carry;
        }
        if carry != 0 || cmp_limbs_fixed(&r, n) != Ordering::Less {
            sub_limbs_in_place(&mut r, n);
        }
        if step + 1 == half_steps {
            r_mod_n = r.clone();
        }
    }
    (r_mod_n, r)
}

/// Montgomery Coarsely Integrated Operand Scanning (CIOS) multiplication:
/// returns `a * b * R^{-1} mod n` with `0 <= result < n`.
fn mont_mul(a: &[u32], b: &[u32], n: &[u32], n0_prime: u32) -> Vec<u32> {
    let k = n.len();
    let mut t = vec![0u32; k + 2];
    for &b_limb in &b[..k] {
        let bi = b_limb as u64;
        let mut c = 0u64;
        for j in 0..k {
            let prod = (t[j] as u64) + (a[j] as u64) * bi + c;
            t[j] = prod as u32;
            c = prod >> 32;
        }
        let sum = (t[k] as u64) + c;
        t[k] = sum as u32;
        t[k + 1] = (sum >> 32) as u32;

        let m = t[0].wrapping_mul(n0_prime) as u64;
        let mut c = ((t[0] as u64) + m * (n[0] as u64)) >> 32;
        for j in 1..k {
            let prod = (t[j] as u64) + m * (n[j] as u64) + c;
            t[j - 1] = prod as u32;
            c = prod >> 32;
        }
        let sum = (t[k] as u64) + c;
        t[k - 1] = sum as u32;
        t[k] = t[k + 1].wrapping_add((sum >> 32) as u32);
        t[k + 1] = 0;
    }
    let mut out = t[..k].to_vec();
    if t[k] != 0 || cmp_limbs_fixed(&out, n) != Ordering::Less {
        sub_limbs_in_place(&mut out, n);
    }
    out
}

/// Build the exact `k`-byte RFC 8017 §9.2 EMSA-PKCS1-v1_5 encoded message for SHA-256.
fn build_emsa_pkcs1v15_sha256(message: &[u8], modulus_len: usize) -> Result<Vec<u8>> {
    let t_len = SHA256_DIGEST_INFO_PREFIX.len() + 32; // 51 bytes
    if modulus_len < t_len + 11 {
        return Err(DbError::InvalidArgument(
            "RSA modulus too short for PKCS#1 v1.5 SHA-256".into(),
        ));
    }
    let ps_len = modulus_len - t_len - 3;
    let digest = sha256(message);
    let mut em = Vec::with_capacity(modulus_len);
    em.push(0x00);
    em.push(0x01);
    em.resize(2 + ps_len, 0xFF);
    em.push(0x00);
    em.extend_from_slice(&SHA256_DIGEST_INFO_PREFIX);
    em.extend_from_slice(&digest);
    Ok(em)
}

/// Minimum allowed RSA modulus length in bytes per RFC 7518 §3.3 (2048 bits).
const MIN_RSA_MODULUS_BYTES: usize = 256;
/// Maximum allowed RSA modulus length in bytes (8192 bits, DoS guardrail).
const MAX_RSA_MODULUS_BYTES: usize = 1024;
/// Maximum Cloud KMS HTTP response size (1 MiB, prevents unbounded OOM from hostile/corrupt endpoints).
const MAX_KMS_HTTP_RESPONSE_BYTES: usize = 1024 * 1024;

/// Pure-Rust RFC 8017 RSASSA-PKCS1-v1_5-SHA256 signature verification.
/// - Enforces RFC 7518 §3.3 RSA modulus size in `[2048, 8192]` bits and odd `n`, `e >= 3`, `e < n`.
/// - Enforces exact signature length `sig.len() == k` and `0 <= sig < n`.
/// - Constructs the full exact expected PKCS#1 v1.5 padded DigestInfo and compares all `k` bytes
///   in constant time (immune to Bleichenbacher `e=3` / trailing-garbage signature forgeries!).
pub fn rsa_verify_pkcs1v15_sha256(
    n_bytes: &[u8],
    e_bytes: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool> {
    let n_trimmed = match n_bytes.iter().position(|&b| b != 0) {
        Some(idx) => &n_bytes[idx..],
        None => return Ok(false),
    };
    let k = n_trimmed.len();
    // Enforce >= 2048-bit (RFC 7518 §3.3) and <= 8192-bit RSA modulus (fail-closed against weak/DoS keys)
    if !(MIN_RSA_MODULUS_BYTES..=MAX_RSA_MODULUS_BYTES).contains(&k) {
        return Err(DbError::InvalidArgument(format!(
            "unsupported RSA modulus length: {} bits (must be 2048..=8192 per RFC 7518)",
            k * 8
        )));
    }
    if signature.len() != k {
        return Ok(false);
    }
    let n = BigUint::from_be_bytes(n_trimmed);
    let e = BigUint::from_be_bytes(e_bytes);
    if !n.is_odd() || !e.is_odd() || e.bit_len() < 2 || e.cmp_val(&n) != Ordering::Less {
        return Ok(false);
    }
    let sig = BigUint::from_be_bytes(signature);
    if sig.cmp_val(&n) != Ordering::Less {
        return Ok(false);
    }
    let m = sig.modpow_odd(&e, &n)?;
    let em = m.to_be_bytes_padded(k);
    let expected = build_emsa_pkcs1v15_sha256(message, k)?;
    Ok(ct_bytes_eq(&em, &expected))
}

/// Pure-Rust RFC 8017 RSASSA-PKCS1-v1_5-SHA256 signing helper (useful for self-issued tokens & tests).
pub fn rsa_sign_pkcs1v15_sha256(
    n_bytes: &[u8],
    d_bytes: &[u8],
    message: &[u8],
) -> Result<Vec<u8>> {
    let n_trimmed = match n_bytes.iter().position(|&b| b != 0) {
        Some(idx) => &n_bytes[idx..],
        None => return Err(DbError::InvalidArgument("empty RSA modulus".into())),
    };
    let k = n_trimmed.len();
    if !(MIN_RSA_MODULUS_BYTES..=MAX_RSA_MODULUS_BYTES).contains(&k) {
        return Err(DbError::InvalidArgument(format!(
            "unsupported RSA modulus length: {} bits (must be 2048..=8192 per RFC 7518)",
            k * 8
        )));
    }
    let n = BigUint::from_be_bytes(n_trimmed);
    let d = BigUint::from_be_bytes(d_bytes);
    let em = build_emsa_pkcs1v15_sha256(message, k)?;
    let m = BigUint::from_be_bytes(&em);
    let sig = m.modpow_odd(&d, &n)?;
    Ok(sig.to_be_bytes_padded(k))
}

// ============================================================================
// A. Pure-Rust OIDC / JWT SSO Verifier (RS256 & HS256)
// ============================================================================

/// Standard RFC 7517 JSON Web Key (`RSA` for `RS256`, `oct` for `HS256`).
#[derive(Debug, Clone)]
pub struct JwkKey {
    pub kid: Option<String>,
    pub kty: String,
    pub alg: Option<String>,
    pub key_use: Option<String>,
    /// RSA public modulus `n` (Base64URL).
    pub n: Option<String>,
    /// RSA public exponent `e` (Base64URL).
    pub e: Option<String>,
    /// Symmetric `oct` key material `k` (Base64URL).
    pub k: Option<String>,
}

impl JwkKey {
    pub fn rsa(kid: Option<String>, n_b64url: impl Into<String>, e_b64url: impl Into<String>) -> Self {
        Self {
            kid,
            kty: "RSA".into(),
            alg: Some("RS256".into()),
            key_use: Some("sig".into()),
            n: Some(n_b64url.into()),
            e: Some(e_b64url.into()),
            k: None,
        }
    }

    pub fn hs256(kid: Option<String>, secret: &[u8]) -> Self {
        Self {
            kid,
            kty: "oct".into(),
            alg: Some("HS256".into()),
            key_use: Some("sig".into()),
            n: None,
            e: None,
            k: Some(base64url_encode(secret)),
        }
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let kty = v
            .get("kty")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("JWK missing 'kty'".into()))?
            .to_string();
        let key = Self {
            kid: v.get("kid").and_then(|x| x.as_str()).map(|s| s.to_string()),
            kty,
            alg: v.get("alg").and_then(|x| x.as_str()).map(|s| s.to_string()),
            key_use: v.get("use").and_then(|x| x.as_str()).map(|s| s.to_string()),
            n: v.get("n").and_then(|x| x.as_str()).map(|s| s.to_string()),
            e: v.get("e").and_then(|x| x.as_str()).map(|s| s.to_string()),
            k: v.get("k").and_then(|x| x.as_str()).map(|s| s.to_string()),
        };
        key.validate()?;
        Ok(key)
    }

    pub fn parse_jwks_json(s: &str) -> Result<Vec<Self>> {
        let val = json::parse(s)?;
        if let Some(arr) = val.get("keys").and_then(|x| x.as_array()) {
            let mut keys = Vec::with_capacity(arr.len());
            for item in arr {
                keys.push(Self::from_json(item)?);
            }
            Ok(keys)
        } else if val.get("kty").is_some() {
            Ok(vec![Self::from_json(&val)?])
        } else {
            Err(DbError::InvalidArgument(
                "JWKS JSON must contain 'keys' array or a single JWK object".into(),
            ))
        }
    }

    pub fn validate(&self) -> Result<()> {
        if let Some(ref alg) = self.alg
            && alg.eq_ignore_ascii_case("none")
        {
            return Err(DbError::InvalidArgument(
                "JWK with alg 'none' is strictly forbidden".into(),
            ));
        }
        match self.kty.as_str() {
            "RSA" => {
                let n_str = self
                    .n
                    .as_deref()
                    .ok_or_else(|| DbError::InvalidArgument("RSA JWK missing 'n'".into()))?;
                let e_str = self
                    .e
                    .as_deref()
                    .ok_or_else(|| DbError::InvalidArgument("RSA JWK missing 'e'".into()))?;
                let n_bytes = base64url_decode_jwk(n_str)?;
                let e_bytes = base64url_decode_jwk(e_str)?;
                let n_trimmed = match n_bytes.iter().position(|&b| b != 0) {
                    Some(i) => &n_bytes[i..],
                    None => return Err(DbError::InvalidArgument("RSA JWK modulus 'n' is zero".into())),
                };
                if !(MIN_RSA_MODULUS_BYTES..=MAX_RSA_MODULUS_BYTES).contains(&n_trimmed.len()) {
                    return Err(DbError::InvalidArgument(format!(
                        "RSA JWK modulus must be 2048..=8192 bits per RFC 7518, got {} bits",
                        n_trimmed.len() * 8
                    )));
                }
                if e_bytes.is_empty() {
                    return Err(DbError::InvalidArgument("RSA JWK exponent 'e' is empty".into()));
                }
                Ok(())
            }
            "oct" => {
                let k_str = self
                    .k
                    .as_deref()
                    .ok_or_else(|| DbError::InvalidArgument("oct JWK missing 'k'".into()))?;
                let k_bytes = base64url_decode_jwk(k_str)?;
                if k_bytes.is_empty() {
                    return Err(DbError::InvalidArgument("oct JWK key 'k' is empty".into()));
                }
                Ok(())
            }
            other => Err(DbError::InvalidArgument(format!(
                "unsupported JWK kty '{other}' (expected 'RSA' or 'oct')"
            ))),
        }
    }

    /// Public redacted JSON view (NEVER exposes symmetric `oct` key material `k`!).
    pub fn to_public_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("kty".into(), JsonValue::String(self.kty.clone()));
        if let Some(ref kid) = self.kid {
            m.insert("kid".into(), JsonValue::String(kid.clone()));
        }
        if let Some(ref alg) = self.alg {
            m.insert("alg".into(), JsonValue::String(alg.clone()));
        }
        if let Some(ref u) = self.key_use {
            m.insert("use".into(), JsonValue::String(u.clone()));
        }
        if self.kty == "RSA" {
            if let Some(ref n) = self.n {
                m.insert("n".into(), JsonValue::String(n.clone()));
            }
            if let Some(ref e) = self.e {
                m.insert("e".into(), JsonValue::String(e.clone()));
            }
        }
        JsonValue::Object(m)
    }
}

/// Enterprise OIDC / JWT SSO configuration (Okta, Auth0, Entra ID, Google Identity, Keycloak).
#[derive(Debug, Clone)]
pub struct OidcConfig {
    pub issuer: String,
    pub audience: String,
    pub allowed_algs: Vec<String>,
    pub clock_skew_secs: u64,
    pub jwks: Vec<JwkKey>,
    /// Optional raw HS256 shared secret (alternative/supplement to `"oct"` JWKs).
    pub hs256_secret: Option<String>,
    /// Primary JWT claim holding user role(s) (default `"role"`).
    pub role_claim: String,
    /// Primary JWT claim holding tenant/project scope (default `"tenant_id"`).
    pub tenant_claim: String,
    /// Column name bound by auto-provisioned tenant RLS policies (default `"user_id"`).
    pub tenant_rls_column: String,
    /// Fallback RBAC role when token carries a tenant claim but no explicit role claim.
    pub default_role: String,
    /// Explicit case-insensitive allowlist of OIDC role values mapped to TrajectDB admin/superuser
    /// (default empty: NO OIDC token can escalate to admin unless explicitly allowlisted!).
    pub admin_roles: Vec<String>,
    /// Explicit case-insensitive allowlist of OIDC role values granted write privileges
    /// (default empty: unknown/unlisted OIDC roles default strictly read-only!).
    pub write_roles: Vec<String>,
    /// Optional JWKS URI metadata for operator inspection.
    pub jwks_uri: Option<String>,
}

impl OidcConfig {
    pub fn new(issuer: impl Into<String>, audience: impl Into<String>) -> Self {
        Self {
            issuer: issuer.into(),
            audience: audience.into(),
            allowed_algs: vec!["RS256".into(), "HS256".into()],
            clock_skew_secs: 60,
            jwks: Vec::new(),
            hs256_secret: None,
            role_claim: "role".into(),
            tenant_claim: "tenant_id".into(),
            tenant_rls_column: "user_id".into(),
            default_role: "oidc_reader".into(),
            admin_roles: Vec::new(),
            write_roles: Vec::new(),
            jwks_uri: None,
        }
    }

    pub fn validate(&self) -> Result<()> {
        if self.issuer.trim().is_empty() {
            return Err(DbError::InvalidArgument("OIDC config requires non-empty 'issuer'".into()));
        }
        if self.audience.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "OIDC config requires non-empty 'audience'".into(),
            ));
        }
        if self.allowed_algs.is_empty() {
            return Err(DbError::InvalidArgument(
                "OIDC config requires at least one allowed algorithm ('RS256' or 'HS256')".into(),
            ));
        }
        for alg in &self.allowed_algs {
            if alg.eq_ignore_ascii_case("none") {
                return Err(DbError::InvalidArgument(
                    "JWT algorithm 'none' is strictly forbidden".into(),
                ));
            }
            if !matches!(alg.as_str(), "RS256" | "HS256") {
                return Err(DbError::InvalidArgument(format!(
                    "unsupported OIDC JWT algorithm '{alg}' (supported: RS256, HS256)"
                )));
            }
        }
        if self.jwks.is_empty() && self.hs256_secret.as_deref().is_none_or(|s| s.is_empty()) {
            return Err(DbError::InvalidArgument(
                "OIDC config requires at least one JWK in 'jwks' or an 'hs256_secret'".into(),
            ));
        }
        for k in &self.jwks {
            k.validate()?;
        }
        Ok(())
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let issuer = v
            .get("issuer")
            .or_else(|| v.get("iss"))
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("OIDC config missing 'issuer'".into()))?
            .to_string();
        let audience = v
            .get("audience")
            .or_else(|| v.get("aud"))
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("OIDC config missing 'audience'".into()))?
            .to_string();
        let mut cfg = Self::new(issuer, audience);
        if let Some(arr) = v.get("allowed_algs").and_then(|x| x.as_array()) {
            cfg.allowed_algs = arr
                .iter()
                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                .collect();
        }
        if let Some(skew) = v.get("clock_skew_secs").and_then(|x| x.as_u64()) {
            cfg.clock_skew_secs = skew;
        }
        if let Some(jwks_val) = v.get("jwks") {
            if let Some(arr) = jwks_val.as_array() {
                for item in arr {
                    cfg.jwks.push(JwkKey::from_json(item)?);
                }
            } else if let Some(arr) = jwks_val.get("keys").and_then(|x| x.as_array()) {
                for item in arr {
                    cfg.jwks.push(JwkKey::from_json(item)?);
                }
            }
        } else if let Some(keys_arr) = v.get("keys").and_then(|x| x.as_array()) {
            for item in keys_arr {
                cfg.jwks.push(JwkKey::from_json(item)?);
            }
        }
        if let Some(sec) = v
            .get("hs256_secret")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            cfg.hs256_secret = Some(sec.to_string());
        }
        if let Some(rc) = v.get("role_claim").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            cfg.role_claim = rc.to_string();
        }
        if let Some(tc) = v
            .get("tenant_claim")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            cfg.tenant_claim = tc.to_string();
        }
        if let Some(col) = v
            .get("tenant_rls_column")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            cfg.tenant_rls_column = col.to_string();
        }
        if let Some(dr) = v
            .get("default_role")
            .and_then(|x| x.as_str())
            .filter(|s| !s.is_empty())
        {
            cfg.default_role = dr.to_string();
        }
        if let Some(arr) = v.get("admin_roles").and_then(|x| x.as_array()) {
            cfg.admin_roles = arr
                .iter()
                .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(|s| s.to_ascii_lowercase())
                .collect();
        }
        if let Some(arr) = v.get("write_roles").and_then(|x| x.as_array()) {
            cfg.write_roles = arr
                .iter()
                .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()))
                .map(|s| s.to_ascii_lowercase())
                .collect();
        }
        if let Some(uri) = v.get("jwks_uri").and_then(|x| x.as_str()).filter(|s| !s.is_empty()) {
            cfg.jwks_uri = Some(uri.to_string());
        }
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn to_public_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("issuer".into(), JsonValue::String(self.issuer.clone()));
        m.insert("audience".into(), JsonValue::String(self.audience.clone()));
        m.insert(
            "allowed_algs".into(),
            JsonValue::Array(
                self.allowed_algs
                    .iter()
                    .map(|a| JsonValue::String(a.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "clock_skew_secs".into(),
            JsonValue::Int(self.clock_skew_secs as i64),
        );
        m.insert("jwks_count".into(), JsonValue::Int(self.jwks.len() as i64));
        m.insert(
            "jwks".into(),
            JsonValue::Array(self.jwks.iter().map(|k| k.to_public_json()).collect()),
        );
        m.insert(
            "has_hs256_secret".into(),
            JsonValue::Bool(self.hs256_secret.is_some()),
        );
        m.insert("role_claim".into(), JsonValue::String(self.role_claim.clone()));
        m.insert(
            "tenant_claim".into(),
            JsonValue::String(self.tenant_claim.clone()),
        );
        m.insert(
            "tenant_rls_column".into(),
            JsonValue::String(self.tenant_rls_column.clone()),
        );
        m.insert(
            "default_role".into(),
            JsonValue::String(self.default_role.clone()),
        );
        m.insert(
            "admin_roles".into(),
            JsonValue::Array(
                self.admin_roles
                    .iter()
                    .map(|r| JsonValue::String(r.clone()))
                    .collect(),
            ),
        );
        m.insert(
            "write_roles".into(),
            JsonValue::Array(
                self.write_roles
                    .iter()
                    .map(|r| JsonValue::String(r.clone()))
                    .collect(),
            ),
        );
        if let Some(ref uri) = self.jwks_uri {
            m.insert("jwks_uri".into(), JsonValue::String(uri.clone()));
        }
        JsonValue::Object(m)
    }
}

/// Cryptographically verified JWT claims mapped onto TrajectDB RBAC & tenant RLS scope.
#[derive(Debug, Clone)]
pub struct VerifiedJwtClaims {
    pub alg: String,
    pub kid: Option<String>,
    pub sub: String,
    pub iss: String,
    pub aud: Vec<String>,
    pub exp: u64,
    pub nbf: Option<u64>,
    pub iat: Option<u64>,
    pub role: String,
    pub roles: Vec<String>,
    pub tenant_id: Option<String>,
    pub tenant_rls_column: String,
    pub is_admin: bool,
    pub can_write: bool,
    pub raw_claims: BTreeMap<String, JsonValue>,
}

/// Thread-safe, hot-reloadable pure-Rust OIDC / JWT SSO Verifier.
pub struct OidcVerifier {
    config: RwLock<Option<OidcConfig>>,
}

impl Default for OidcVerifier {
    fn default() -> Self {
        Self::new(None)
    }
}

impl OidcVerifier {
    pub fn new(config: Option<OidcConfig>) -> Self {
        Self {
            config: RwLock::new(config),
        }
    }

    pub fn is_configured(&self) -> bool {
        self.config.read().map(|g| g.is_some()).unwrap_or(false)
    }

    pub fn configure(&self, cfg: OidcConfig) -> Result<()> {
        cfg.validate()?;
        let mut g = self
            .config
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        *g = Some(cfg);
        Ok(())
    }

    pub fn config_summary(&self) -> Option<JsonValue> {
        self.config
            .read()
            .ok()
            .and_then(|g| g.as_ref().map(|c| c.to_public_json()))
    }

    pub fn config_snapshot(&self) -> Option<OidcConfig> {
        self.config.read().ok().and_then(|g| g.clone())
    }

    /// Returns true if `token` syntactically looks like a 3-part JWT (`header.payload.signature`).
    pub fn looks_like_jwt(token: &str) -> bool {
        let mut parts = token.split('.');
        let (Some(a), Some(b), Some(c), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        !a.is_empty()
            && !b.is_empty()
            && !token.bytes().any(|ch| ch.is_ascii_whitespace())
            // Allow empty signature segment here so `alg: "none"` forged tokens with empty `sig`
            // are routed straight to OidcVerifier and hard-rejected with 401!
            && (c.is_empty()
                || c.bytes()
                    .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_'))
            && a.bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_')
            && b.bytes()
                .all(|ch| ch.is_ascii_alphanumeric() || ch == b'-' || ch == b'_')
    }

    pub fn verify_jwt(&self, token: &str) -> Result<VerifiedJwtClaims> {
        let now_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        self.verify_jwt_at(token, now_secs)
    }

    /// Verify a JWT against an explicit Unix epoch timestamp in seconds (strict fail-closed).
    pub fn verify_jwt_at(&self, token: &str, now_unix_secs: u64) -> Result<VerifiedJwtClaims> {
        let cfg = {
            let g = self
                .config
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            g.clone()
                .ok_or_else(|| DbError::PermissionDenied("OIDC verifier is not configured".into()))?
        };
        verify_jwt_with_config(&cfg, token, now_unix_secs)
    }
}

fn verify_jwt_with_config(
    cfg: &OidcConfig,
    token: &str,
    now_unix_secs: u64,
) -> Result<VerifiedJwtClaims> {
    let mut parts = token.split('.');
    let (Some(header_b64), Some(payload_b64), Some(sig_b64), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(DbError::PermissionDenied(
            "malformed JWT: expected 3 dot-separated segments".into(),
        ));
    };
    if header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(DbError::PermissionDenied(
            "malformed JWT: empty header, payload, or signature segment".into(),
        ));
    }

    let header_bytes = base64url_decode(header_b64)
        .map_err(|e| DbError::PermissionDenied(format!("invalid JWT header encoding: {e}")))?;
    let header_str = std::str::from_utf8(&header_bytes)
        .map_err(|_| DbError::PermissionDenied("JWT header is not valid UTF-8".into()))?;
    let header_json = json::parse(header_str)
        .map_err(|e| DbError::PermissionDenied(format!("invalid JWT header JSON: {e}")))?;

    let alg = header_json
        .get("alg")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DbError::PermissionDenied("JWT header missing 'alg'".into()))?;
    if alg.eq_ignore_ascii_case("none") {
        return Err(DbError::PermissionDenied(
            "JWT algorithm 'none' is strictly forbidden".into(),
        ));
    }
    if !matches!(alg, "RS256" | "HS256") || !cfg.allowed_algs.iter().any(|a| a == alg) {
        return Err(DbError::PermissionDenied(format!(
            "JWT algorithm '{alg}' is not in allowed_algs"
        )));
    }
    let kid = header_json
        .get("kid")
        .and_then(|v| v.as_str())
        .map(|s| s.to_string());

    let sig_bytes = base64url_decode(sig_b64)
        .map_err(|e| DbError::PermissionDenied(format!("invalid JWT signature encoding: {e}")))?;
    let signing_input = format!("{header_b64}.{payload_b64}");

    // 1. Verify cryptographic signature BEFORE trusting ANY claim in the payload!
    let sig_valid = match alg {
        "HS256" => verify_hs256_against_config(cfg, kid.as_deref(), signing_input.as_bytes(), &sig_bytes)?,
        "RS256" => verify_rs256_against_config(cfg, kid.as_deref(), signing_input.as_bytes(), &sig_bytes)?,
        _ => false,
    };
    if !sig_valid {
        return Err(DbError::PermissionDenied(
            "JWT cryptographic signature verification failed".into(),
        ));
    }

    // 2. Parse & strictly validate RFC 7519 standard claims (`iss`, `aud`, `exp`, `nbf`, `sub`)
    let payload_bytes = base64url_decode(payload_b64)
        .map_err(|e| DbError::PermissionDenied(format!("invalid JWT payload encoding: {e}")))?;
    let payload_str = std::str::from_utf8(&payload_bytes)
        .map_err(|_| DbError::PermissionDenied("JWT payload is not valid UTF-8".into()))?;
    let payload_json = json::parse(payload_str)
        .map_err(|e| DbError::PermissionDenied(format!("invalid JWT payload JSON: {e}")))?;
    let Some(claims_map) = payload_json.as_object() else {
        return Err(DbError::PermissionDenied(
            "JWT payload must be a JSON object".into(),
        ));
    };

    let iss = claims_map
        .get("iss")
        .and_then(|v| v.as_str())
        .ok_or_else(|| DbError::PermissionDenied("JWT missing 'iss' claim".into()))?;
    if iss != cfg.issuer {
        return Err(DbError::PermissionDenied(format!(
            "JWT issuer mismatch: expected '{}', got '{iss}'",
            cfg.issuer
        )));
    }

    let aud_list: Vec<String> = match claims_map.get("aud") {
        Some(JsonValue::String(s)) => vec![s.clone()],
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(|s| s.to_string()))
            .collect(),
        _ => {
            return Err(DbError::PermissionDenied(
                "JWT missing or invalid 'aud' claim".into(),
            ));
        }
    };
    if !aud_list.iter().any(|a| a == &cfg.audience) {
        return Err(DbError::PermissionDenied(format!(
            "JWT audience mismatch: expected '{}'",
            cfg.audience
        )));
    }

    let exp = extract_strict_jwt_timestamp(claims_map.get("exp"))
        .ok_or_else(|| DbError::PermissionDenied("JWT missing or invalid 'exp' claim".into()))?;
    if now_unix_secs > exp.saturating_add(cfg.clock_skew_secs) {
        return Err(DbError::PermissionDenied("JWT token has expired".into()));
    }

    let nbf = match claims_map.get("nbf") {
        None | Some(JsonValue::Null) => None,
        Some(v) => {
            let ts = extract_strict_jwt_timestamp(Some(v)).ok_or_else(|| {
                DbError::PermissionDenied("JWT 'nbf' claim must be a valid timestamp".into())
            })?;
            if now_unix_secs.saturating_add(cfg.clock_skew_secs) < ts {
                return Err(DbError::PermissionDenied(
                    "JWT token is not yet valid ('nbf' in the future)".into(),
                ));
            }
            Some(ts)
        }
    };

    let iat = claims_map
        .get("iat")
        .and_then(|v| extract_strict_jwt_timestamp(Some(v)));

    let sub = claims_map
        .get("sub")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| DbError::PermissionDenied("JWT missing non-empty 'sub' claim".into()))?
        .to_string();

    // 3. Map role(s) and tenant scope strictly from configured `role_claim` / `tenant_claim`
    //    (ZERO silent fallbacks to `groups`/`roles`/`org_id`/`project_id`, ZERO implicit admin or write!).
    let roles = extract_string_or_array(claims_map.get(&cfg.role_claim));
    let primary_role = roles
        .first()
        .cloned()
        .unwrap_or_else(|| cfg.default_role.clone())
        .trim()
        .to_ascii_lowercase();

    let tenant_id = claims_map
        .get(&cfg.tenant_claim)
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string());

    let matches_allowlist = |allowlist: &[String]| -> bool {
        !allowlist.is_empty()
            && (allowlist.iter().any(|a| a.eq_ignore_ascii_case(&primary_role))
                || roles
                    .iter()
                    .any(|r| allowlist.iter().any(|a| a.eq_ignore_ascii_case(r))))
    };
    let is_admin = matches_allowlist(&cfg.admin_roles);
    let can_write = is_admin || matches_allowlist(&cfg.write_roles);

    Ok(VerifiedJwtClaims {
        alg: alg.to_string(),
        kid,
        sub,
        iss: iss.to_string(),
        aud: aud_list,
        exp,
        nbf,
        iat,
        role: primary_role,
        roles,
        tenant_id,
        tenant_rls_column: cfg.tenant_rls_column.clone(),
        is_admin,
        can_write,
        raw_claims: claims_map.clone(),
    })
}

fn extract_strict_jwt_timestamp(v: Option<&JsonValue>) -> Option<u64> {
    match v {
        Some(JsonValue::Int(i)) if *i >= 0 => Some(*i as u64),
        Some(JsonValue::Float(f))
            if f.is_finite() && *f >= 0.0 && *f <= u64::MAX as f64 =>
        {
            Some(*f as u64)
        }
        _ => None,
    }
}

fn extract_string_or_array(v: Option<&JsonValue>) -> Vec<String> {
    match v {
        Some(JsonValue::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        Some(JsonValue::Array(arr)) => arr
            .iter()
            .filter_map(|x| x.as_str().map(str::trim).filter(|s| !s.is_empty()))
            .map(|s| s.to_string())
            .collect(),
        _ => Vec::new(),
    }
}

fn verify_hs256_against_config(
    cfg: &OidcConfig,
    kid: Option<&str>,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<bool> {
    if sig_bytes.len() != 32 {
        return Ok(false);
    }
    let mut candidate_secrets: Vec<Vec<u8>> = Vec::new();
    let mut any_oct_jwk = false;
    for jwk in &cfg.jwks {
        if jwk.kty != "oct" {
            continue;
        }
        if let Some(ref u) = jwk.key_use
            && u != "sig"
        {
            continue;
        }
        if let Some(ref a) = jwk.alg
            && a != "HS256"
        {
            continue;
        }
        any_oct_jwk = true;
        if let Some(req_kid) = kid
            && jwk.kid.as_deref() != Some(req_kid)
        {
            continue;
        }
        if let Some(ref k_b64) = jwk.k
            && let Ok(raw) = base64url_decode_jwk(k_b64)
        {
            candidate_secrets.push(raw);
        }
    }
    if let Some(ref sec) = cfg.hs256_secret
        && !sec.is_empty()
        && (kid.is_none() || !any_oct_jwk)
    {
        candidate_secrets.push(sec.as_bytes().to_vec());
    }
    if candidate_secrets.is_empty() {
        return Ok(false);
    }
    for secret in &candidate_secrets {
        let expected = hmac_sha256(secret, signing_input);
        if ct_bytes_eq(&expected, sig_bytes) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn verify_rs256_against_config(
    cfg: &OidcConfig,
    kid: Option<&str>,
    signing_input: &[u8],
    sig_bytes: &[u8],
) -> Result<bool> {
    let mut matched_any = false;
    for jwk in &cfg.jwks {
        if jwk.kty != "RSA" {
            continue;
        }
        if let Some(ref u) = jwk.key_use
            && u != "sig"
        {
            continue;
        }
        if let Some(ref a) = jwk.alg
            && a != "RS256"
        {
            continue;
        }
        if let Some(req_kid) = kid
            && jwk.kid.as_deref() != Some(req_kid)
        {
            continue;
        }
        let (Some(n_b64), Some(e_b64)) = (jwk.n.as_deref(), jwk.e.as_deref()) else {
            continue;
        };
        let (Ok(n_bytes), Ok(e_bytes)) = (base64url_decode_jwk(n_b64), base64url_decode_jwk(e_b64))
        else {
            continue;
        };
        matched_any = true;
        if rsa_verify_pkcs1v15_sha256(&n_bytes, &e_bytes, signing_input, sig_bytes)? {
            return Ok(true);
        }
    }
    if !matched_any {
        return Ok(false);
    }
    Ok(false)
}

/// Sign a standard RFC 7519 HS256 JWT (`header.payload.signature`).
pub fn sign_jwt_hs256(
    kid: Option<&str>,
    claims: &BTreeMap<String, JsonValue>,
    secret: &[u8],
) -> String {
    let mut hdr = BTreeMap::new();
    hdr.insert("alg".into(), JsonValue::String("HS256".into()));
    hdr.insert("typ".into(), JsonValue::String("JWT".into()));
    if let Some(k) = kid {
        hdr.insert("kid".into(), JsonValue::String(k.into()));
    }
    let h_b64 = base64url_encode(JsonValue::Object(hdr).to_canonical_string().as_bytes());
    let p_b64 = base64url_encode(
        JsonValue::Object(claims.clone())
            .to_canonical_string()
            .as_bytes(),
    );
    let signing_input = format!("{h_b64}.{p_b64}");
    let mac = hmac_sha256(secret, signing_input.as_bytes());
    format!("{signing_input}.{}", base64url_encode(&mac))
}

/// Sign a standard RFC 7519 RS256 JWT (`header.payload.signature`) using pure-Rust RSA-PKCS1v1.5-SHA256.
pub fn sign_jwt_rs256(
    kid: Option<&str>,
    claims: &BTreeMap<String, JsonValue>,
    n_bytes: &[u8],
    d_bytes: &[u8],
) -> Result<String> {
    let mut hdr = BTreeMap::new();
    hdr.insert("alg".into(), JsonValue::String("RS256".into()));
    hdr.insert("typ".into(), JsonValue::String("JWT".into()));
    if let Some(k) = kid {
        hdr.insert("kid".into(), JsonValue::String(k.into()));
    }
    let h_b64 = base64url_encode(JsonValue::Object(hdr).to_canonical_string().as_bytes());
    let p_b64 = base64url_encode(
        JsonValue::Object(claims.clone())
            .to_canonical_string()
            .as_bytes(),
    );
    let signing_input = format!("{h_b64}.{p_b64}");
    let sig = rsa_sign_pkcs1v15_sha256(n_bytes, d_bytes, signing_input.as_bytes())?;
    Ok(format!("{signing_input}.{}", base64url_encode(&sig)))
}

// ============================================================================
// B. Cloud KMS Envelope Encryption Providers & Manager
// ============================================================================

/// Pluggable Cloud/Enterprise KMS envelope encryption provider trait.
pub trait KmsProvider: Send + Sync {
    /// Short provider identifier (e.g. `"local"`, `"vault_transit"`, `"aws_kms"`, `"gcp_kms"`).
    fn provider_name(&self) -> &str;
    /// Generate a fresh 256-bit (32-byte) Data Encryption Key and return `(plaintext_dek, wrapped_ciphertext)`.
    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)>;
    /// Unwrap a previously wrapped ciphertext back into the 256-bit (32-byte) plaintext DEK.
    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>>;
}

/// Local HKDF-SHA256 + NIST AES-256-GCM KMS provider supporting multi-version master-key rotation.
pub struct LocalKmsProvider {
    state: RwLock<LocalKmsState>,
}

struct LocalKmsState {
    active_version: u32,
    master_keys: BTreeMap<u32, [u8; 32]>,
}

impl LocalKmsProvider {
    pub fn from_master_key(master_key: [u8; 32]) -> Self {
        let mut master_keys = BTreeMap::new();
        master_keys.insert(1, master_key);
        Self {
            state: RwLock::new(LocalKmsState {
                active_version: 1,
                master_keys,
            }),
        }
    }

    pub fn from_secret(secret: &str) -> Self {
        Self::from_master_key(derive_key_from_secret(secret))
    }

    pub fn active_version(&self) -> Result<u32> {
        Ok(self
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .active_version)
    }

    /// Rotate the master KEK to a new version (`active_version + 1`) while retaining prior versions for unwrap.
    pub fn rotate_master_key(&self, new_master_key: [u8; 32]) -> Result<u32> {
        let mut g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let next = g
            .active_version
            .checked_add(1)
            .ok_or_else(|| DbError::InvalidArgument("KMS version overflow".into()))?;
        g.master_keys.insert(next, new_master_key);
        g.active_version = next;
        Ok(next)
    }

    fn derive_kek(master_key: &[u8; 32], key_id: &str, version: u32) -> [u8; 32] {
        let hk = Hkdf::<Sha256>::new(Some(b"trajectdb-local-kms-kek-v1"), master_key);
        let mut info = Vec::with_capacity(key_id.len() + 8);
        info.extend_from_slice(&version.to_le_bytes());
        info.extend_from_slice(key_id.as_bytes());
        let mut out = [0u8; 32];
        hk.expand(&info, &mut out)
            .expect("32-byte HKDF-SHA256 output is always valid");
        out
    }
}

impl KmsProvider for LocalKmsProvider {
    fn provider_name(&self) -> &str {
        "local"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let (ver, master) = {
            let g = self
                .state
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mk = *g
                .master_keys
                .get(&g.active_version)
                .ok_or_else(|| DbError::Corruption("active local KMS master key missing".into()))?;
            (g.active_version, mk)
        };
        let dek = generate_random_key()?;
        let kek = Self::derive_kek(&master, key_id, ver);
        let wrapped = encrypt_aead_with_kid(ver, &kek, key_id.as_bytes(), &dek)?;
        Ok((dek.to_vec(), wrapped))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let ver = envelope_key_id(wrapped)
            .ok_or_else(|| DbError::Corruption("invalid local KMS wrapped DEK envelope".into()))?;
        let master = {
            let g = self
                .state
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            *g.master_keys.get(&ver).ok_or_else(|| {
                DbError::Corruption(format!("local KMS master key version {ver} not found"))
            })?
        };
        let kek = Self::derive_kek(&master, key_id, ver);
        let pt = decrypt_aead(&kek, key_id.as_bytes(), wrapped)?;
        if pt.len() != 32 {
            return Err(DbError::Corruption(format!(
                "unwrapped DEK length mismatch: expected 32, got {}",
                pt.len()
            )));
        }
        Ok(pt)
    }
}

// ---- Shared Pure-Rust HTTP/1.1 + TLS 1.3 Client for Cloud KMS APIs ----

#[derive(Debug, Clone)]
struct ParsedEndpoint {
    use_tls: bool,
    host: String,
    port: u16,
    base_path: String,
}

fn validate_http_header_value(label: &str, value: &str) -> Result<()> {
    if value
        .bytes()
        .any(|b| b == b'\r' || b == b'\n' || b == 0 || b < 0x20 || b == 0x7f)
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid control or CR/LF character in KMS {label}"
        )));
    }
    Ok(())
}

fn validate_kms_path_segment(label: &str, value: &str, allow_slashes: bool) -> Result<()> {
    if value.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "KMS {label} must not be empty"
        )));
    }
    if value.bytes().any(|b| {
        b <= 0x20
            || b == 0x7f
            || matches!(b, b'\r' | b'\n' | b'?' | b'#' | b'\\' | b'%')
    }) {
        return Err(DbError::InvalidArgument(format!(
            "invalid character in KMS {label}"
        )));
    }
    if !allow_slashes && value.contains('/') {
        return Err(DbError::InvalidArgument(format!(
            "KMS {label} must not contain '/'"
        )));
    }
    for seg in value.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." {
            return Err(DbError::InvalidArgument(format!(
                "invalid path segment in KMS {label}"
            )));
        }
    }
    Ok(())
}

fn parse_kms_endpoint(raw: &str) -> Result<ParsedEndpoint> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#')) {
        return Err(DbError::InvalidArgument(
            "KMS endpoint contains invalid control, whitespace, or query/fragment characters"
                .into(),
        ));
    }
    let (use_tls, rest) = if let Some(r) = trimmed.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = trimmed.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(DbError::InvalidArgument(format!(
            "KMS endpoint '{raw}' must start with https:// or http://"
        )));
    };
    let (authority, base_path) = match rest.split_once('/') {
        Some((a, p)) => {
            let clean_p = p.trim_end_matches('/');
            if !clean_p.is_empty() {
                validate_kms_path_segment("endpoint base_path", clean_p, true)?;
            }
            (a, if clean_p.is_empty() { String::new() } else { format!("/{clean_p}") })
        }
        None => (rest, String::new()),
    };
    let (host, port) = if let Some(after_bracket) = authority.strip_prefix('[') {
        let (h, tail) = after_bracket.split_once(']').ok_or_else(|| {
            DbError::InvalidArgument(format!("invalid IPv6 host in endpoint '{raw}'"))
        })?;
        let p = if tail.is_empty() {
            if use_tls { 443 } else { 80 }
        } else if let Some(ps) = tail.strip_prefix(':') {
            ps.parse::<u16>().map_err(|_| {
                DbError::InvalidArgument(format!("invalid port in endpoint '{raw}'"))
            })?
        } else {
            return Err(DbError::InvalidArgument(format!(
                "invalid trailing characters '{tail}' after IPv6 host in endpoint '{raw}'"
            )));
        };
        (h.to_string(), p)
    } else if let Some((h, ps)) = authority.rsplit_once(':') {
        let p = ps.parse::<u16>().map_err(|_| {
            DbError::InvalidArgument(format!("invalid port in endpoint '{raw}'"))
        })?;
        (h.to_string(), p)
    } else {
        (authority.to_string(), if use_tls { 443 } else { 80 })
    };
    if host.is_empty() {
        return Err(DbError::InvalidArgument(format!(
            "missing host in KMS endpoint '{raw}'"
        )));
    }
    Ok(ParsedEndpoint {
        use_tls,
        host,
        port,
        base_path,
    })
}

fn is_loopback_host(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "localhost" | "::1")
}

fn kms_http_post(
    ep: &ParsedEndpoint,
    path: &str,
    headers: &[(&str, &str)],
    body: &[u8],
    tls_cfg: Option<&TlsClientConfig>,
    timeout_secs: u64,
) -> Result<(u16, Vec<u8>)> {
    kms_http_request("POST", ep, path, None, headers, body, tls_cfg, timeout_secs)
}

fn kms_http_get(
    ep: &ParsedEndpoint,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
    tls_cfg: Option<&TlsClientConfig>,
    timeout_secs: u64,
) -> Result<(u16, Vec<u8>)> {
    kms_http_request("GET", ep, path, query, headers, &[], tls_cfg, timeout_secs)
}

#[allow(clippy::too_many_arguments)]
fn kms_http_request(
    method: &str,
    ep: &ParsedEndpoint,
    path: &str,
    query: Option<&str>,
    headers: &[(&str, &str)],
    body: &[u8],
    tls_cfg: Option<&TlsClientConfig>,
    timeout_secs: u64,
) -> Result<(u16, Vec<u8>)> {
    use std::net::ToSocketAddrs;

    if !ep.use_tls && !is_loopback_host(&ep.host) {
        return Err(DbError::InvalidArgument(format!(
            "refusing plaintext HTTP KMS call to non-loopback host '{}'; use https://",
            ep.host
        )));
    }
    let full_path = if ep.base_path.is_empty() {
        path.to_string()
    } else {
        format!("{}{}", ep.base_path, path)
    };
    if !full_path.starts_with('/')
        || full_path.bytes().any(|b| b <= 0x20 || b == 0x7f || matches!(b, b'?' | b'#' | b'\\'))
        || full_path.split('/').any(|seg| seg == "..")
    {
        return Err(DbError::InvalidArgument(
            "invalid KMS HTTP request path".into(),
        ));
    }
    let request_target = if let Some(q) = query {
        if q.is_empty()
            || !q
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'=' | b'&' | b'.'))
        {
            return Err(DbError::InvalidArgument(
                "invalid KMS HTTP query string".into(),
            ));
        }
        format!("{full_path}?{q}")
    } else {
        full_path
    };
    for (k, v) in headers {
        validate_http_header_value("header name", k)?;
        if k.contains(':') || k.is_empty() || k.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(DbError::InvalidArgument("invalid KMS HTTP header name".into()));
        }
        validate_http_header_value("header value", v)?;
    }
    let connect_addr = if ep.host.contains(':') {
        format!("[{}]:{}", ep.host, ep.port)
    } else {
        format!("{}:{}", ep.host, ep.port)
    };
    let dur = Duration::from_secs(timeout_secs.max(5));
    let deadline = Instant::now() + dur;
    let addrs: Vec<_> = connect_addr
        .to_socket_addrs()
        .map_err(|e| DbError::Http(format!("KMS DNS resolve for {connect_addr} failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(DbError::Http(format!(
            "KMS DNS resolve returned no addresses for {connect_addr}"
        )));
    }
    if !ep.use_tls && addrs.iter().any(|sa| !sa.ip().is_loopback()) {
        return Err(DbError::InvalidArgument(format!(
            "refusing plaintext HTTP KMS call: '{}' resolved to non-loopback address; use https://",
            ep.host
        )));
    }
    let mut tcp_opt = None;
    let mut last_err = None;
    for sock_addr in addrs {
        if !ep.use_tls && !sock_addr.ip().is_loopback() {
            return Err(DbError::InvalidArgument(format!(
                "refusing plaintext HTTP KMS connection to non-loopback address {sock_addr}; use https://"
            )));
        }
        let rem = deadline
            .saturating_duration_since(Instant::now())
            .max(Duration::from_millis(1));
        match TcpStream::connect_timeout(&sock_addr, rem) {
            Ok(s) => {
                tcp_opt = Some(s);
                break;
            }
            Err(e) => last_err = Some(e),
        }
        if Instant::now() >= deadline {
            break;
        }
    }
    let tcp = tcp_opt.ok_or_else(|| {
        DbError::Http(format!(
            "KMS TCP connect to {connect_addr} failed: {}",
            last_err
                .map(|e| e.to_string())
                .unwrap_or_else(|| "timeout".into())
        ))
    })?;
    let _ = tcp.set_read_timeout(Some(dur));
    let _ = tcp.set_write_timeout(Some(dur));

    let mut stream = if ep.use_tls {
        let tls = match tls_cfg {
            Some(t) => t.clone(),
            None => TlsClientConfig::from_pem_files(None, None, None)?,
        };
        tls.connect_with_deadline(&ep.host, tcp, deadline)?
    } else {
        MaybeTlsStream::Plain(tcp)
    };

    let host_header = if (ep.use_tls && ep.port == 443) || (!ep.use_tls && ep.port == 80) {
        ep.host.clone()
    } else {
        connect_addr
    };
    validate_http_header_value("Host header", &host_header)?;
    let mut req = format!("{method} {request_target} HTTP/1.1\r\nHost: {host_header}\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if method != "GET" || !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    let hdr_write_res = stream
        .write_all(req.as_bytes())
        .map_err(|e| DbError::Http(format!("KMS HTTP header write failed: {e}")));
    // SAFETY: replacing UTF-8 request headers (which may carry KMS bearer/Vault tokens)
    // with zero bytes preserves valid UTF-8 before drop.
    unsafe { zeroize_bytes(req.as_bytes_mut()) };
    hdr_write_res?;
    if !body.is_empty() {
        stream
            .write_all(body)
            .map_err(|e| DbError::Http(format!("KMS HTTP body write failed: {e}")))?;
    }
    stream
        .flush()
        .map_err(|e| DbError::Http(format!("KMS HTTP flush failed: {e}")))?;

    let mut raw = Vec::new();
    let parse_res: Result<(u16, Vec<u8>)> = (|| {
        (&mut stream)
            .take((MAX_KMS_HTTP_RESPONSE_BYTES + 1) as u64)
            .read_to_end(&mut raw)
            .map_err(|e| DbError::Http(format!("KMS HTTP read failed: {e}")))?;
        if raw.len() > MAX_KMS_HTTP_RESPONSE_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "KMS HTTP response exceeded {MAX_KMS_HTTP_RESPONSE_BYTES}-byte limit"
            )));
        }

        let split = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| {
                DbError::Http("malformed KMS HTTP response (missing header separator)".into())
            })?;
        let head = String::from_utf8_lossy(&raw[..split]);
        let status: u16 = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|c| c.parse().ok())
            .ok_or_else(|| DbError::Http("malformed KMS HTTP status line".into()))?;
        let is_chunked = head
            .to_ascii_lowercase()
            .contains("transfer-encoding: chunked");
        let resp_body = if is_chunked {
            decode_http_chunked(&raw[split + 4..])?
        } else {
            raw[split + 4..].to_vec()
        };
        Ok((status, resp_body))
    })();
    zeroize_bytes(&mut raw);
    parse_res
}

fn decode_http_chunked(mut rest: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let size_line = std::str::from_utf8(&rest[..pos])
            .map_err(|_| DbError::Http("invalid UTF-8 in chunked size".into()))?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let sz = usize::from_str_radix(size_line, 16)
            .map_err(|_| DbError::Http(format!("invalid chunk size '{size_line}'")))?;
        rest = &rest[pos + 2..];
        if sz == 0 {
            break;
        }
        let need = sz
            .checked_add(2)
            .ok_or_else(|| DbError::Http("chunk size overflow in KMS response".into()))?;
        if rest.len() < need {
            return Err(DbError::Http("truncated chunked KMS response".into()));
        }
        if &rest[sz..need] != b"\r\n" {
            return Err(DbError::Http(
                "malformed chunk terminator in KMS response".into(),
            ));
        }
        if out.len().saturating_add(sz) > MAX_KMS_HTTP_RESPONSE_BYTES {
            return Err(DbError::PayloadTooLarge(format!(
                "chunked KMS response exceeded {MAX_KMS_HTTP_RESPONSE_BYTES}-byte limit"
            )));
        }
        out.extend_from_slice(&rest[..sz]);
        rest = &rest[need..];
    }
    Ok(out)
}

/// Real HTTP/TLS HashiCorp Vault Transit Engine KMS provider (Enterprise & HCP Vault)
/// supporting `/v1/{mount}/encrypt/{key}`, `/v1/{mount}/decrypt/{key}`,
/// `/v1/{mount}/datakey/plaintext/{key}`, `/v1/{mount}/keys/{key}/rotate`,
/// `X-Vault-Token`, `X-Vault-Namespace`, and per-tenant/per-column derived `context`.
#[derive(Clone)]
pub struct VaultTransitKmsProvider {
    endpoint: ParsedEndpoint,
    token: String,
    mount: String,
    namespace: Option<String>,
    context_b64: Option<String>,
    use_remote_datakey: bool,
    tls: Option<TlsClientConfig>,
    timeout_secs: u64,
}

impl VaultTransitKmsProvider {
    pub fn new(addr: &str, token: impl Into<String>) -> Result<Self> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "Vault Transit KMS requires non-empty token".into(),
            ));
        }
        validate_http_header_value("Vault token", &token)?;
        Ok(Self {
            endpoint: parse_kms_endpoint(addr)?,
            token,
            mount: "transit".into(),
            namespace: None,
            context_b64: None,
            use_remote_datakey: false,
            tls: None,
            timeout_secs: 15,
        })
    }

    pub fn with_mount(mut self, mount: impl Into<String>) -> Self {
        let m = mount.into();
        if !m.trim().is_empty() {
            self.mount = m.trim_matches('/').to_string();
        }
        self
    }

    /// Configure HashiCorp Vault Enterprise / HCP Vault `X-Vault-Namespace` header.
    pub fn with_namespace(mut self, ns: Option<String>) -> Self {
        self.namespace = ns.filter(|s| !s.trim().is_empty());
        self
    }

    /// Enable HashiCorp Vault Transit key derivation (`derived=true`) by attaching a per-tenant
    /// or per-column `context` (automatically base64-encoded for Vault Transit API calls).
    pub fn with_derived_context(mut self, context: &[u8]) -> Self {
        if context.is_empty() {
            self.context_b64 = None;
        } else {
            self.context_b64 = Some(base64_encode(context));
        }
        self
    }

    /// Configure pre-encoded Base64 `context` for Vault Transit derived keys.
    pub fn with_derived_context_b64(mut self, context_b64: Option<String>) -> Self {
        self.context_b64 = context_b64.filter(|s| !s.trim().is_empty());
        self
    }

    /// When enabled, `KmsProvider::generate_data_key` delegates directly to Vault's
    /// `POST /v1/<mount>/datakey/plaintext/<key_id>` endpoint instead of local DEK + `/encrypt/`.
    pub fn with_remote_datakey(mut self, enabled: bool) -> Self {
        self.use_remote_datakey = enabled;
        self
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.max(1);
        self
    }

    /// Generate a fresh 256-bit DEK directly inside HashiCorp Vault Transit via
    /// `POST /v1/<mount>/datakey/plaintext/<key_id>`.
    /// Returns `(wrapped_ciphertext_bytes, plaintext_dek_32)` and volatile-zeroizes temporary buffers!
    pub fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, [u8; 32])> {
        validate_kms_path_segment("Vault mount", &self.mount, true)?;
        let clean_key = key_id.trim_matches('/');
        validate_kms_path_segment("Vault key_id", clean_key, false)?;

        let mut req_obj = BTreeMap::new();
        req_obj.insert("bits".into(), JsonValue::Int(256));
        if let Some(ref ctx) = self.context_b64 {
            req_obj.insert("context".into(), JsonValue::String(ctx.clone()));
        }
        let body = JsonValue::Object(req_obj).to_canonical_string();
        let path = format!("/v1/{}/datakey/plaintext/{clean_key}", self.mount);
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Vault-Token", self.token.as_str()),
        ];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let (status, mut resp_bytes) = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            body.as_bytes(),
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        let parse_res = (|| -> Result<(Vec<u8>, [u8; 32])> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "Vault Transit datakey failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let parsed = json::parse(&resp_str)?;
            let ciphertext = parsed
                .get("data")
                .and_then(|d| d.get("ciphertext"))
                .and_then(|c| c.as_str())
                .ok_or_else(|| {
                    DbError::Http("Vault Transit datakey response missing data.ciphertext".into())
                })?;
            let pt_b64 = parsed
                .get("data")
                .and_then(|d| d.get("plaintext"))
                .and_then(|p| p.as_str())
                .ok_or_else(|| {
                    DbError::Http("Vault Transit datakey response missing data.plaintext".into())
                })?;
            let mut pt_vec = base64_decode(pt_b64)?;
            if pt_vec.len() != 32 {
                zeroize_bytes(&mut pt_vec);
                return Err(DbError::Corruption(format!(
                    "Vault Transit datakey plaintext invalid length: expected 32, got {}",
                    pt_vec.len()
                )));
            }
            let mut dek = [0u8; 32];
            dek.copy_from_slice(&pt_vec);
            zeroize_bytes(&mut pt_vec);
            Ok((ciphertext.as_bytes().to_vec(), dek))
        })();
        zeroize_bytes(&mut resp_bytes);
        parse_res
    }

    /// Rotate the remote Vault Transit encryption key via `POST /v1/<mount>/keys/<key_id>/rotate`.
    pub fn rotate_remote_key(&self, key_id: &str) -> Result<()> {
        validate_kms_path_segment("Vault mount", &self.mount, true)?;
        let clean_key = key_id.trim_matches('/');
        validate_kms_path_segment("Vault key_id", clean_key, false)?;
        let path = format!("/v1/{}/keys/{clean_key}/rotate", self.mount);
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Vault-Token", self.token.as_str()),
        ];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let (status, resp_bytes) = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            b"{}",
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        if !(200..300).contains(&status) {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            return Err(DbError::Http(format!(
                "Vault Transit key rotation failed (HTTP {status}): {}",
                resp_str.chars().take(256).collect::<String>()
            )));
        }
        Ok(())
    }
}

impl KmsProvider for VaultTransitKmsProvider {
    fn provider_name(&self) -> &str {
        "vault_transit"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        if self.use_remote_datakey {
            let (wrapped, mut dek) = VaultTransitKmsProvider::generate_data_key(self, key_id)?;
            let dek_vec = dek.to_vec();
            zeroize_bytes(&mut dek);
            return Ok((dek_vec, wrapped));
        }
        validate_kms_path_segment("Vault mount", &self.mount, true)?;
        let clean_key = key_id.trim_matches('/');
        validate_kms_path_segment("Vault key_id", clean_key, false)?;
        let mut dek = generate_random_key()?;
        let mut req_obj = BTreeMap::new();
        req_obj.insert("plaintext".into(), JsonValue::String(base64_encode(&dek)));
        if let Some(ref ctx) = self.context_b64 {
            req_obj.insert("context".into(), JsonValue::String(ctx.clone()));
        }
        let mut body_bytes = JsonValue::Object(req_obj).to_canonical_string().into_bytes();
        let path = format!("/v1/{}/encrypt/{clean_key}", self.mount);
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Vault-Token", self.token.as_str()),
        ];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let http_res = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            &body_bytes,
            self.tls.as_ref(),
            self.timeout_secs,
        );
        zeroize_bytes(&mut body_bytes);
        let (status, resp_bytes) = match http_res {
            Ok(v) => v,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        if !(200..300).contains(&status) {
            zeroize_bytes(&mut dek);
            return Err(DbError::Http(format!(
                "Vault Transit encrypt failed (HTTP {status}): {}",
                resp_str.chars().take(256).collect::<String>()
            )));
        }
        let parsed = match json::parse(&resp_str) {
            Ok(v) => v,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let ciphertext = match parsed
            .get("data")
            .and_then(|d| d.get("ciphertext"))
            .and_then(|c| c.as_str())
        {
            Some(c) => c.as_bytes().to_vec(),
            None => {
                zeroize_bytes(&mut dek);
                return Err(DbError::Http(
                    "Vault Transit encrypt response missing data.ciphertext".into(),
                ));
            }
        };
        let dek_vec = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok((dek_vec, ciphertext))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        validate_kms_path_segment("Vault mount", &self.mount, true)?;
        let clean_key = key_id.trim_matches('/');
        validate_kms_path_segment("Vault key_id", clean_key, false)?;
        let ct_str = std::str::from_utf8(wrapped)
            .map_err(|_| DbError::Corruption("Vault wrapped ciphertext is not valid UTF-8".into()))?;
        let mut req_obj = BTreeMap::new();
        req_obj.insert("ciphertext".into(), JsonValue::String(ct_str.to_string()));
        if let Some(ref ctx) = self.context_b64 {
            req_obj.insert("context".into(), JsonValue::String(ctx.clone()));
        }
        let body = JsonValue::Object(req_obj).to_canonical_string();
        let path = format!("/v1/{}/decrypt/{clean_key}", self.mount);
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Vault-Token", self.token.as_str()),
        ];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let (status, mut resp_bytes) = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            body.as_bytes(),
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        let res = (|| -> Result<Vec<u8>> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "Vault Transit decrypt failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let parsed = json::parse(&resp_str)?;
            let pt_b64 = parsed
                .get("data")
                .and_then(|d| d.get("plaintext"))
                .and_then(|p| p.as_str())
                .ok_or_else(|| {
                    DbError::Http("Vault Transit decrypt response missing data.plaintext".into())
                })?;
            let mut pt = base64_decode(pt_b64)?;
            if pt.len() != 32 {
                zeroize_bytes(&mut pt);
                return Err(DbError::Corruption(format!(
                    "Vault unwrapped DEK invalid length: expected 32, got {}",
                    pt.len()
                )));
            }
            Ok(pt)
        })();
        zeroize_bytes(&mut resp_bytes);
        res
    }
}

/// Real HTTP/TLS HashiCorp Vault KV v2 Secrets Engine KMS provider
/// (`/v1/{mount}/data/{secret_path}` with `X-Vault-Token` & optional `X-Vault-Namespace`).
///
/// Stores versioned 256-bit master KEKs in Vault KV v2 and wraps/unwraps DEKs using HKDF-SHA512 +
/// NIST AES-256-GCM bound to the KV v2 secret version (`?version=<v>`), enabling zero-downtime
/// master key rotation in Vault KV v2 without re-encrypting historical DEK envelopes!
#[derive(Clone)]
pub struct VaultKv2KmsProvider {
    endpoint: ParsedEndpoint,
    token: String,
    mount: String,
    secret_path: String,
    namespace: Option<String>,
    tls: Option<TlsClientConfig>,
    timeout_secs: u64,
}

impl VaultKv2KmsProvider {
    pub fn new(
        addr: &str,
        token: impl Into<String>,
        secret_path: impl Into<String>,
    ) -> Result<Self> {
        let token = token.into();
        if token.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "Vault KV v2 KMS requires non-empty token".into(),
            ));
        }
        validate_http_header_value("Vault token", &token)?;
        let raw_secret = secret_path.into();
        let clean_secret = raw_secret.trim_matches('/').to_string();
        validate_kms_path_segment("Vault KV v2 secret_path", &clean_secret, true)?;
        Ok(Self {
            endpoint: parse_kms_endpoint(addr)?,
            token,
            mount: "secret".into(),
            secret_path: clean_secret,
            namespace: None,
            tls: None,
            timeout_secs: 15,
        })
    }

    pub fn with_mount(mut self, mount: impl Into<String>) -> Self {
        let m = mount.into();
        if !m.trim().is_empty() {
            self.mount = m.trim_matches('/').to_string();
        }
        self
    }

    pub fn with_namespace(mut self, ns: Option<String>) -> Self {
        self.namespace = ns.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.tls = tls;
        self
    }

    pub fn with_timeout_secs(mut self, secs: u64) -> Self {
        self.timeout_secs = secs.max(1);
        self
    }

    fn derive_kv2_kek(master_key: &[u8; 32], key_id: &str, version: u32) -> [u8; 32] {
        let mut info = Vec::with_capacity(key_id.len() + 8);
        info.extend_from_slice(&version.to_le_bytes());
        info.extend_from_slice(key_id.as_bytes());
        hkdf_sha512_derive_256(master_key, b"trajectdb-vault-kv2-kek-v1", &info)
    }

    /// Write a new 256-bit master KEK version to Vault KV v2 (`POST /v1/<mount>/data/<secret_path>`).
    /// Returns the Vault KV v2 secret version number (`>= 1`).
    pub fn write_master_key(&self, master_key: &[u8; 32]) -> Result<u32> {
        validate_kms_path_segment("Vault KV v2 mount", &self.mount, true)?;
        validate_kms_path_segment("Vault KV v2 secret_path", &self.secret_path, true)?;
        let mut inner = BTreeMap::new();
        inner.insert(
            "master_key_b64".into(),
            JsonValue::String(base64_encode(master_key)),
        );
        let mut req_obj = BTreeMap::new();
        req_obj.insert("data".into(), JsonValue::Object(inner));
        let mut body_bytes = JsonValue::Object(req_obj).to_canonical_string().into_bytes();
        let path = format!("/v1/{}/data/{}", self.mount, self.secret_path);
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/json"),
            ("X-Vault-Token", self.token.as_str()),
        ];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let http_res = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            &body_bytes,
            self.tls.as_ref(),
            self.timeout_secs,
        );
        zeroize_bytes(&mut body_bytes);
        let (status, resp_bytes) = http_res?;
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "Vault KV v2 write failed (HTTP {status}): {}",
                resp_str.chars().take(256).collect::<String>()
            )));
        }
        let parsed = json::parse(&resp_str)?;
        let ver = parsed
            .get("data")
            .and_then(|d| d.get("version"))
            .and_then(|v| v.as_u64())
            .unwrap_or(1) as u32;
        Ok(ver.max(1))
    }

    /// Read a 256-bit master KEK from Vault KV v2 (`GET /v1/<mount>/data/<secret_path>[?version=<v>]`).
    pub fn read_master_key(&self, version: Option<u32>) -> Result<(u32, [u8; 32])> {
        validate_kms_path_segment("Vault KV v2 mount", &self.mount, true)?;
        validate_kms_path_segment("Vault KV v2 secret_path", &self.secret_path, true)?;
        let path = format!("/v1/{}/data/{}", self.mount, self.secret_path);
        let query_owned = version.map(|v| format!("version={v}"));
        let mut hdrs: Vec<(&str, &str)> = vec![("X-Vault-Token", self.token.as_str())];
        if let Some(ref ns) = self.namespace {
            hdrs.push(("X-Vault-Namespace", ns.as_str()));
        }
        let (status, mut resp_bytes) = kms_http_get(
            &self.endpoint,
            &path,
            query_owned.as_deref(),
            &hdrs,
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        let res = (|| -> Result<(u32, [u8; 32])> {
            let resp_str = String::from_utf8_lossy(&resp_bytes);
            if status == 404 {
                return Err(DbError::NotFound(format!(
                    "Vault KV v2 secret '{}/{}' not found",
                    self.mount, self.secret_path
                )));
            }
            if !(200..300).contains(&status) {
                return Err(DbError::Http(format!(
                    "Vault KV v2 read failed (HTTP {status}): {}",
                    resp_str.chars().take(256).collect::<String>()
                )));
            }
            let parsed = json::parse(&resp_str)?;
            let outer_data = parsed
                .get("data")
                .ok_or_else(|| DbError::Http("Vault KV v2 response missing 'data'".into()))?;
            let secret_data = outer_data
                .get("data")
                .ok_or_else(|| DbError::Http("Vault KV v2 response missing 'data.data'".into()))?;
            let ver = outer_data
                .get("metadata")
                .and_then(|m| m.get("version"))
                .and_then(|v| v.as_u64())
                .map(|v| v as u32)
                .or(version)
                .unwrap_or(1)
                .max(1);
            let mut raw = if let Some(b64) = secret_data
                .get("master_key_b64")
                .or_else(|| secret_data.get("key_b64"))
                .and_then(|v| v.as_str())
            {
                base64_decode(b64.trim())?
            } else if let Some(hex) = secret_data
                .get("master_key_hex")
                .or_else(|| secret_data.get("key"))
                .and_then(|v| v.as_str())
            {
                hex_decode(hex.trim())?
            } else {
                return Err(DbError::Http(
                    "Vault KV v2 secret missing 'master_key_b64' or 'master_key_hex'".into(),
                ));
            };
            if raw.len() != 32 {
                zeroize_bytes(&mut raw);
                return Err(DbError::Corruption(format!(
                    "Vault KV v2 master key invalid length: expected 32, got {}",
                    raw.len()
                )));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&raw);
            zeroize_bytes(&mut raw);
            Ok((ver, key))
        })();
        zeroize_bytes(&mut resp_bytes);
        res
    }

    /// Read the active KV v2 master key, or initialize one automatically if the path returns HTTP 404.
    pub fn ensure_master_key(&self) -> Result<(u32, [u8; 32])> {
        match self.read_master_key(None) {
            Ok(v) => Ok(v),
            Err(DbError::NotFound(_)) => {
                let mut key = generate_random_key()?;
                match self.write_master_key(&key) {
                    Ok(ver) => Ok((ver, key)),
                    Err(e) => {
                        zeroize_bytes(&mut key);
                        Err(e)
                    }
                }
            }
            Err(e) => Err(e),
        }
    }
}

impl KmsProvider for VaultKv2KmsProvider {
    fn provider_name(&self) -> &str {
        "vault_kv2"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let (ver, mut master) = self.ensure_master_key()?;
        let mut kek = Self::derive_kv2_kek(&master, key_id, ver);
        zeroize_bytes(&mut master);
        let mut dek = generate_random_key()?;
        let wrapped_res = encrypt_aead_with_kid(ver, &kek, key_id.as_bytes(), &dek);
        zeroize_bytes(&mut kek);
        let wrapped = match wrapped_res {
            Ok(w) => w,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let dek_vec = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok((dek_vec, wrapped))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let ver = envelope_key_id(wrapped)
            .filter(|&v| v >= 1)
            .ok_or_else(|| DbError::Corruption("invalid Vault KV v2 wrapped DEK envelope".into()))?;
        let (_, mut master) = self.read_master_key(Some(ver))?;
        let mut kek = Self::derive_kv2_kek(&master, key_id, ver);
        zeroize_bytes(&mut master);
        let pt_res = decrypt_aead(&kek, key_id.as_bytes(), wrapped);
        zeroize_bytes(&mut kek);
        let mut pt = pt_res?;
        if pt.len() != 32 {
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "Vault KV v2 unwrapped DEK invalid length: expected 32, got {}",
                pt.len()
            )));
        }
        Ok(pt)
    }
}

/// Zero-Single-Point-of-Trust Multi-Vault / Multi-Cloud Quorum Split-Key KMS Provider (`TQSK1`).
///
/// Splits every 256-bit DEK into `N` (`N >= 2`) information-theoretic secret shares:
/// `S_1, ..., S_{N-1} <- OS CSPRNG`, `S_N = DEK XOR S_1 XOR ... XOR S_{N-1}`.
/// Each share `S_i` is wrapped independently under a distinct `KmsProvider` (e.g., Share 1 in
/// HashiCorp Vault Transit + Share 2 in AWS KMS / GCP KMS / Apple Keychain / Local HSM).
/// Unwrapping requires ALL `N` providers to unwrap their respective shares and XORs them back in
/// constant time, volatile-zeroizing every share immediately. Compromising ANY `N - 1` providers
/// yields mathematically 0 bits of information about the DEK!
pub struct QuorumSplitKmsProvider {
    members: Vec<(Arc<dyn KmsProvider>, Option<String>)>,
}

impl QuorumSplitKmsProvider {
    /// Construct an `N`-of-`N` quorum split KMS provider from `N >= 2` independent providers.
    pub fn new(providers: Vec<Arc<dyn KmsProvider>>) -> Result<Self> {
        Self::with_key_ids(providers.into_iter().map(|p| (p, None)).collect())
    }

    /// Construct an `N`-of-`N` quorum split KMS provider with optional per-provider key IDs.
    pub fn with_key_ids(members: Vec<(Arc<dyn KmsProvider>, Option<String>)>) -> Result<Self> {
        if members.len() < 2 {
            return Err(DbError::InvalidArgument(
                "QuorumSplitKmsProvider requires at least 2 independent KMS providers".into(),
            ));
        }
        Ok(Self { members })
    }

    pub fn quorum_size(&self) -> usize {
        self.members.len()
    }

    pub fn provider_names(&self) -> Vec<String> {
        self.members
            .iter()
            .map(|(p, _)| p.provider_name().to_string())
            .collect()
    }

    fn share_aad(idx: usize, key_id: &str) -> Vec<u8> {
        format!("trajectdb-quorum-share-v1:{idx}:{key_id}").into_bytes()
    }

    fn compute_envelope_mac(dek: &[u8; 32], key_id: &str, shares_canonical: &str) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb-quorum-split-mac-v1\0");
        h.update(dek);
        h.update(&(key_id.len() as u64).to_le_bytes());
        h.update(key_id.as_bytes());
        h.update(&(shares_canonical.len() as u64).to_le_bytes());
        h.update(shares_canonical.as_bytes());
        h.finalize()
    }

    /// Split an explicit 256-bit `dek` across all `N` providers and seal the authenticated `TQSK1` envelope.
    pub fn wrap_dek(&self, key_id: &str, dek: &[u8; 32]) -> Result<Vec<u8>> {
        let n = self.members.len();
        let mut shares: Vec<[u8; 32]> = Vec::with_capacity(n);
        let mut last_share = *dek;
        for _ in 0..(n - 1) {
            let s = generate_random_key()?;
            for b in 0..32 {
                last_share[b] ^= s[b];
            }
            shares.push(s);
        }
        shares.push(last_share);

        let mut share_entries = Vec::with_capacity(n);
        let wrap_res: Result<()> = (|| {
            for (idx, ((provider, override_kid), share)) in
                self.members.iter().zip(shares.iter()).enumerate()
            {
                let eff_kid = override_kid.as_deref().unwrap_or(key_id);
                let (mut wrap_key_vec, wrapped_wrap_key) = provider.generate_data_key(eff_kid)?;
                if wrap_key_vec.len() != 32 {
                    zeroize_bytes(&mut wrap_key_vec);
                    return Err(DbError::Corruption(format!(
                        "quorum member {} ({}) returned {}-byte wrapping key (expected 32)",
                        idx,
                        provider.provider_name(),
                        wrap_key_vec.len()
                    )));
                }
                let mut wrap_key = [0u8; 32];
                wrap_key.copy_from_slice(&wrap_key_vec);
                zeroize_bytes(&mut wrap_key_vec);

                let aad = Self::share_aad(idx, eff_kid);
                let sealed_share_res = encrypt_aead_with_suite(
                    1,
                    CipherSuite::Aes256Gcm,
                    &wrap_key,
                    &aad,
                    share,
                );
                zeroize_bytes(&mut wrap_key);
                let sealed_share = sealed_share_res?;

                let mut sm = BTreeMap::new();
                sm.insert("idx".into(), JsonValue::Int(idx as i64));
                sm.insert(
                    "provider".into(),
                    JsonValue::String(provider.provider_name().to_string()),
                );
                sm.insert("key_id".into(), JsonValue::String(eff_kid.to_string()));
                sm.insert(
                    "wrapped_key_b64".into(),
                    JsonValue::String(base64_encode(&wrapped_wrap_key)),
                );
                sm.insert(
                    "sealed_share_b64".into(),
                    JsonValue::String(base64_encode(&sealed_share)),
                );
                share_entries.push(JsonValue::Object(sm));
            }
            Ok(())
        })();

        // Volatile-zeroize EVERY share immediately regardless of success or error!
        for s in &mut shares {
            zeroize_bytes(s);
        }
        zeroize_bytes(&mut last_share);
        wrap_res?;

        let shares_val = JsonValue::Array(share_entries);
        let shares_canonical = shares_val.to_canonical_string();
        let mac = Self::compute_envelope_mac(dek, key_id, &shares_canonical);

        let mut root = BTreeMap::new();
        root.insert("magic".into(), JsonValue::String("TQSK1".into()));
        root.insert("quorum".into(), JsonValue::Int(n as i64));
        root.insert("shares".into(), shares_val);
        root.insert("mac_hex".into(), JsonValue::String(hex_encode(&mac)));
        Ok(JsonValue::Object(root).to_canonical_string().into_bytes())
    }

    /// Unwrap a `TQSK1` envelope by querying ALL `N` providers and reconstructing the DEK via XOR.
    pub fn unwrap_dek(&self, key_id: &str, wrapped: &[u8]) -> Result<[u8; 32]> {
        let text = std::str::from_utf8(wrapped)
            .map_err(|_| DbError::Corruption("quorum split envelope is not valid UTF-8".into()))?;
        let parsed = json::parse(text)?;
        if parsed.get("magic").and_then(|v| v.as_str()) != Some("TQSK1") {
            return Err(DbError::Corruption(
                "invalid quorum split envelope magic (expected TQSK1)".into(),
            ));
        }
        let quorum = parsed
            .get("quorum")
            .and_then(|v| v.as_u64())
            .and_then(|v| usize::try_from(v).ok())
            .ok_or_else(|| {
                DbError::Corruption("quorum split envelope missing or invalid quorum".into())
            })?;
        let shares_val = parsed
            .get("shares")
            .ok_or_else(|| DbError::Corruption("quorum split envelope missing shares".into()))?;
        let shares_arr = shares_val.as_array().ok_or_else(|| {
            DbError::Corruption("quorum split envelope shares must be array".into())
        })?;
        if quorum != self.members.len() || shares_arr.len() != self.members.len() {
            return Err(DbError::PermissionDenied(format!(
                "quorum split unwrap failed: envelope requires {quorum} shares (found {}), but {} providers are configured",
                shares_arr.len(),
                self.members.len()
            )));
        }
        let mac_hex = parsed
            .get("mac_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Corruption("quorum split envelope missing mac_hex".into()))?;
        let expected_mac = hex_decode(mac_hex)?;
        if expected_mac.len() != 32 {
            return Err(DbError::Corruption(
                "quorum split envelope mac_hex must be 32 bytes".into(),
            ));
        }

        let mut dek = [0u8; 32];
        let unwrap_res: Result<()> = (|| {
            for (idx, ((provider, override_kid), item)) in
                self.members.iter().zip(shares_arr.iter()).enumerate()
            {
                let item_idx = item
                    .get("idx")
                    .and_then(|v| v.as_u64())
                    .and_then(|v| usize::try_from(v).ok())
                    .ok_or_else(|| {
                        DbError::Corruption("quorum share missing or invalid idx".into())
                    })?;
                if item_idx != idx {
                    return Err(DbError::Corruption(format!(
                        "quorum share index mismatch: expected {idx}, got {item_idx}"
                    )));
                }
                let expected_kid = override_kid.as_deref().unwrap_or(key_id);
                if item.get("key_id").and_then(|v| v.as_str()) != Some(expected_kid) {
                    return Err(DbError::Corruption(format!(
                        "quorum share {idx} key_id mismatch: expected '{expected_kid}'"
                    )));
                }
                if item.get("provider").and_then(|v| v.as_str()) != Some(provider.provider_name()) {
                    return Err(DbError::Corruption(format!(
                        "quorum share {idx} provider mismatch: expected '{}'",
                        provider.provider_name()
                    )));
                }
                let wrapped_key_b64 = item
                    .get("wrapped_key_b64")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        DbError::Corruption("quorum share missing wrapped_key_b64".into())
                    })?;
                let sealed_share_b64 = item
                    .get("sealed_share_b64")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| {
                        DbError::Corruption("quorum share missing sealed_share_b64".into())
                    })?;
                let wrapped_wrap_key = base64_decode(wrapped_key_b64)?;
                let sealed_share = base64_decode(sealed_share_b64)?;

                let mut wrap_key_vec = provider.decrypt_data_key(expected_kid, &wrapped_wrap_key)?;
                if wrap_key_vec.len() != 32 {
                    zeroize_bytes(&mut wrap_key_vec);
                    return Err(DbError::Corruption(format!(
                        "quorum member {} unwrapped invalid key length {}",
                        idx,
                        wrap_key_vec.len()
                    )));
                }
                let mut wrap_key = [0u8; 32];
                wrap_key.copy_from_slice(&wrap_key_vec);
                zeroize_bytes(&mut wrap_key_vec);

                let aad = Self::share_aad(idx, expected_kid);
                let share_res = decrypt_aead(&wrap_key, &aad, &sealed_share);
                zeroize_bytes(&mut wrap_key);
                let mut share = share_res?;
                if share.len() != 32 {
                    zeroize_bytes(&mut share);
                    return Err(DbError::Corruption(format!(
                        "quorum share {idx} decrypted to invalid length {}",
                        share.len()
                    )));
                }
                // Constant-time XOR share into reconstructed DEK
                for b in 0..32 {
                    dek[b] ^= std::hint::black_box(share[b]);
                }
                zeroize_bytes(&mut share);
            }
            Ok(())
        })();

        if let Err(e) = unwrap_res {
            zeroize_bytes(&mut dek);
            return Err(e);
        }

        let shares_canonical = shares_val.to_canonical_string();
        let actual_mac = Self::compute_envelope_mac(&dek, key_id, &shares_canonical);
        if !ct_bytes_eq(&actual_mac, &expected_mac) {
            zeroize_bytes(&mut dek);
            return Err(DbError::Corruption(
                "quorum split KMS envelope MAC mismatch (share substitution or tampering)".into(),
            ));
        }
        Ok(dek)
    }
}

impl KmsProvider for QuorumSplitKmsProvider {
    fn provider_name(&self) -> &str {
        "quorum_split"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut dek = generate_random_key()?;
        let wrapped = match self.wrap_dek(key_id, &dek) {
            Ok(w) => w,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let dek_vec = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok((dek_vec, wrapped))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let mut dek = self.unwrap_dek(key_id, wrapped)?;
        let out = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok(out)
    }
}

// ============================================================================
// B2. Apple Keychain KMS Provider & Data Protection Class Manager (Classes A/B/C)
// ============================================================================

fn validate_keychain_ident(label: &str, value: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(DbError::InvalidArgument(format!(
            "Apple Keychain {label} must be 1..=128 ASCII characters"
        )));
    }
    if trimmed.starts_with('-') {
        return Err(DbError::InvalidArgument(format!(
            "Apple Keychain {label} must not start with '-'"
        )));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(DbError::InvalidArgument(format!(
            "Apple Keychain {label} contains invalid character (only [A-Za-z0-9_.:-] allowed)"
        )));
    }
    Ok(trimmed.to_string())
}

#[cfg(target_os = "macos")]
const MACOS_SECURITY_BIN: &str = "/usr/bin/security";

#[cfg(target_os = "macos")]
fn validate_keychain_path(path: &Path) -> Result<PathBuf> {
    let raw = path.to_str().ok_or_else(|| {
        DbError::InvalidArgument("macOS keychain path must be valid UTF-8".into())
    })?;
    if raw.is_empty() {
        return Err(DbError::InvalidArgument(
            "macOS keychain path must not be empty".into(),
        ));
    }
    if raw.starts_with('-') {
        return Err(DbError::InvalidArgument(
            "macOS keychain path must not start with '-'".into(),
        ));
    }
    if raw.chars().any(|c| {
        c.is_whitespace() || c.is_control() || matches!(c, '\'' | '"' | '\\' | '\0')
    }) {
        return Err(DbError::InvalidArgument(
            "macOS keychain path contains forbidden whitespace, quote, backslash, or control character"
                .into(),
        ));
    }
    Ok(path.to_path_buf())
}

enum AppleKeychainBackend {
    /// Native macOS Keychain via hardcoded `/usr/bin/security` CLI (`Command::new("/usr/bin/security")`,
    /// interactive stdin secret delivery, ZERO shell interpolation, strictly validated identifiers & paths).
    #[cfg(target_os = "macos")]
    MacOsKeychain {
        service: String,
        keychain_path: Option<PathBuf>,
    },
    /// Portable software-backed Keychain store for Linux, headless CI, and non-interactive tests.
    Software {
        service: String,
        root_kek: [u8; 32],
        items: RwLock<HashMap<String, [u8; 32]>>,
        persist_path: Option<PathBuf>,
    },
}

impl Drop for AppleKeychainBackend {
    fn drop(&mut self) {
        match self {
            AppleKeychainBackend::Software {
                root_kek, items, ..
            } => {
                zeroize_bytes(root_kek);
                if let Ok(mut g) = items.write() {
                    for key in g.values_mut() {
                        zeroize_bytes(key);
                    }
                    g.clear();
                }
            }
            #[cfg(target_os = "macos")]
            AppleKeychainBackend::MacOsKeychain { .. } => {}
        }
    }
}

/// Apple Secure Enclave / macOS Keychain KMS provider with portable software fallback for Linux/CI.
///
/// - On macOS (`new_macos_keychain` / `new_macos_keychain_at`), interacts with the native macOS
///   Keychain through `std::process::Command::new("security").args([...])` with ZERO shell interpolation.
/// - On Linux / headless CI (`new_portable` / `new_portable_persisted`), provides an identical
///   HKDF-SHA512 + `CipherSuite::AppleDataProtectionHybrid` (`TAE3`) envelope wrapping API.
pub struct AppleKeychainKmsProvider {
    backend: AppleKeychainBackend,
}

impl AppleKeychainKmsProvider {
    /// Create a native macOS Keychain KMS provider backed by `/usr/bin/security` (macOS only).
    #[cfg(target_os = "macos")]
    pub fn new_macos_keychain(service: impl Into<String>) -> Result<Self> {
        let svc = validate_keychain_ident("service", &service.into())?;
        Ok(Self {
            backend: AppleKeychainBackend::MacOsKeychain {
                service: svc,
                keychain_path: None,
            },
        })
    }

    #[cfg(not(target_os = "macos"))]
    pub fn new_macos_keychain(_service: impl Into<String>) -> Result<Self> {
        Err(DbError::InvalidArgument(
            "native macOS Keychain requires macOS; use AppleKeychainKmsProvider::new_portable on Linux/CI"
                .into(),
        ))
    }

    /// Create a native macOS Keychain KMS provider targeting a specific `.keychain-db` path (macOS only).
    #[cfg(target_os = "macos")]
    pub fn new_macos_keychain_at(
        service: impl Into<String>,
        keychain_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let svc = validate_keychain_ident("service", &service.into())?;
        let kp = validate_keychain_path(keychain_path.as_ref())?;
        Ok(Self {
            backend: AppleKeychainBackend::MacOsKeychain {
                service: svc,
                keychain_path: Some(kp),
            },
        })
    }

    #[cfg(not(target_os = "macos"))]
    pub fn new_macos_keychain_at(
        _service: impl Into<String>,
        _keychain_path: impl AsRef<Path>,
    ) -> Result<Self> {
        Err(DbError::InvalidArgument(
            "native macOS Keychain requires macOS; use AppleKeychainKmsProvider::new_portable on Linux/CI"
                .into(),
        ))
    }

    /// Create a portable software-backed Apple Keychain KMS provider (works on macOS, Linux, and CI).
    pub fn new_portable(service: impl Into<String>, root_secret: &str) -> Result<Self> {
        let svc = validate_keychain_ident("service", &service.into())?;
        if root_secret.is_empty() {
            return Err(DbError::InvalidArgument(
                "portable Apple Keychain provider requires non-empty root_secret".into(),
            ));
        }
        let mut seed = derive_key_from_secret(root_secret);
        let root_kek = hkdf_sha512_derive_256(
            &seed,
            b"trajectdb-apple-keychain-portable-v1",
            svc.as_bytes(),
        );
        zeroize_bytes(&mut seed);
        Ok(Self {
            backend: AppleKeychainBackend::Software {
                service: svc,
                root_kek,
                items: RwLock::new(HashMap::new()),
                persist_path: None,
            },
        })
    }

    /// Create a persisted portable software-backed Apple Keychain KMS provider sealed under `root_secret`.
    pub fn new_portable_persisted(
        service: impl Into<String>,
        root_secret: &str,
        persist_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let svc = validate_keychain_ident("service", &service.into())?;
        if root_secret.is_empty() {
            return Err(DbError::InvalidArgument(
                "portable Apple Keychain provider requires non-empty root_secret".into(),
            ));
        }
        let mut seed = derive_key_from_secret(root_secret);
        let root_kek = hkdf_sha512_derive_256(
            &seed,
            b"trajectdb-apple-keychain-portable-v1",
            svc.as_bytes(),
        );
        zeroize_bytes(&mut seed);
        let path = persist_path.as_ref().to_path_buf();
        let mut loaded = HashMap::new();
        if path.exists() {
            let sealed = fs::read(&path)?;
            let aad = format!("apple-keychain-store:{svc}");
            let mut plain = decrypt_aead(&root_kek, aad.as_bytes(), &sealed)?;
            let parsed = std::str::from_utf8(&plain)
                .map_err(|_| DbError::Corruption("invalid UTF-8 in Apple Keychain store".into()))
                .and_then(json::parse);
            zeroize_bytes(&mut plain);
            let doc = parsed?;
            if let Some(obj) = doc.as_object() {
                for (k, v) in obj {
                    let clean_k = validate_keychain_ident("account", k)?;
                    let hex_s = v.as_str().ok_or_else(|| {
                        DbError::Corruption("Apple Keychain item must be hex string".into())
                    })?;
                    let mut raw = hex_decode(hex_s)?;
                    if raw.len() != 32 {
                        zeroize_bytes(&mut raw);
                        return Err(DbError::Corruption(
                            "Apple Keychain item must be 32 bytes".into(),
                        ));
                    }
                    let mut arr = [0u8; 32];
                    arr.copy_from_slice(&raw);
                    zeroize_bytes(&mut raw);
                    loaded.insert(clean_k, arr);
                }
            }
        }
        Ok(Self {
            backend: AppleKeychainBackend::Software {
                service: svc,
                root_kek,
                items: RwLock::new(loaded),
                persist_path: Some(path),
            },
        })
    }

    pub fn backend_name(&self) -> &'static str {
        match self.backend {
            #[cfg(target_os = "macos")]
            AppleKeychainBackend::MacOsKeychain { .. } => "macos_keychain",
            AppleKeychainBackend::Software { .. } => "portable_software",
        }
    }

    fn persist_software_items(
        service: &str,
        root_kek: &[u8; 32],
        items: &HashMap<String, [u8; 32]>,
        path: &Path,
    ) -> Result<()> {
        let mut root = BTreeMap::new();
        for (k, v) in items {
            root.insert(k.clone(), JsonValue::String(hex_encode(v)));
        }
        let mut pt = JsonValue::Object(root).to_canonical_string().into_bytes();
        let aad = format!("apple-keychain-store:{service}");
        let sealed_res = encrypt_aead_with_suite(
            1,
            CipherSuite::AppleDataProtectionHybrid,
            root_kek,
            aad.as_bytes(),
            &pt,
        );
        zeroize_bytes(&mut pt);
        let sealed = sealed_res?;
        atomic_write_file(path, &sealed)
    }

    fn load_or_create_kek(&self, key_id: &str, create_if_missing: bool) -> Result<[u8; 32]> {
        let account = validate_keychain_ident("key_id", key_id)?;
        match &self.backend {
            #[cfg(target_os = "macos")]
            AppleKeychainBackend::MacOsKeychain {
                service,
                keychain_path,
            } => {
                use std::process::{Command, Stdio};

                const ERR_SEC_ITEM_NOT_FOUND: i32 = 44;
                const ERR_SEC_DUPLICATE_ITEM: i32 = 45;

                let run_find = || -> Result<std::process::Output> {
                    let mut find_cmd = Command::new(MACOS_SECURITY_BIN);
                    find_cmd.args([
                        "find-generic-password",
                        "-a",
                        account.as_str(),
                        "-s",
                        service.as_str(),
                        "-w",
                    ]);
                    if let Some(kp) = keychain_path {
                        find_cmd.arg(kp);
                    }
                    find_cmd.output().map_err(|e| {
                        DbError::Io(std::io::Error::other(format!(
                            "failed to invoke {MACOS_SECURITY_BIN}: {e}"
                        )))
                    })
                };

                let parse_kek_stdout = |mut stdout: Vec<u8>| -> Result<[u8; 32]> {
                    let mut trimmed = String::from_utf8_lossy(&stdout).trim().to_string();
                    zeroize_bytes(&mut stdout);
                    let decoded = hex_decode(&trimmed);
                    // SAFETY: overwriting UTF-8 bytes with zeros keeps valid UTF-8 before drop.
                    unsafe { zeroize_bytes(trimmed.as_bytes_mut()) };
                    let mut raw = decoded?;
                    if raw.len() != 32 {
                        let len = raw.len();
                        zeroize_bytes(&mut raw);
                        return Err(DbError::Corruption(format!(
                            "macOS Keychain item '{service}/{account}' invalid length {len}"
                        )));
                    }
                    let mut kek = [0u8; 32];
                    kek.copy_from_slice(&raw);
                    zeroize_bytes(&mut raw);
                    Ok(kek)
                };

                let output = run_find()?;
                if output.status.success() {
                    return parse_kek_stdout(output.stdout);
                }
                let exit_code = output.status.code();
                if exit_code != Some(ERR_SEC_ITEM_NOT_FOUND) {
                    return Err(DbError::PermissionDenied(format!(
                        "macOS Keychain find-generic-password failed (exit {exit_code:?}): {}",
                        String::from_utf8_lossy(&output.stderr).trim()
                    )));
                }
                if !create_if_missing {
                    return Err(DbError::NotFound(format!(
                        "macOS Keychain item '{service}/{account}' not found"
                    )));
                }

                let kp_str = match keychain_path {
                    Some(kp) => Some(validate_keychain_path(kp)?.into_os_string().into_string().map_err(
                        |_| DbError::InvalidArgument("macOS keychain path must be valid UTF-8".into()),
                    )?),
                    None => None,
                };

                let mut kek = generate_random_key()?;
                let mut hex_secret = hex_encode(&kek);
                let mut stdin_cmd = String::with_capacity(160);
                stdin_cmd.push_str("add-generic-password -a ");
                stdin_cmd.push_str(account.as_str());
                stdin_cmd.push_str(" -s ");
                stdin_cmd.push_str(service.as_str());
                stdin_cmd.push_str(" -w ");
                stdin_cmd.push_str(hex_secret.as_str());
                if let Some(ref kp) = kp_str {
                    stdin_cmd.push(' ');
                    stdin_cmd.push_str(kp.as_str());
                }
                stdin_cmd.push('\n');
                // SAFETY: zeroize the temporary hex secret buffer before dropping.
                unsafe { zeroize_bytes(hex_secret.as_bytes_mut()) };

                let add_res: Result<std::process::Output> = (|| {
                    let mut child = Command::new(MACOS_SECURITY_BIN)
                        .arg("-i")
                        .stdin(Stdio::piped())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped())
                        .spawn()
                        .map_err(|e| {
                            DbError::Io(std::io::Error::other(format!(
                                "failed to spawn {MACOS_SECURITY_BIN} -i: {e}"
                            )))
                        })?;
                    let write_res = if let Some(mut stdin) = child.stdin.take() {
                        let r = stdin.write_all(stdin_cmd.as_bytes()).and_then(|()| stdin.flush());
                        drop(stdin);
                        r
                    } else {
                        Err(std::io::Error::other(
                            "macOS security -i child stdin pipe unavailable",
                        ))
                    };
                    // SAFETY: immediately volatile-zeroize interactive command buffer carrying KEK.
                    unsafe { zeroize_bytes(stdin_cmd.as_bytes_mut()) };
                    write_res.map_err(|e| {
                        let _ = child.wait();
                        DbError::Io(std::io::Error::other(format!(
                            "failed to write command to {MACOS_SECURITY_BIN} -i: {e}"
                        )))
                    })?;
                    child.wait_with_output().map_err(|e| {
                        DbError::Io(std::io::Error::other(format!(
                            "failed to wait on {MACOS_SECURITY_BIN} -i: {e}"
                        )))
                    })
                })();
                // Defense-in-depth zeroize in case spawn failed before inner zeroize ran.
                unsafe { zeroize_bytes(stdin_cmd.as_bytes_mut()) };
                drop(stdin_cmd);

                let add_out = match add_res {
                    Ok(o) => o,
                    Err(e) => {
                        zeroize_bytes(&mut kek);
                        return Err(e);
                    }
                };
                if add_out.status.success() {
                    return Ok(kek);
                }
                if add_out.status.code() == Some(ERR_SEC_DUPLICATE_ITEM) {
                    // Concurrent first-boot creation race: discard our unused KEK and load the winner.
                    zeroize_bytes(&mut kek);
                    let retry_out = run_find()?;
                    if retry_out.status.success() {
                        return parse_kek_stdout(retry_out.stdout);
                    }
                    return Err(DbError::PermissionDenied(format!(
                        "macOS Keychain retry find-generic-password failed after duplicate item (exit {:?}): {}",
                        retry_out.status.code(),
                        String::from_utf8_lossy(&retry_out.stderr).trim()
                    )));
                }
                zeroize_bytes(&mut kek);
                Err(DbError::PermissionDenied(format!(
                    "macOS Keychain add-generic-password failed (exit {:?}): {}",
                    add_out.status.code(),
                    String::from_utf8_lossy(&add_out.stderr).trim()
                )))
            }
            AppleKeychainBackend::Software {
                service,
                root_kek,
                items,
                persist_path,
            } => {
                {
                    let g = items
                        .read()
                        .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                    if let Some(existing) = g.get(&account) {
                        return Ok(*existing);
                    }
                }
                if !create_if_missing {
                    return Err(DbError::NotFound(format!(
                        "Apple Keychain item '{service}/{account}' not found"
                    )));
                }
                let mut g = items
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                if let Some(existing) = g.get(&account) {
                    return Ok(*existing);
                }
                let mut kek = generate_random_key()?;
                g.insert(account.clone(), kek);
                if let Some(p) = persist_path
                    && let Err(e) = Self::persist_software_items(service, root_kek, &g, p)
                {
                    if let Some(mut removed) = g.remove(&account) {
                        zeroize_bytes(&mut removed);
                    }
                    zeroize_bytes(&mut kek);
                    return Err(e);
                }
                Ok(kek)
            }
        }
    }

    /// Delete and zeroize a stored Keychain item (`key_id`).
    pub fn delete_key_item(&self, key_id: &str) -> Result<bool> {
        let account = validate_keychain_ident("key_id", key_id)?;
        match &self.backend {
            #[cfg(target_os = "macos")]
            AppleKeychainBackend::MacOsKeychain {
                service,
                keychain_path,
            } => {
                use std::process::Command;
                let mut del_cmd = Command::new(MACOS_SECURITY_BIN);
                del_cmd.args([
                    "delete-generic-password",
                    "-a",
                    account.as_str(),
                    "-s",
                    service.as_str(),
                ]);
                if let Some(kp) = keychain_path {
                    del_cmd.arg(kp);
                }
                let out = del_cmd.output().map_err(|e| {
                    DbError::Io(std::io::Error::other(format!(
                        "failed to invoke {MACOS_SECURITY_BIN} delete-generic-password: {e}"
                    )))
                })?;
                Ok(out.status.success())
            }
            AppleKeychainBackend::Software {
                service,
                root_kek,
                items,
                persist_path,
            } => {
                let mut g = items
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let existed = if let Some(mut old) = g.remove(&account) {
                    zeroize_bytes(&mut old);
                    true
                } else {
                    false
                };
                if existed && let Some(p) = persist_path {
                    Self::persist_software_items(service, root_kek, &g, p)?;
                }
                Ok(existed)
            }
        }
    }
}

impl KmsProvider for AppleKeychainKmsProvider {
    fn provider_name(&self) -> &str {
        "apple_keychain"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let account = validate_keychain_ident("key_id", key_id)?;
        let mut kek = self.load_or_create_kek(&account, true)?;
        let mut dek = generate_random_key()?;
        let aad = format!("apple-keychain-dek:{account}");
        let wrapped_res = encrypt_aead_with_suite(
            1,
            CipherSuite::AppleDataProtectionHybrid,
            &kek,
            aad.as_bytes(),
            &dek,
        );
        zeroize_bytes(&mut kek);
        let wrapped = match wrapped_res {
            Ok(w) => w,
            Err(e) => {
                zeroize_bytes(&mut dek);
                return Err(e);
            }
        };
        let dek_vec = dek.to_vec();
        zeroize_bytes(&mut dek);
        Ok((dek_vec, wrapped))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let account = validate_keychain_ident("key_id", key_id)?;
        let mut kek = self.load_or_create_kek(&account, false)?;
        let aad = format!("apple-keychain-dek:{account}");
        let pt_res = decrypt_aead(&kek, aad.as_bytes(), wrapped);
        zeroize_bytes(&mut kek);
        let mut pt = pt_res?;
        if pt.len() != 32 {
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "Apple Keychain unwrapped DEK invalid length: expected 32, got {}",
                pt.len()
            )));
        }
        Ok(pt)
    }
}

/// Apple iOS/macOS Data Protection inspired storage protection classes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum DataProtectionClass {
    /// Class A (`NSFileProtectionComplete`): Keys are immediately volatile-zeroized from RAM on
    /// `lock_class(Complete)` — every decrypt/encrypt fails closed until explicitly unlocked.
    Complete,
    /// Class B (`NSFileProtectionCompleteUnlessOpen`): Active open sessions may finish while
    /// locked, whereas new operations fail closed until explicitly unlocked.
    CompleteUnlessOpen,
    /// Class C (`NSFileProtectionCompleteUntilFirstAuth`): Locked at cold boot prior to first
    /// authentication, then remains available until explicitly locked or shredded.
    CompleteUntilFirstAuth,
}

impl DataProtectionClass {
    pub const ALL: [Self; 3] = [
        Self::Complete,
        Self::CompleteUnlessOpen,
        Self::CompleteUntilFirstAuth,
    ];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Complete => "Complete",
            Self::CompleteUnlessOpen => "CompleteUnlessOpen",
            Self::CompleteUntilFirstAuth => "CompleteUntilFirstAuth",
        }
    }

    pub fn class_code(&self) -> &'static str {
        match self {
            Self::Complete => "NSFileProtectionComplete",
            Self::CompleteUnlessOpen => "NSFileProtectionCompleteUnlessOpen",
            Self::CompleteUntilFirstAuth => "NSFileProtectionCompleteUntilFirstAuth",
        }
    }

    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "A" | "CLASS_A" | "COMPLETE" | "NSFILEPROTECTIONCOMPLETE" => Ok(Self::Complete),
            "B" | "CLASS_B" | "COMPLETE_UNLESS_OPEN" | "COMPLETEUNLESSOPEN"
            | "NSFILEPROTECTIONCOMPLETEUNLESSOPEN" => Ok(Self::CompleteUnlessOpen),
            "C"
            | "CLASS_C"
            | "UNTIL_FIRST_AUTH"
            | "COMPLETE_UNTIL_FIRST_AUTH"
            | "COMPLETEUNTILFIRSTAUTH"
            | "NSFILEPROTECTIONCOMPLETEUNTILFIRSTAUTH" => Ok(Self::CompleteUntilFirstAuth),
            other => Err(DbError::InvalidArgument(format!(
                "unknown Apple DataProtectionClass '{other}'"
            ))),
        }
    }
}

struct ClassKeySlot {
    wrapped_envelope: Vec<u8>,
    ring: KeyRing,
    unlocked: bool,
    shredded: bool,
    lock_epoch: u64,
    class_b_handles: Vec<KeyRing>,
}

impl Drop for ClassKeySlot {
    fn drop(&mut self) {
        let _ = self.ring.lock_and_zeroize();
        for h in &self.class_b_handles {
            let _ = h.lock_and_zeroize();
        }
        self.class_b_handles.clear();
        zeroize_bytes(&mut self.wrapped_envelope);
        self.wrapped_envelope.clear();
    }
}

/// Apple Data Protection Class-Key Manager managing isolated `Complete` (Class A),
/// `CompleteUnlessOpen` (Class B), and `CompleteUntilFirstAuth` (Class C) `KeyRing`s backed by
/// any root `KmsProvider` (e.g., `AppleKeychainKmsProvider`, `VaultTransitKmsProvider`, or
/// `QuorumSplitKmsProvider`).
pub struct DataProtectionClassManager {
    root_kms: Arc<dyn KmsProvider>,
    key_prefix: String,
    cipher_suite: CipherSuite,
    state_path: Option<PathBuf>,
    slots: RwLock<BTreeMap<DataProtectionClass, ClassKeySlot>>,
}

impl DataProtectionClassManager {
    /// Provision a new in-memory `DataProtectionClassManager` with all 3 protection classes
    /// initialized (using `CipherSuite::AppleDataProtectionHybrid` by default).
    pub fn new(root_kms: Arc<dyn KmsProvider>, key_prefix: impl Into<String>) -> Result<Self> {
        let prefix = validate_keychain_ident("key_prefix", &key_prefix.into())?;
        let suite = CipherSuite::AppleDataProtectionHybrid;
        let slots = Self::provision_fresh_slots(root_kms.as_ref(), &prefix, suite)?;
        Ok(Self {
            root_kms,
            key_prefix: prefix,
            cipher_suite: suite,
            state_path: None,
            slots: RwLock::new(slots),
        })
    }

    /// Open (or initialize on first boot) a durable `DataProtectionClassManager` persisted at `state_path`.
    ///
    /// - On first creation: generates wrapped class keys via `root_kms`, persists ONLY wrapped envelopes
    ///   (never plaintext keys!), and starts unlocked.
    /// - On subsequent cold boots: loads wrapped class envelopes in the **LOCKED** state so callers
    ///   must explicitly call `unlock_class(class)` / `unlock_all()` to unwrap class keys from KMS/Keychain!
    pub fn open(
        root_kms: Arc<dyn KmsProvider>,
        key_prefix: impl Into<String>,
        state_path: impl AsRef<Path>,
    ) -> Result<Self> {
        let prefix = validate_keychain_ident("key_prefix", &key_prefix.into())?;
        let suite = CipherSuite::AppleDataProtectionHybrid;
        let path = state_path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if path.exists() {
            let text = fs::read_to_string(&path)?;
            let doc = json::parse(&text)?;
            let mut slots = BTreeMap::new();
            let classes_obj = doc
                .get("classes")
                .and_then(|v| v.as_object())
                .ok_or_else(|| {
                    DbError::Corruption("DataProtectionClassManager state missing 'classes'".into())
                })?;
            for class in DataProtectionClass::ALL {
                let entry = classes_obj.get(class.as_str()).ok_or_else(|| {
                    DbError::Corruption(format!(
                        "DataProtectionClassManager state missing class {}",
                        class.as_str()
                    ))
                })?;
                let shredded = entry
                    .get("shredded")
                    .and_then(|v| v.as_bool())
                    .unwrap_or(false);
                let wrapped_envelope = if shredded {
                    Vec::new()
                } else {
                    let b64 = entry
                        .get("wrapped_b64")
                        .and_then(|v| v.as_str())
                        .ok_or_else(|| {
                            DbError::Corruption(format!(
                                "DataProtectionClassManager class {} missing wrapped_b64",
                                class.as_str()
                            ))
                        })?;
                    base64_decode(b64)?
                };
                let ring = KeyRing::new_named_vault_only().with_cipher_suite(suite);
                slots.insert(
                    class,
                    ClassKeySlot {
                        wrapped_envelope,
                        ring,
                        unlocked: false,
                        shredded,
                        lock_epoch: 0,
                        class_b_handles: Vec::new(),
                    },
                );
            }
            Ok(Self {
                root_kms,
                key_prefix: prefix,
                cipher_suite: suite,
                state_path: Some(path),
                slots: RwLock::new(slots),
            })
        } else {
            let slots = Self::provision_fresh_slots(root_kms.as_ref(), &prefix, suite)?;
            Self::persist_slots(&path, &prefix, &slots)?;
            Ok(Self {
                root_kms,
                key_prefix: prefix,
                cipher_suite: suite,
                state_path: Some(path),
                slots: RwLock::new(slots),
            })
        }
    }

    /// Configure the `CipherSuite` used by all per-class `KeyRing`s (default `AppleDataProtectionHybrid`).
    pub fn with_cipher_suite(mut self, suite: CipherSuite) -> Self {
        self.cipher_suite = suite;
        if let Ok(g) = self.slots.read() {
            for slot in g.values() {
                let _ = slot.ring.set_cipher_suite(suite);
            }
        }
        self
    }

    fn class_kms_key_id(prefix: &str, class: DataProtectionClass) -> String {
        format!("{prefix}:{}", class.as_str())
    }

    fn provision_fresh_slots(
        root_kms: &dyn KmsProvider,
        prefix: &str,
        suite: CipherSuite,
    ) -> Result<BTreeMap<DataProtectionClass, ClassKeySlot>> {
        let mut slots = BTreeMap::new();
        for class in DataProtectionClass::ALL {
            let kid_name = Self::class_kms_key_id(prefix, class);
            let (mut pt, wrapped) = root_kms.generate_data_key(&kid_name)?;
            if pt.len() != 32 {
                zeroize_bytes(&mut pt);
                return Err(DbError::Corruption(format!(
                    "root KMS returned {}-byte key for class {}",
                    pt.len(),
                    class.as_str()
                )));
            }
            let mut key = [0u8; 32];
            key.copy_from_slice(&pt);
            zeroize_bytes(&mut pt);
            let ring = KeyRing::new(1, key).with_cipher_suite(suite);
            zeroize_bytes(&mut key);
            slots.insert(
                class,
                ClassKeySlot {
                    wrapped_envelope: wrapped,
                    ring,
                    unlocked: true,
                    shredded: false,
                    lock_epoch: 0,
                    class_b_handles: Vec::new(),
                },
            );
        }
        Ok(slots)
    }

    fn persist_slots(
        path: &Path,
        prefix: &str,
        slots: &BTreeMap<DataProtectionClass, ClassKeySlot>,
    ) -> Result<()> {
        let mut classes = BTreeMap::new();
        for (&class, slot) in slots {
            let mut entry = BTreeMap::new();
            entry.insert("shredded".into(), JsonValue::Bool(slot.shredded));
            if !slot.shredded {
                entry.insert(
                    "wrapped_b64".into(),
                    JsonValue::String(base64_encode(&slot.wrapped_envelope)),
                );
            }
            classes.insert(class.as_str().to_string(), JsonValue::Object(entry));
        }
        let mut root = BTreeMap::new();
        root.insert("version".into(), JsonValue::Int(1));
        root.insert("key_prefix".into(), JsonValue::String(prefix.to_string()));
        root.insert("classes".into(), JsonValue::Object(classes));
        let data = JsonValue::Object(root).to_canonical_string();
        atomic_write_file(path, data.as_bytes())
    }

    pub fn is_unlocked(&self, class: DataProtectionClass) -> Result<bool> {
        let g = self
            .slots
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.get(&class).is_some_and(|s| s.unlocked && !s.shredded))
    }

    pub fn is_shredded(&self, class: DataProtectionClass) -> Result<bool> {
        let g = self
            .slots
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.get(&class).is_some_and(|s| s.shredded))
    }

    /// Retrieve the live `KeyRing` for `class` (fails closed if locked or shredded).
    /// Note: For Class A (`Complete`), calling `lock_class(Complete)` immediately volatile-zeroizes
    /// the returned `KeyRing` handle too!
    pub fn class_keyring(&self, class: DataProtectionClass) -> Result<KeyRing> {
        let g = self
            .slots
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g
            .get(&class)
            .ok_or_else(|| DbError::NotFound(format!("protection class {} missing", class.as_str())))?;
        if slot.shredded {
            return Err(DbError::PermissionDenied(format!(
                "protection class {} has been cryptographically shredded and is permanently irrecoverable",
                class.as_str()
            )));
        }
        if !slot.unlocked || !slot.ring.has_master_key() {
            return Err(DbError::PermissionDenied(format!(
                "protection class {} ({}) is LOCKED; call unlock_class() first",
                class.as_str(),
                class.class_code()
            )));
        }
        Ok(slot.ring.clone())
    }

    /// Open a session handle for `class`:
    /// - Class A (`Complete`): shares the live class `KeyRing` (immediately zeroized on `lock_class(Complete)`!).
    /// - Class B (`CompleteUnlessOpen`): returns an isolated snapshot `KeyRing` so an already-open file
    ///   session may complete after `lock_class(CompleteUnlessOpen)` while new manager accesses fail closed!
    /// - Class C (`CompleteUntilFirstAuth`): shares the live class `KeyRing`.
    pub fn open_class_session(&self, class: DataProtectionClass) -> Result<KeyRing> {
        match class {
            DataProtectionClass::CompleteUnlessOpen => {
                let mut g = self
                    .slots
                    .write()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                let slot = g.get_mut(&class).ok_or_else(|| {
                    DbError::NotFound(format!("protection class {} missing", class.as_str()))
                })?;
                if slot.shredded {
                    return Err(DbError::PermissionDenied(format!(
                        "protection class {} has been cryptographically shredded and is permanently irrecoverable",
                        class.as_str()
                    )));
                }
                if !slot.unlocked || !slot.ring.has_master_key() {
                    return Err(DbError::PermissionDenied(format!(
                        "protection class {} ({}) is LOCKED; call unlock_class() first",
                        class.as_str(),
                        class.class_code()
                    )));
                }
                let session = slot.ring.snapshot_active_key()?;
                slot.class_b_handles.push(session.clone());
                Ok(session)
            }
            DataProtectionClass::Complete | DataProtectionClass::CompleteUntilFirstAuth => {
                self.class_keyring(class)
            }
        }
    }

    fn class_aad(class: DataProtectionClass, aad: &[u8]) -> Vec<u8> {
        let tag = class.class_code().as_bytes();
        let mut out = Vec::with_capacity(tag.len() + 1 + aad.len());
        out.extend_from_slice(tag);
        out.push(b':');
        out.extend_from_slice(aad);
        out
    }

    /// Encrypt `plaintext` under `class`'s active `KeyRing` (bound to class code + `aad`).
    pub fn encrypt(
        &self,
        class: DataProtectionClass,
        aad: &[u8],
        plaintext: &[u8],
    ) -> Result<Vec<u8>> {
        let kr = self.class_keyring(class)?;
        let bound = Self::class_aad(class, aad);
        kr.encrypt(&bound, plaintext)
    }

    /// Decrypt `sealed` under `class`'s active `KeyRing` (fails closed when locked or shredded!).
    pub fn decrypt(
        &self,
        class: DataProtectionClass,
        aad: &[u8],
        sealed: &[u8],
    ) -> Result<Vec<u8>> {
        let kr = self.class_keyring(class)?;
        let bound = Self::class_aad(class, aad);
        kr.decrypt(&bound, sealed)
    }

    /// Lock `class`: immediately volatile-zeroizes that class's keys in RAM so every decrypt/encrypt
    /// (including through previously cloned `KeyRing` handles!) fails closed until unlocked!
    pub fn lock_class(&self, class: DataProtectionClass) -> Result<()> {
        let mut g = self
            .slots
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g
            .get_mut(&class)
            .ok_or_else(|| DbError::NotFound(format!("protection class {} missing", class.as_str())))?;
        slot.lock_epoch = slot.lock_epoch.wrapping_add(1);
        slot.ring.lock_and_zeroize()?;
        // Replace the slot's KeyRing with a brand-new empty vault so any retained pre-lock
        // KeyRing Arc stays permanently dead even after a subsequent unlock_class()!
        slot.ring = KeyRing::new_named_vault_only().with_cipher_suite(self.cipher_suite);
        slot.unlocked = false;
        Ok(())
    }

    /// Lock and volatile-zeroize ALL 3 protection classes immediately.
    pub fn lock_all(&self) -> Result<()> {
        for class in DataProtectionClass::ALL {
            self.lock_class(class)?;
        }
        Ok(())
    }

    /// Unlock `class` by unwrapping its sealed class key envelope through the root `KmsProvider`
    /// (e.g. macOS Keychain, HashiCorp Vault, or Quorum Split KMS). Fails permanently if shredded!
    pub fn unlock_class(&self, class: DataProtectionClass) -> Result<()> {
        let (wrapped_copy, shredded, already_unlocked, start_epoch) = {
            let g = self
                .slots
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let slot = g.get(&class).ok_or_else(|| {
                DbError::NotFound(format!("protection class {} missing", class.as_str()))
            })?;
            (
                slot.wrapped_envelope.clone(),
                slot.shredded,
                slot.unlocked,
                slot.lock_epoch,
            )
        };
        if shredded {
            return Err(DbError::PermissionDenied(format!(
                "protection class {} was cryptographically shredded and cannot be unlocked",
                class.as_str()
            )));
        }
        if already_unlocked {
            return Ok(());
        }
        let kid_name = Self::class_kms_key_id(&self.key_prefix, class);
        let mut pt = self.root_kms.decrypt_data_key(&kid_name, &wrapped_copy)?;
        if pt.len() != 32 {
            zeroize_bytes(&mut pt);
            return Err(DbError::Corruption(format!(
                "unwrapped class key for {} has invalid length {}",
                class.as_str(),
                pt.len()
            )));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&pt);
        zeroize_bytes(&mut pt);

        let mut g = self
            .slots
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g
            .get_mut(&class)
            .ok_or_else(|| DbError::NotFound(format!("protection class {} missing", class.as_str())))?;
        if slot.shredded {
            zeroize_bytes(&mut key);
            return Err(DbError::PermissionDenied(format!(
                "protection class {} was cryptographically shredded during unlock",
                class.as_str()
            )));
        }
        if slot.lock_epoch != start_epoch {
            zeroize_bytes(&mut key);
            return Err(DbError::PermissionDenied(format!(
                "protection class {} lock state changed concurrently during unlock; refusing stale unlock",
                class.as_str()
            )));
        }
        // Install a brand-new KeyRing so stale pre-lock Arc handles are never revived.
        let fresh_ring = KeyRing::new(1, key).with_cipher_suite(self.cipher_suite);
        zeroize_bytes(&mut key);
        slot.ring = fresh_ring;
        slot.unlocked = true;
        Ok(())
    }

    /// Unlock all non-shredded protection classes.
    pub fn unlock_all(&self) -> Result<()> {
        for class in DataProtectionClass::ALL {
            if !self.is_shredded(class)? {
                self.unlock_class(class)?;
            }
        }
        Ok(())
    }

    /// Cryptographically shred `class`: permanently volatile-zeroizes all RAM keys (including
    /// every live Class B session handle!) AND wipes the wrapped class envelope in RAM and on disk
    /// so all data under `class` is permanently irrecoverable!
    pub fn shred_class(&self, class: DataProtectionClass) -> Result<()> {
        let mut g = self
            .slots
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g
            .get_mut(&class)
            .ok_or_else(|| DbError::NotFound(format!("protection class {} missing", class.as_str())))?;
        slot.lock_epoch = slot.lock_epoch.wrapping_add(1);
        let mut first_err: Option<DbError> = None;
        if let Err(e) = slot.ring.lock_and_zeroize() {
            first_err = Some(e);
        }
        slot.ring = KeyRing::new_named_vault_only().with_cipher_suite(self.cipher_suite);
        for h in &slot.class_b_handles {
            if let Err(e) = h.lock_and_zeroize()
                && first_err.is_none()
            {
                first_err = Some(e);
            }
        }
        slot.class_b_handles.clear();
        zeroize_bytes(&mut slot.wrapped_envelope);
        slot.wrapped_envelope.clear();
        slot.unlocked = false;
        slot.shredded = true;
        if let Some(ref p) = self.state_path {
            Self::persist_slots(p, &self.key_prefix, &g)?;
        }
        if let Some(e) = first_err {
            return Err(e);
        }
        Ok(())
    }
}

/// Real HTTP/TLS AWS KMS provider (`TrentService.GenerateDataKey` & `TrentService.Decrypt`)
/// with pure-Rust AWS SigV4 (`AWS4-HMAC-SHA256`) request signing.
#[derive(Clone)]
pub struct AwsKmsProvider {
    endpoint: ParsedEndpoint,
    region: String,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    tls: Option<TlsClientConfig>,
    timeout_secs: u64,
}

impl AwsKmsProvider {
    pub fn new(
        region: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Result<Self> {
        let region = region.into();
        let default_ep = format!("https://kms.{region}.amazonaws.com");
        Self::with_endpoint(&default_ep, region, access_key, secret_key)
    }

    pub fn with_endpoint(
        endpoint_url: &str,
        region: impl Into<String>,
        access_key: impl Into<String>,
        secret_key: impl Into<String>,
    ) -> Result<Self> {
        let access_key = access_key.into();
        let secret_key = secret_key.into();
        let region = region.into();
        if access_key.trim().is_empty() || secret_key.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "AWS KMS provider requires non-empty access_key and secret_key".into(),
            ));
        }
        validate_http_header_value("AWS access_key", &access_key)?;
        validate_http_header_value("AWS secret_key", &secret_key)?;
        validate_http_header_value("AWS region", &region)?;
        Ok(Self {
            endpoint: parse_kms_endpoint(endpoint_url)?,
            region,
            access_key,
            secret_key,
            session_token: None,
            tls: None,
            timeout_secs: 15,
        })
    }

    pub fn with_session_token(mut self, token: Option<String>) -> Self {
        self.session_token = token.filter(|s| !s.trim().is_empty());
        self
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.tls = tls;
        self
    }

    /// Compute AWS SigV4 `Authorization` header for service `"kms"`.
    pub fn sign_kms_sigv4(
        &self,
        amz_target: &str,
        payload: &[u8],
        amz_date: &str,
        date_stamp: &str,
    ) -> String {
        let payload_hash = hex_encode(&sha256(payload));
        let host_header = if (self.endpoint.use_tls && self.endpoint.port == 443)
            || (!self.endpoint.use_tls && self.endpoint.port == 80)
        {
            self.endpoint.host.clone()
        } else {
            format!("{}:{}", self.endpoint.host, self.endpoint.port)
        };
        let content_type = "application/x-amz-json-1.1";
        let mut canonical_headers = format!(
            "content-type:{content_type}\nhost:{host_header}\nx-amz-date:{amz_date}\n"
        );
        let mut signed_parts = vec!["content-type", "host", "x-amz-date"];
        if let Some(ref tok) = self.session_token {
            canonical_headers.push_str(&format!("x-amz-security-token:{tok}\n"));
            signed_parts.push("x-amz-security-token");
        }
        canonical_headers.push_str(&format!("x-amz-target:{amz_target}\n"));
        signed_parts.push("x-amz-target");
        let signed_headers = signed_parts.join(";");

        let canonical_request = format!(
            "POST\n/\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        );
        let scope = format!("{date_stamp}/{}/kms/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            hex_encode(&sha256(canonical_request.as_bytes()))
        );

        let k_secret = format!("AWS4{}", self.secret_key);
        let k_date = hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes());
        let k_region = hmac_sha256(&k_date, self.region.as_bytes());
        let k_service = hmac_sha256(&k_region, b"kms");
        let k_signing = hmac_sha256(&k_service, b"aws4_request");
        let sig = hex_encode(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));
        format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={sig}",
            self.access_key
        )
    }

    fn call_kms_rpc(&self, target: &str, body_json: &str) -> Result<JsonValue> {
        let (amz_date, date_stamp) = current_amz_dates();
        let auth = self.sign_kms_sigv4(target, body_json.as_bytes(), &amz_date, &date_stamp);
        let mut hdrs: Vec<(&str, &str)> = vec![
            ("Content-Type", "application/x-amz-json-1.1"),
            ("X-Amz-Date", amz_date.as_str()),
            ("X-Amz-Target", target),
            ("Authorization", auth.as_str()),
        ];
        if let Some(ref tok) = self.session_token {
            hdrs.push(("X-Amz-Security-Token", tok.as_str()));
        }
        let (status, resp_bytes) = kms_http_post(
            &self.endpoint,
            "/",
            &hdrs,
            body_json.as_bytes(),
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "AWS KMS {target} failed (HTTP {status}): {}",
                resp_str.chars().take(256).collect::<String>()
            )));
        }
        json::parse(&resp_str)
    }
}

impl KmsProvider for AwsKmsProvider {
    fn provider_name(&self) -> &str {
        "aws_kms"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut req_obj = BTreeMap::new();
        req_obj.insert("KeyId".into(), JsonValue::String(key_id.to_string()));
        req_obj.insert("KeySpec".into(), JsonValue::String("AES_256".into()));
        let parsed = self.call_kms_rpc(
            "TrentService.GenerateDataKey",
            &JsonValue::Object(req_obj).to_canonical_string(),
        )?;
        let pt_b64 = parsed
            .get("Plaintext")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Http("AWS KMS GenerateDataKey missing Plaintext".into()))?;
        let ct_b64 = parsed
            .get("CiphertextBlob")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Http("AWS KMS GenerateDataKey missing CiphertextBlob".into()))?;
        let pt = base64_decode(pt_b64)?;
        let ct = base64_decode(ct_b64)?;
        if pt.len() != 32 {
            return Err(DbError::Corruption(format!(
                "AWS KMS Plaintext DEK invalid length: {}",
                pt.len()
            )));
        }
        Ok((pt, ct))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let mut req_obj = BTreeMap::new();
        req_obj.insert("KeyId".into(), JsonValue::String(key_id.to_string()));
        req_obj.insert(
            "CiphertextBlob".into(),
            JsonValue::String(base64_encode(wrapped)),
        );
        let parsed = self.call_kms_rpc(
            "TrentService.Decrypt",
            &JsonValue::Object(req_obj).to_canonical_string(),
        )?;
        let pt_b64 = parsed
            .get("Plaintext")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Http("AWS KMS Decrypt missing Plaintext".into()))?;
        let pt = base64_decode(pt_b64)?;
        if pt.len() != 32 {
            return Err(DbError::Corruption(format!(
                "AWS KMS decrypted DEK invalid length: {}",
                pt.len()
            )));
        }
        Ok(pt)
    }
}

/// Real HTTP/TLS Google Cloud KMS v1 provider (`:encrypt` & `:decrypt` with Bearer OAuth token).
#[derive(Clone)]
pub struct GcpKmsProvider {
    endpoint: ParsedEndpoint,
    access_token: String,
    tls: Option<TlsClientConfig>,
    timeout_secs: u64,
}

impl GcpKmsProvider {
    pub fn new(access_token: impl Into<String>) -> Result<Self> {
        Self::with_endpoint("https://cloudkms.googleapis.com", access_token)
    }

    pub fn with_endpoint(endpoint_url: &str, access_token: impl Into<String>) -> Result<Self> {
        let access_token = access_token.into();
        if access_token.trim().is_empty() {
            return Err(DbError::InvalidArgument(
                "GCP KMS provider requires non-empty OAuth Bearer access_token".into(),
            ));
        }
        validate_http_header_value("GCP access_token", &access_token)?;
        Ok(Self {
            endpoint: parse_kms_endpoint(endpoint_url)?,
            access_token,
            tls: None,
            timeout_secs: 15,
        })
    }

    pub fn with_tls(mut self, tls: Option<TlsClientConfig>) -> Self {
        self.tls = tls;
        self
    }
}

impl KmsProvider for GcpKmsProvider {
    fn provider_name(&self) -> &str {
        "gcp_kms"
    }

    fn generate_data_key(&self, key_id: &str) -> Result<(Vec<u8>, Vec<u8>)> {
        let clean_key = key_id.trim_start_matches('/');
        validate_kms_path_segment("GCP key_id", clean_key, true)?;
        let dek = generate_random_key()?;
        let mut req_obj = BTreeMap::new();
        req_obj.insert("plaintext".into(), JsonValue::String(base64_encode(&dek)));
        let body = JsonValue::Object(req_obj).to_canonical_string();
        let path = format!("/v1/{clean_key}:encrypt");
        let auth_hdr = format!("Bearer {}", self.access_token);
        let hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", auth_hdr.as_str()),
        ];
        let (status, resp_bytes) = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            body.as_bytes(),
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "GCP KMS encrypt failed (HTTP {status}): {}",
                resp_str.chars().take(256).collect::<String>()
            )));
        }
        let parsed = json::parse(&resp_str)?;
        let ct_b64 = parsed
            .get("ciphertext")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Http("GCP KMS encrypt response missing ciphertext".into()))?;
        let ct = base64_decode(ct_b64)?;
        Ok((dek.to_vec(), ct))
    }

    fn decrypt_data_key(&self, key_id: &str, wrapped: &[u8]) -> Result<Vec<u8>> {
        let clean_key = key_id.trim_start_matches('/');
        validate_kms_path_segment("GCP key_id", clean_key, true)?;
        let mut req_obj = BTreeMap::new();
        req_obj.insert(
            "ciphertext".into(),
            JsonValue::String(base64_encode(wrapped)),
        );
        let body = JsonValue::Object(req_obj).to_canonical_string();
        let path = format!("/v1/{clean_key}:decrypt");
        let auth_hdr = format!("Bearer {}", self.access_token);
        let hdrs = [
            ("Content-Type", "application/json"),
            ("Authorization", auth_hdr.as_str()),
        ];
        let (status, resp_bytes) = kms_http_post(
            &self.endpoint,
            &path,
            &hdrs,
            body.as_bytes(),
            self.tls.as_ref(),
            self.timeout_secs,
        )?;
        let resp_str = String::from_utf8_lossy(&resp_bytes);
        if !(200..300).contains(&status) {
            return Err(DbError::Http(format!(
                "GCP KMS decrypt failed (HTTP {status}): {}",
                resp_str.chars().take(256).collect::<String>()
            )));
        }
        let parsed = json::parse(&resp_str)?;
        let pt_b64 = parsed
            .get("plaintext")
            .and_then(|v| v.as_str())
            .ok_or_else(|| DbError::Http("GCP KMS decrypt response missing plaintext".into()))?;
        let pt = base64_decode(pt_b64)?;
        if pt.len() != 32 {
            return Err(DbError::Corruption(format!(
                "GCP KMS decrypted DEK invalid length: {}",
                pt.len()
            )));
        }
        Ok(pt)
    }
}

fn current_amz_dates() -> (String, String) {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let days = secs.div_euclid(86400);
    let rem = secs.rem_euclid(86400);
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    // Howard Hinnant civil-from-days algorithm (UTC proleptic Gregorian)
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    let date_stamp = format!("{year:04}{m:02}{d:02}");
    let amz_date = format!("{date_stamp}T{hour:02}{min:02}{sec:02}Z");
    (amz_date, date_stamp)
}

/// Persisted wrapped DEK envelope record (never stores plaintext DEK on disk!).
#[derive(Debug, Clone)]
pub struct WrappedDekEnvelope {
    pub kid: u32,
    pub key_id: String,
    pub provider: String,
    pub wrapped_b64: String,
    pub created_ns: u64,
}

impl WrappedDekEnvelope {
    fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("kid".into(), JsonValue::Int(self.kid as i64));
        m.insert("key_id".into(), JsonValue::String(self.key_id.clone()));
        m.insert("provider".into(), JsonValue::String(self.provider.clone()));
        m.insert(
            "wrapped_b64".into(),
            JsonValue::String(self.wrapped_b64.clone()),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            kid: v
                .get("kid")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::Corruption("wrapped DEK envelope missing kid".into()))?
                as u32,
            key_id: v
                .get("key_id")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("wrapped DEK envelope missing key_id".into()))?
                .to_string(),
            provider: v
                .get("provider")
                .and_then(|x| x.as_str())
                .unwrap_or("local")
                .to_string(),
            wrapped_b64: v
                .get("wrapped_b64")
                .and_then(|x| x.as_str())
                .ok_or_else(|| {
                    DbError::Corruption("wrapped DEK envelope missing wrapped_b64".into())
                })?
                .to_string(),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or(0),
        })
    }
}

/// Structured audit report returned by `KmsEnvelopeManager::rotate_active_key`.
#[derive(Debug, Clone)]
pub struct KmsRotationReport {
    pub provider: String,
    pub key_id: String,
    pub old_kid: u32,
    pub new_kid: u32,
    pub total_versions: usize,
    pub rotated_ns: u64,
}

impl KmsRotationReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("provider".into(), JsonValue::String(self.provider.clone()));
        m.insert("key_id".into(), JsonValue::String(self.key_id.clone()));
        m.insert("old_kid".into(), JsonValue::Int(self.old_kid as i64));
        m.insert("new_kid".into(), JsonValue::Int(self.new_kid as i64));
        m.insert(
            "total_versions".into(),
            JsonValue::Int(self.total_versions as i64),
        );
        m.insert("rotated_ns".into(), JsonValue::Int(self.rotated_ns as i64));
        JsonValue::Object(m)
    }
}

struct EnvelopeManagerState {
    active_kid: u32,
    envelopes: BTreeMap<u32, WrappedDekEnvelope>,
    dek_cache: HashMap<u32, ([u8; 32], Instant)>,
    keyring: Option<KeyRing>,
}

/// Manages KMS envelope DEK wrapping, durable atomic envelope persistence, TTL-cached unwrapping,
/// and zero-downtime live key rotation synchronized with TrajectDB's `KeyRing`.
pub struct KmsEnvelopeManager {
    provider: Arc<dyn KmsProvider>,
    key_id: String,
    envelope_path: PathBuf,
    cache_ttl: Duration,
    state: RwLock<EnvelopeManagerState>,
}

impl KmsEnvelopeManager {
    pub fn open(
        provider: Arc<dyn KmsProvider>,
        key_id: impl Into<String>,
        envelope_path: impl AsRef<Path>,
        cache_ttl: Duration,
    ) -> Result<Self> {
        let envelope_path = envelope_path.as_ref().to_path_buf();
        if let Some(parent) = envelope_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let (active_kid, envelopes) = if envelope_path.exists() {
            let text = fs::read_to_string(&envelope_path)?;
            let parsed = json::parse(&text)?;
            let active = parsed
                .get("active_kid")
                .and_then(|v| v.as_u64())
                .unwrap_or(0) as u32;
            let mut map = BTreeMap::new();
            if let Some(arr) = parsed.get("envelopes").and_then(|v| v.as_array()) {
                for item in arr {
                    let env = WrappedDekEnvelope::from_json(item)?;
                    map.insert(env.kid, env);
                }
            }
            (active, map)
        } else {
            (0, BTreeMap::new())
        };

        let mgr = Self {
            provider,
            key_id: key_id.into(),
            envelope_path,
            cache_ttl,
            state: RwLock::new(EnvelopeManagerState {
                active_kid,
                envelopes,
                dek_cache: HashMap::new(),
                keyring: None,
            }),
        };
        if active_kid == 0 {
            mgr.rotate_active_key()?;
        }
        Ok(mgr)
    }

    pub fn provider_name(&self) -> &str {
        self.provider.provider_name()
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn active_kid(&self) -> Result<u32> {
        Ok(self
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .active_kid)
    }

    pub fn attach_keyring(&self, kr: KeyRing) -> Result<()> {
        let mut g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.keyring = Some(kr);
        Ok(())
    }

    /// Unwrap all persisted DEK envelopes via the configured KMS provider and construct a live `KeyRing`,
    /// activating the persisted `active_kid` last so `KeyRing::active_kid() == active_kid` always holds!
    pub fn bootstrap_keyring(&self) -> Result<KeyRing> {
        let (kids, active_kid) = {
            let g = self
                .state
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let ks: Vec<u32> = g.envelopes.keys().copied().collect();
            (ks, g.active_kid)
        };
        if kids.is_empty() {
            return Err(DbError::Corruption(
                "KMS envelope manager has no wrapped DEK versions".into(),
            ));
        }
        if active_kid == 0 || !kids.contains(&active_kid) {
            return Err(DbError::Corruption(format!(
                "KMS persisted active_kid={active_kid} missing from envelopes map"
            )));
        }
        let other_kids: Vec<u32> = kids.into_iter().filter(|&k| k != active_kid).collect();
        let kr = if other_kids.is_empty() {
            let active_dek = self.get_dek(active_kid)?;
            KeyRing::new(active_kid, active_dek)
        } else {
            let first_dek = self.get_dek(other_kids[0])?;
            let kr = KeyRing::new(other_kids[0], first_dek);
            for &kid in &other_kids[1..] {
                let dek = self.get_dek(kid)?;
                kr.rotate(kid, dek)?;
            }
            let active_dek = self.get_dek(active_kid)?;
            kr.rotate(active_kid, active_dek)?;
            kr
        };
        self.attach_keyring(kr.clone())?;
        Ok(kr)
    }

    /// Clear all cached plaintext DEKs (forces next `get_dek` to call `provider.decrypt_data_key`).
    pub fn invalidate_cache(&self) -> Result<()> {
        let mut g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.dek_cache.clear();
        Ok(())
    }

    /// Retrieve the plaintext 32-byte DEK for `kid`, serving from TTL cache or unwrapping via `KmsProvider`.
    pub fn get_dek(&self, kid: u32) -> Result<[u8; 32]> {
        let now = Instant::now();
        let envelope = {
            let g = self
                .state
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if let Some((dek, expires_at)) = g.dek_cache.get(&kid)
                && now < *expires_at
            {
                return Ok(*dek);
            }
            g.envelopes.get(&kid).cloned().ok_or_else(|| {
                DbError::NotFound(format!("KMS wrapped DEK version kid={kid} not found"))
            })?
        };
        let wrapped = base64_decode(&envelope.wrapped_b64)?;
        let pt = self.provider.decrypt_data_key(&envelope.key_id, &wrapped)?;
        if pt.len() != 32 {
            return Err(DbError::Corruption(format!(
                "KMS provider returned {}-byte DEK (expected 32)",
                pt.len()
            )));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&pt);
        let mut g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.dek_cache.insert(kid, (dek, Instant::now() + self.cache_ttl));
        Ok(dek)
    }

    /// Return `(active_kid, plaintext_dek)` for the active envelope version.
    pub fn active_dek(&self) -> Result<(u32, [u8; 32])> {
        let kid = self.active_kid()?;
        let dek = self.get_dek(kid)?;
        Ok((kid, dek))
    }

    /// Rotate to a fresh KMS-generated DEK (`active_kid + 1`), persist wrapped envelope atomically,
    /// retain all prior wrapped versions for zero-downtime decryption, and rotate any attached `KeyRing`!
    pub fn rotate_active_key(&self) -> Result<KmsRotationReport> {
        let (pt, wrapped) = self.provider.generate_data_key(&self.key_id)?;
        if pt.len() != 32 {
            return Err(DbError::Corruption(format!(
                "KMS provider generated {}-byte DEK (expected 32)",
                pt.len()
            )));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&pt);
        let now_ns = now_unix_nanos();

        let mut g = self
            .state
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let old_kid = g.active_kid;
        let new_kid = g
            .envelopes
            .keys()
            .next_back()
            .copied()
            .unwrap_or(0)
            .checked_add(1)
            .ok_or_else(|| DbError::InvalidArgument("KMS kid overflow".into()))?;
        let env = WrappedDekEnvelope {
            kid: new_kid,
            key_id: self.key_id.clone(),
            provider: self.provider.provider_name().to_string(),
            wrapped_b64: base64_encode(&wrapped),
            created_ns: now_ns,
        };
        let mut candidate_envelopes = g.envelopes.clone();
        candidate_envelopes.insert(new_kid, env);
        // Persist candidate envelopes BEFORE mutating RAM state so disk failure leaves RAM untouched!
        persist_envelopes_atomic(&self.envelope_path, new_kid, &candidate_envelopes)?;
        if let Some(ref kr) = g.keyring
            && let Err(e) = kr.rotate(new_kid, dek)
        {
            // Roll back persisted envelope file if live KeyRing rotation failed (e.g. colliding kid)
            let _ = persist_envelopes_atomic(&self.envelope_path, old_kid, &g.envelopes);
            return Err(e);
        }
        g.envelopes = candidate_envelopes;
        g.active_kid = new_kid;
        g.dek_cache
            .insert(new_kid, (dek, Instant::now() + self.cache_ttl));
        Ok(KmsRotationReport {
            provider: self.provider.provider_name().to_string(),
            key_id: self.key_id.clone(),
            old_kid,
            new_kid,
            total_versions: g.envelopes.len(),
            rotated_ns: now_ns,
        })
    }

    pub fn list_versions(&self) -> Result<Vec<u32>> {
        let g = self
            .state
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.envelopes.keys().copied().collect())
    }
}

fn persist_envelopes_atomic(
    path: &Path,
    active_kid: u32,
    envelopes: &BTreeMap<u32, WrappedDekEnvelope>,
) -> Result<()> {
    let mut root = BTreeMap::new();
    root.insert("active_kid".into(), JsonValue::Int(active_kid as i64));
    root.insert(
        "envelopes".into(),
        JsonValue::Array(envelopes.values().map(|e| e.to_json()).collect()),
    );
    let data = JsonValue::Object(root).to_canonical_string();
    atomic_write_file(path, data.as_bytes())
}

// ============================================================================
// C. Tamper-Evident Hash-Chained SIEM Audit Logger (JSONL + CEF)
// ============================================================================

/// Single cryptographically hash-chained SIEM audit event record.
#[derive(Debug, Clone)]
pub struct AuditEvent {
    pub seq: u64,
    pub ts_ns: u64,
    pub actor: String,
    pub role: String,
    pub tenant: String,
    pub action: String,
    pub resource: String,
    pub outcome: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEvent {
    /// Compute canonical domain-separated, length-prefixed BLAKE3-256 hash over all fields.
    pub fn compute_expected_hash(&self) -> String {
        compute_audit_entry_hash(
            self.seq,
            self.ts_ns,
            &self.prev_hash,
            &self.actor,
            &self.role,
            &self.tenant,
            &self.action,
            &self.resource,
            &self.outcome,
        )
    }

    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("seq".into(), JsonValue::Int(self.seq as i64));
        m.insert("ts_ns".into(), JsonValue::Int(self.ts_ns as i64));
        m.insert("actor".into(), JsonValue::String(self.actor.clone()));
        m.insert("role".into(), JsonValue::String(self.role.clone()));
        m.insert("tenant".into(), JsonValue::String(self.tenant.clone()));
        m.insert("action".into(), JsonValue::String(self.action.clone()));
        m.insert("resource".into(), JsonValue::String(self.resource.clone()));
        m.insert("outcome".into(), JsonValue::String(self.outcome.clone()));
        m.insert("prev_hash".into(), JsonValue::String(self.prev_hash.clone()));
        m.insert("entry_hash".into(), JsonValue::String(self.entry_hash.clone()));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            seq: v
                .get("seq")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::Corruption("audit event missing 'seq'".into()))?,
            ts_ns: v
                .get("ts_ns")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::Corruption("audit event missing 'ts_ns'".into()))?,
            actor: v
                .get("actor")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'actor'".into()))?
                .to_string(),
            role: v
                .get("role")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'role'".into()))?
                .to_string(),
            tenant: v
                .get("tenant")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'tenant'".into()))?
                .to_string(),
            action: v
                .get("action")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'action'".into()))?
                .to_string(),
            resource: v
                .get("resource")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'resource'".into()))?
                .to_string(),
            outcome: v
                .get("outcome")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'outcome'".into()))?
                .to_string(),
            prev_hash: v
                .get("prev_hash")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'prev_hash'".into()))?
                .to_string(),
            entry_hash: v
                .get("entry_hash")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::Corruption("audit event missing 'entry_hash'".into()))?
                .to_string(),
        })
    }

    /// Format this audit record in ArcSight / Splunk / Datadog Common Event Format (CEF v0).
    pub fn to_cef(&self) -> String {
        let severity = if self.outcome.eq_ignore_ascii_case("deny")
            || self.action.contains("denied")
        {
            7
        } else if self.action.starts_with("kms.")
            || self.action.starts_with("rbac.")
            || self.action.starts_with("gdpr.")
            || self.action.starts_with("oidc.")
        {
            5
        } else {
            3
        };
        let rt_ms = self.ts_ns / 1_000_000;
        format!(
            "CEF:0|TrajectDB|TrajectDB|{}|{}|{}|{}|seq={} rt={} suser={} srole={} tenant={} dproc={} outcome={} cs1Label=entry_hash cs1={} cs2Label=prev_hash cs2={}",
            env!("CARGO_PKG_VERSION"),
            escape_cef_header(&self.action),
            escape_cef_header(&self.action),
            severity,
            self.seq,
            rt_ms,
            escape_cef_ext(&self.actor),
            escape_cef_ext(&self.role),
            escape_cef_ext(&self.tenant),
            escape_cef_ext(&self.resource),
            escape_cef_ext(&self.outcome),
            self.entry_hash,
            self.prev_hash,
        )
    }
}

fn escape_cef_header(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('|', "\\|")
        .replace(['\r', '\n'], " ")
}

fn escape_cef_ext(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('=', "\\=")
        .replace('\n', "\\n")
        .replace('\r', "\\r")
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_entry_hash(
    seq: u64,
    ts_ns: u64,
    prev_hash: &str,
    actor: &str,
    role: &str,
    tenant: &str,
    action: &str,
    resource: &str,
    outcome: &str,
) -> String {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-siem-audit-v1:");
    h.update(&seq.to_le_bytes());
    h.update(&ts_ns.to_le_bytes());
    for field in [prev_hash, actor, role, tenant, action, resource, outcome] {
        h.update(&(field.len() as u64).to_le_bytes());
        h.update(field.as_bytes());
    }
    hex_encode(&h.finalize())
}

/// Cryptographic integrity verification report returned by `AuditLogger::verify_chain`.
#[derive(Debug, Clone)]
pub struct AuditVerifyReport {
    pub valid: bool,
    pub total_entries: u64,
    pub first_corrupt_seq: Option<u64>,
    pub head_hash: String,
}

impl AuditVerifyReport {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("valid".into(), JsonValue::Bool(self.valid));
        m.insert("total_entries".into(), JsonValue::Int(self.total_entries as i64));
        m.insert(
            "first_corrupt_seq".into(),
            match self.first_corrupt_seq {
                Some(s) => JsonValue::Int(s as i64),
                None => JsonValue::Null,
            },
        );
        m.insert("head_hash".into(), JsonValue::String(self.head_hash.clone()));
        JsonValue::Object(m)
    }
}

struct AuditLoggerInner {
    path: PathBuf,
    fsync: bool,
    next_seq: u64,
    head_hash: String,
}

/// Mutex-serialized, durable, tamper-evident hash-chained SIEM audit logger.
pub struct AuditLogger {
    inner: Mutex<AuditLoggerInner>,
}

impl AuditLogger {
    pub fn open(path: impl AsRef<Path>, fsync: bool) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut next_seq = 1u64;
        let mut head_hash = AUDIT_GENESIS_HASH.to_string();
        if path.exists() {
            let f = File::open(&path)?;
            for line in BufReader::new(f).lines() {
                let Ok(l) = line else {
                    break;
                };
                let trimmed = l.trim();
                if trimmed.is_empty() {
                    continue;
                }
                if let Ok(v) = json::parse(trimmed)
                    && let Ok(ev) = AuditEvent::from_json(&v)
                {
                    next_seq = ev.seq.saturating_add(1);
                    head_hash = ev.entry_hash;
                }
            }
        }
        Ok(Self {
            inner: Mutex::new(AuditLoggerInner {
                path,
                fsync,
                next_seq,
                head_hash,
            }),
        })
    }

    pub fn path(&self) -> PathBuf {
        self.inner
            .lock()
            .map(|g| g.path.clone())
            .unwrap_or_default()
    }

    /// Append a new hash-chained SIEM audit event durably to `siem_audit.jsonl`
    /// (with synchronous `sync_data()` when `fsync` is enabled — use for auth/admin/RBAC/KMS/GDPR/mutations).
    pub fn log_event(
        &self,
        actor: impl Into<String>,
        role: impl Into<String>,
        tenant: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        outcome: impl Into<String>,
    ) -> Result<AuditEvent> {
        self.log_event_inner(
            actor.into(),
            role.into(),
            tenant.into(),
            action.into(),
            resource.into(),
            outcome.into(),
            true,
        )
    }

    /// Append a hash-chained SIEM audit event via `write_all` + `flush` WITHOUT `sync_data()`.
    /// Preserves the exact mutex-serialized monotonic BLAKE3 hash chain while eliminating the ~3.6ms
    /// per-query `fsync` latency floor on high-QPS read-only `SELECT` workloads!
    pub fn log_event_buffered(
        &self,
        actor: impl Into<String>,
        role: impl Into<String>,
        tenant: impl Into<String>,
        action: impl Into<String>,
        resource: impl Into<String>,
        outcome: impl Into<String>,
    ) -> Result<AuditEvent> {
        self.log_event_inner(
            actor.into(),
            role.into(),
            tenant.into(),
            action.into(),
            resource.into(),
            outcome.into(),
            false,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn log_event_inner(
        &self,
        actor: String,
        role: String,
        tenant: String,
        action: String,
        resource: String,
        outcome: String,
        allow_fsync: bool,
    ) -> Result<AuditEvent> {
        let mut g = self
            .inner
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let seq = g.next_seq;
        let ts_ns = now_unix_nanos();
        let prev_hash = g.head_hash.clone();
        let entry_hash = compute_audit_entry_hash(
            seq, ts_ns, &prev_hash, &actor, &role, &tenant, &action, &resource, &outcome,
        );
        let ev = AuditEvent {
            seq,
            ts_ns,
            actor,
            role,
            tenant,
            action,
            resource,
            outcome,
            prev_hash,
            entry_hash: entry_hash.clone(),
        };
        let mut line = ev.to_json().to_canonical_string();
        line.push('\n');
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&g.path)?;
        file.write_all(line.as_bytes())?;
        file.flush()?;
        if allow_fsync && g.fsync {
            file.sync_data()?;
        }
        g.next_seq = seq.saturating_add(1);
        g.head_hash = entry_hash;
        Ok(ev)
    }

    /// Walk the entire SIEM audit ledger from genesis (`0000...0000`) and cryptographically verify
    /// every `seq`, `prev_hash`, and BLAKE3 `entry_hash`!
    pub fn verify_chain(&self) -> Result<AuditVerifyReport> {
        let g = self
            .inner
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !g.path.exists() {
            return Ok(AuditVerifyReport {
                valid: true,
                total_entries: 0,
                first_corrupt_seq: None,
                head_hash: AUDIT_GENESIS_HASH.to_string(),
            });
        }
        let raw = fs::read_to_string(&g.path)?;
        let mut expected_seq = 1u64;
        let mut expected_prev = AUDIT_GENESIS_HASH.to_string();
        let mut total_entries = 0u64;
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(val) = json::parse(trimmed) else {
                return Ok(AuditVerifyReport {
                    valid: false,
                    total_entries,
                    first_corrupt_seq: Some(expected_seq),
                    head_hash: expected_prev,
                });
            };
            let Ok(ev) = AuditEvent::from_json(&val) else {
                return Ok(AuditVerifyReport {
                    valid: false,
                    total_entries,
                    first_corrupt_seq: Some(expected_seq),
                    head_hash: expected_prev,
                });
            };
            if ev.seq != expected_seq
                || !ct_str_eq(&ev.prev_hash, &expected_prev)
                || !ct_str_eq(&ev.entry_hash, &ev.compute_expected_hash())
            {
                return Ok(AuditVerifyReport {
                    valid: false,
                    total_entries,
                    first_corrupt_seq: Some(expected_seq),
                    head_hash: expected_prev,
                });
            }
            expected_prev = ev.entry_hash;
            total_entries += 1;
            expected_seq += 1;
        }
        Ok(AuditVerifyReport {
            valid: true,
            total_entries,
            first_corrupt_seq: None,
            head_hash: expected_prev,
        })
    }

    /// Read the most recent `limit` audit events, optionally filtered by `action` (exact or prefix match).
    pub fn query_logs(
        &self,
        limit: usize,
        action_filter: Option<&str>,
    ) -> Result<Vec<AuditEvent>> {
        let g = self
            .inner
            .lock()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if !g.path.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&g.path)?;
        let filter = action_filter
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_ascii_lowercase());
        let mut events = Vec::new();
        for line in raw.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(v) = json::parse(trimmed)
                && let Ok(ev) = AuditEvent::from_json(&v)
            {
                if let Some(ref flt) = filter {
                    let act = ev.action.to_ascii_lowercase();
                    if act != *flt && !act.starts_with(flt.as_str()) {
                        continue;
                    }
                }
                events.push(ev);
            }
        }
        let cap = limit.clamp(1, 10_000);
        if events.len() > cap {
            events.drain(..events.len() - cap);
        }
        Ok(events)
    }
}

// ============================================================================
// D. Tenant-Scoped Blob & Media ACL Registry (`MediaAclStore`)
// ============================================================================

/// Durable atomic ACL registry mapping content-addressed `media_hash -> HashSet<tenant_scope>`.
/// Preserves 100% FastCDC/image deduplication savings across tenants while enforcing strict
/// fail-closed cross-tenant isolation (guessing another tenant's 256-bit BLAKE3 hash yields 403!).
pub struct MediaAclStore {
    path: PathBuf,
    acls: RwLock<BTreeMap<String, HashSet<String>>>,
}

impl MediaAclStore {
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut map: BTreeMap<String, HashSet<String>> = BTreeMap::new();
        if path.exists() {
            let text = fs::read_to_string(&path)?;
            if !text.trim().is_empty() {
                let parsed = json::parse(&text)?;
                if let Some(obj) = parsed.as_object() {
                    for (hash, val) in obj {
                        if let Some(arr) = val.as_array() {
                            let set: HashSet<String> = arr
                                .iter()
                                .filter_map(|x| x.as_str().map(|s| s.to_string()))
                                .collect();
                            if !set.is_empty() {
                                map.insert(hash.to_ascii_lowercase(), set);
                            }
                        }
                    }
                }
            }
        }
        Ok(Self {
            path,
            acls: RwLock::new(map),
        })
    }

    /// Record ownership of `media_hash` for a single tenant/role scope key and persist atomically.
    pub fn grant_owner(&self, media_hash: &str, scope_key: &str) -> Result<()> {
        self.grant_owners(media_hash, &[scope_key.to_string()])
    }

    /// Record ownership of `media_hash` for one or more tenant/role scope keys and persist atomically.
    pub fn grant_owners(&self, media_hash: &str, scope_keys: &[String]) -> Result<()> {
        if scope_keys.is_empty() {
            return Ok(());
        }
        let hash_norm = media_hash.trim().to_ascii_lowercase();
        let mut g = self
            .acls
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let entry = g.entry(hash_norm).or_default();
        let mut changed = false;
        for s in scope_keys {
            let clean = s.trim();
            if !clean.is_empty() && entry.insert(clean.to_string()) {
                changed = true;
            }
        }
        if changed {
            persist_media_acls_atomic(&self.path, &g)?;
        }
        Ok(())
    }

    /// Returns true if `media_hash` has any recorded ACL entry.
    pub fn has_entry(&self, media_hash: &str) -> bool {
        let hash_norm = media_hash.trim().to_ascii_lowercase();
        self.acls
            .read()
            .map(|g| g.contains_key(&hash_norm))
            .unwrap_or(false)
    }

    /// Fail-closed authorization check for a single `tenant_scope`.
    pub fn can_read(&self, media_hash: &str, tenant_scope: &str, is_superuser: bool) -> bool {
        if is_superuser {
            return true;
        }
        let hash_norm = media_hash.trim().to_ascii_lowercase();
        let Ok(g) = self.acls.read() else {
            return false;
        };
        let Some(owners) = g.get(&hash_norm) else {
            return false;
        };
        owners.contains("*") || (!tenant_scope.is_empty() && owners.contains(tenant_scope))
    }

    /// Fail-closed authorization check against a caller's resolved list of tenant scope keys.
    pub fn can_read_any(
        &self,
        media_hash: &str,
        caller_scopes: &[String],
        is_superuser: bool,
    ) -> bool {
        if is_superuser {
            return true;
        }
        let hash_norm = media_hash.trim().to_ascii_lowercase();
        let Ok(g) = self.acls.read() else {
            return false;
        };
        let Some(owners) = g.get(&hash_norm) else {
            return false;
        };
        owners.contains("*")
            || caller_scopes
                .iter()
                .any(|s| !s.is_empty() && owners.contains(s.as_str()))
    }

    /// Inspect recorded owner scope keys for `media_hash`.
    pub fn owners_of(&self, media_hash: &str) -> BTreeSet<String> {
        let hash_norm = media_hash.trim().to_ascii_lowercase();
        self.acls
            .read()
            .ok()
            .and_then(|g| g.get(&hash_norm).map(|s| s.iter().cloned().collect()))
            .unwrap_or_default()
    }
}

fn persist_media_acls_atomic(path: &Path, map: &BTreeMap<String, HashSet<String>>) -> Result<()> {
    let mut root = BTreeMap::new();
    for (hash, owners) in map {
        let mut sorted: Vec<String> = owners.iter().cloned().collect();
        sorted.sort();
        root.insert(
            hash.clone(),
            JsonValue::Array(sorted.into_iter().map(JsonValue::String).collect()),
        );
    }
    let data = JsonValue::Object(root).to_canonical_string();
    atomic_write_file(path, data.as_bytes())
}

fn atomic_write_file(path: &Path, data: &[u8]) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("tmp.{}", SpanId::new_random().to_hex()));
    {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_data()?;
    }
    fs::rename(&tmp, path)?;
    if let Some(parent) = path.parent()
        && let Ok(dir) = File::open(parent)
    {
        let _ = dir.sync_all();
    }
    Ok(())
}

// ============================================================================
// Unit Tests
// ============================================================================

#[cfg(test)]
mod tests {
    use super::*;

    // Deterministic 2048-bit RSA test keypair & real OpenSSL 4.1.0 PKCS#1 v1.5 SHA-256 signature vector.
    const TEST_RSA_N_B64U: &str = "mMkqDk5vh1w6LWlag4m30vf7ODHfxJjyOPnNI41JnNaDHZWac9A5abam2bE4g1lqhK4dcUTbE7EoZchf5ruv6EghPLL5lc4e5c7i08_DFAZmhW4A1hDtoI0lVVguqQOao6keM7xRApRUBP4uEKgGBPBvvAQzmcQzLkhWpk22N3zj1NJ_3UVKPiw07SZM9sShFKjLMpPI0re4BfSHbW75zoW3Ofr9dcA_reKf7IkN6lUyV5cOouEjqlHiFzOLm6LTtayfzZoBG-bgbTwVy56LtInrfncqREJoQdfIGwbFtUcAbf-suqgotyBiFV41P7Sdyae7SB7tGsUyjUi23208qw";
    const TEST_RSA_E_B64U: &str = "AQAB";
    const TEST_RSA_D_B64U: &str = "By7F3GBRm_J5BbODPtXVn4Rq-gxWMb7i_Ey6GSbGRCpNhbGHzlQGrvKYS3mqZ3pnqI8q8S1Eg1t7w7U01PsT3P6vGVRsqV9EUpd0UHLe_-0BGtq-DVJEaZzZGXcI0odJ2NHViqcaw91HSejNL5lGlyraheNIrbzsjwt1j2Ht5BPXYcEGwAzKrUc3kdZqxOn2mfI4S31XR2I_dK0XdTBeagJG1JKuCpSHib6KB_6ZbDiHpYKqjiPHJ_LyxDObZXmA_Zs7wGiH7vFPULGASfbNMiEjw35Bv3cTXa6RYbhP6grUCilexpKGFj3_5Ma_lpHXJOaeu5bMrjoQQqGDX7wg0Q";
    const TEST_OPENSSL_SIGNING_INPUT: &str = "eyJhbGciOiJSUzI1NiIsImtpZCI6ImtleS0xIiwidHlwIjoiSldUIn0.eyJpc3MiOiJodHRwczovL2lkcC5leGFtcGxlLmNvbSIsImF1ZCI6InRyYWplY3RkYiIsInN1YiI6ImFsaWNlIiwiZXhwIjo0MTAyNDQ0ODAwfQ";
    const TEST_OPENSSL_SIG_B64U: &str = "ACWvqqDdxSzA8KTys9yvxUtl5LIQWiR_8KzMx-rIa0dDijA5w3dBHQb4l60_TFjEayNYwKRqUvnMoX396E5NI5uplGLB1ZpYwK25AK8C_sv3HBViBamcV1fAde08whWILTyE09aFpJbP1tlM2HoaO7s_nMtYMQcc-ivigg6JxDVdubiXfOhCI--knTSo33vS5EeZFh2JnegrvCbkyiEN2bdFn7rQZ0oBlhvUqK67NXA4EfNLV139kxben6JR-xCgqxYCn5QKEGsNvlVA8v-DYY1NdzQB5D11G9zCzAxfGj7QjwuHv7q9FW57OTno8A61LwuFpvOjkBde3A3094lMZw";

    #[test]
    fn test_pure_rust_rsa2048_matches_openssl_and_rejects_forgery() {
        let n = base64url_decode(TEST_RSA_N_B64U).unwrap();
        let e = base64url_decode(TEST_RSA_E_B64U).unwrap();
        let d = base64url_decode(TEST_RSA_D_B64U).unwrap();
        let openssl_sig = base64url_decode(TEST_OPENSSL_SIG_B64U).unwrap();

        // 1. Verify authentic OpenSSL 2048-bit RS256 signature (note leading 0x00 byte!)
        assert!(
            rsa_verify_pkcs1v15_sha256(&n, &e, TEST_OPENSSL_SIGNING_INPUT.as_bytes(), &openssl_sig)
                .unwrap()
        );

        // 2. Pure-Rust signing MUST produce the exact bit-identical signature as OpenSSL!
        let our_sig =
            rsa_sign_pkcs1v15_sha256(&n, &d, TEST_OPENSSL_SIGNING_INPUT.as_bytes()).unwrap();
        assert_eq!(our_sig, openssl_sig);

        // 3. Flip 1 bit in signature -> MUST fail!
        let mut bad_sig = openssl_sig.clone();
        bad_sig[128] ^= 0x01;
        assert!(
            !rsa_verify_pkcs1v15_sha256(&n, &e, TEST_OPENSSL_SIGNING_INPUT.as_bytes(), &bad_sig)
                .unwrap()
        );

        // 4. Flip 1 byte in message -> MUST fail!
        let mut bad_msg = TEST_OPENSSL_SIGNING_INPUT.as_bytes().to_vec();
        bad_msg[10] ^= 0x01;
        assert!(!rsa_verify_pkcs1v15_sha256(&n, &e, &bad_msg, &openssl_sig).unwrap());

        // 5. Wrong signature length -> MUST fail!
        assert!(
            !rsa_verify_pkcs1v15_sha256(
                &n,
                &e,
                TEST_OPENSSL_SIGNING_INPUT.as_bytes(),
                &openssl_sig[1..]
            )
            .unwrap()
        );
    }

    #[test]
    fn test_oidc_verifier_rs256_hs256_and_all_fail_closed_rejections() {
        let mut cfg = OidcConfig::new("https://idp.example.com", "trajectdb");
        cfg.jwks
            .push(JwkKey::rsa(Some("key-1".into()), TEST_RSA_N_B64U, TEST_RSA_E_B64U));
        cfg.hs256_secret = Some("super-secret-hs256-key-32-bytes!!".into());
        cfg.clock_skew_secs = 60;
        let verifier = OidcVerifier::new(Some(cfg));

        // 1. Authentic OpenSSL-signed RS256 token passes!
        let openssl_jwt = format!("{TEST_OPENSSL_SIGNING_INPUT}.{TEST_OPENSSL_SIG_B64U}");
        let claims = verifier.verify_jwt_at(&openssl_jwt, 1_800_000_000).unwrap();
        assert_eq!(claims.sub, "alice");
        assert_eq!(claims.alg, "RS256");

        // 2. Valid HS256 token with aud array, role & tenant_id passes!
        let mut c = BTreeMap::new();
        c.insert("iss".into(), JsonValue::String("https://idp.example.com".into()));
        c.insert(
            "aud".into(),
            JsonValue::Array(vec![
                JsonValue::String("other-app".into()),
                JsonValue::String("trajectdb".into()),
            ]),
        );
        c.insert("sub".into(), JsonValue::String("bob@acme.io".into()));
        c.insert("role".into(), JsonValue::String("analyst".into()));
        c.insert("tenant_id".into(), JsonValue::String("acme".into()));
        c.insert("exp".into(), JsonValue::Int(1_800_001_000));
        c.insert("nbf".into(), JsonValue::Int(1_799_999_900));
        let hs_jwt = sign_jwt_hs256(None, &c, b"super-secret-hs256-key-32-bytes!!");
        let vc = verifier.verify_jwt_at(&hs_jwt, 1_800_000_000).unwrap();
        assert_eq!(vc.sub, "bob@acme.io");
        assert_eq!(vc.role, "analyst");
        assert_eq!(vc.tenant_id.as_deref(), Some("acme"));
        assert!(!vc.is_admin);
        assert!(!vc.can_write);

        // 3. Hard-reject alg: "none"!
        let none_hdr = base64url_encode(br#"{"alg":"none","typ":"JWT"}"#);
        let payload_part = hs_jwt.split('.').nth(1).unwrap();
        let forged_none = format!("{none_hdr}.{payload_part}.");
        assert!(verifier.verify_jwt_at(&forged_none, 1_800_000_000).is_err());
        let forged_none_sig = format!("{none_hdr}.{payload_part}.AAAA");
        assert!(verifier.verify_jwt_at(&forged_none_sig, 1_800_000_000).is_err());

        // 4. Reject expired token (beyond 60s skew)
        assert!(verifier.verify_jwt_at(&hs_jwt, 1_800_001_061).is_err());

        // 5. Reject future `nbf` (beyond 60s skew)
        assert!(verifier.verify_jwt_at(&hs_jwt, 1_799_999_800).is_err());

        // 6. Reject wrong issuer
        let mut bad_iss = c.clone();
        bad_iss.insert("iss".into(), JsonValue::String("https://evil.example.com".into()));
        let bad_iss_jwt = sign_jwt_hs256(None, &bad_iss, b"super-secret-hs256-key-32-bytes!!");
        assert!(verifier.verify_jwt_at(&bad_iss_jwt, 1_800_000_000).is_err());

        // 7. Reject wrong audience
        let mut bad_aud = c.clone();
        bad_aud.insert("aud".into(), JsonValue::String("wrong-service".into()));
        let bad_aud_jwt = sign_jwt_hs256(None, &bad_aud, b"super-secret-hs256-key-32-bytes!!");
        assert!(verifier.verify_jwt_at(&bad_aud_jwt, 1_800_000_000).is_err());

        // 8. Reject algorithm confusion attack (HS256 signed using RSA public modulus `n`)!
        let n_bytes = base64url_decode(TEST_RSA_N_B64U).unwrap();
        let confused_jwt = sign_jwt_hs256(Some("key-1"), &c, &n_bytes);
        assert!(verifier.verify_jwt_at(&confused_jwt, 1_800_000_000).is_err());
    }

    #[test]
    fn test_local_kms_envelope_rotation_and_persistence() {
        let dir = std::env::temp_dir().join(format!("trajectdb_kms_unit_{}", SpanId::new_random().to_hex()));
        let env_path = dir.join("envelopes.json");
        let kms = Arc::new(LocalKmsProvider::from_secret("master-kek-v1"));
        let mgr = KmsEnvelopeManager::open(kms.clone(), "trajectdb-primary", &env_path, Duration::from_secs(60))
            .unwrap();
        let (kid1, dek1) = mgr.active_dek().unwrap();
        assert_eq!(kid1, 1);

        // Rotate master KEK v1 -> v2, then rotate DEK kid=1 -> kid=2
        kms.rotate_master_key(derive_key_from_secret("master-kek-v2"))
            .unwrap();
        let rep = mgr.rotate_active_key().unwrap();
        assert_eq!(rep.old_kid, 1);
        assert_eq!(rep.new_kid, 2);
        let (kid2, dek2) = mgr.active_dek().unwrap();
        assert_eq!(kid2, 2);
        assert_ne!(dek1, dek2);

        // Clear cache and verify BOTH v1 and v2 DEKs unwrap cleanly from disk through LocalKmsProvider!
        mgr.invalidate_cache().unwrap();
        assert_eq!(mgr.get_dek(1).unwrap(), dek1);
        assert_eq!(mgr.get_dek(2).unwrap(), dek2);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_audit_logger_chain_cef_and_1byte_tamper_detection() {
        let dir = std::env::temp_dir().join(format!("trajectdb_audit_unit_{}", SpanId::new_random().to_hex()));
        let path = dir.join("siem_audit.jsonl");
        let logger = AuditLogger::open(&path, false).unwrap();

        let e1 = logger
            .log_event("alice", "tenant_a", "acme", "auth.success", "/api/v1/query", "allow")
            .unwrap();
        let e2 = logger
            .log_event("bob", "tenant_b", "globex", "blob.denied", "deadbeef", "deny")
            .unwrap();
        let e3 = logger
            .log_event("admin", "admin", "*", "kms.rotate", "kid=2", "success")
            .unwrap();
        assert_eq!(e1.seq, 1);
        assert_eq!(e2.prev_hash, e1.entry_hash);
        assert_eq!(e3.prev_hash, e2.entry_hash);
        assert!(e2.to_cef().starts_with("CEF:0|TrajectDB|TrajectDB|"));
        assert!(e2.to_cef().contains("outcome=deny"));

        let ok_rep = logger.verify_chain().unwrap();
        assert!(ok_rep.valid);
        assert_eq!(ok_rep.total_entries, 3);
        assert_eq!(ok_rep.first_corrupt_seq, None);
        assert_eq!(ok_rep.head_hash, e3.entry_hash);

        // Reopen across restart and append seq=4 cleanly
        let logger2 = AuditLogger::open(&path, false).unwrap();
        let e4 = logger2
            .log_event("admin", "admin", "*", "gdpr.delete", "user:u1", "success")
            .unwrap();
        assert_eq!(e4.seq, 4);
        assert_eq!(e4.prev_hash, e3.entry_hash);
        assert!(logger2.verify_chain().unwrap().valid);

        // Flip 1 byte in line 2 on disk -> verify_chain MUST catch first_corrupt_seq == Some(2)!
        let mut lines: Vec<String> = fs::read_to_string(&path)
            .unwrap()
            .lines()
            .map(|s| s.to_string())
            .collect();
        lines[1] = lines[1].replacen("globex", "globey", 1);
        fs::write(&path, format!("{}\n", lines.join("\n"))).unwrap();

        let bad_rep = logger2.verify_chain().unwrap();
        assert!(!bad_rep.valid);
        assert_eq!(bad_rep.first_corrupt_seq, Some(2));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_media_acl_store_dedup_isolation_and_restart() {
        let dir = std::env::temp_dir().join(format!("trajectdb_acl_unit_{}", SpanId::new_random().to_hex()));
        let path = dir.join("media_acl.json");
        let hash = "a".repeat(64);
        {
            let acl = MediaAclStore::open(&path).unwrap();
            acl.grant_owner(&hash, "rls:user_id=tenant_a").unwrap();
            assert!(acl.can_read(&hash, "rls:user_id=tenant_a", false));
            assert!(!acl.can_read(&hash, "rls:user_id=tenant_b", false));
            assert!(acl.can_read(&hash, "rls:user_id=tenant_b", true)); // superuser bypass

            // Tenant B uploads same content -> shared dedup hash, both A and B authorized, C still denied!
            acl.grant_owner(&hash, "rls:user_id=tenant_b").unwrap();
            assert!(acl.can_read(&hash, "rls:user_id=tenant_b", false));
            assert!(!acl.can_read(&hash, "rls:user_id=tenant_c", false));
        }
        // Persistence across restart!
        {
            let acl2 = MediaAclStore::open(&path).unwrap();
            assert!(acl2.can_read(&hash, "rls:user_id=tenant_a", false));
            assert!(acl2.can_read(&hash, "rls:user_id=tenant_b", false));
            assert!(!acl2.can_read(&hash, "rls:user_id=tenant_c", false));
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_audit_p0_p1_oidc_allowlists_rsa2048_kms_atomicity_and_buffered_audit() {
        // 1. Reject 1024-bit RSA modulus per RFC 7518 §3.3 (2048-bit minimum!)
        let mut small_n = vec![0x81u8; 128]; // 1024-bit odd integer
        small_n[127] = 0x01;
        let small_n_b64 = base64url_encode(&small_n);
        assert!(JwkKey::rsa(Some("weak-1024".into()), &small_n_b64, TEST_RSA_E_B64U)
            .validate()
            .is_err());
        assert!(rsa_verify_pkcs1v15_sha256(&small_n, &[1, 0, 1], b"msg", &[0u8; 128]).is_err());

        // 2. Strict role_claim / tenant_claim + explicit admin_roles & write_roles allowlists
        let mut cfg = OidcConfig::new("https://idp.strict.example", "trajectdb");
        cfg.hs256_secret = Some("strict-secret-key-256bit".into());
        cfg.role_claim = "app_role".into();
        cfg.tenant_claim = "org_slug".into();
        let verifier = OidcVerifier::new(Some(cfg.clone()));

        // Token with `groups: ["admin"]`, `role: "admin"`, `org_id: "acme"` MUST NOT escalate
        // or silently fall back from configured `app_role` / `org_slug`!
        let mut c = BTreeMap::new();
        c.insert("iss".into(), JsonValue::String("https://idp.strict.example".into()));
        c.insert("aud".into(), JsonValue::String("trajectdb".into()));
        c.insert("sub".into(), JsonValue::String("u_attacker".into()));
        c.insert("exp".into(), JsonValue::Int(1_900_000_000));
        c.insert("role".into(), JsonValue::String("admin".into()));
        c.insert("groups".into(), JsonValue::Array(vec![JsonValue::String("admin".into())]));
        c.insert("org_id".into(), JsonValue::String("acme".into()));
        c.insert("app_role".into(), JsonValue::String("idp-uuid-9999".into()));
        let jwt = sign_jwt_hs256(None, &c, b"strict-secret-key-256bit");
        let vc = verifier.verify_jwt_at(&jwt, 1_800_000_000).unwrap();
        assert_eq!(vc.role, "idp-uuid-9999");
        assert_eq!(vc.tenant_id, None, "must NOT silently fall back to org_id");
        assert!(!vc.is_admin, "default admin_roles is empty -> never admin");
        assert!(!vc.can_write, "unknown role must default strictly read-only");

        // Now allowlist `write_roles` and `admin_roles` explicitly
        let mut cfg2 = cfg;
        cfg2.write_roles = vec!["tenant_writer".into()];
        cfg2.admin_roles = vec!["platform_admin".into()];
        let verifier2 = OidcVerifier::new(Some(cfg2));

        let mut cw = c.clone();
        cw.insert("app_role".into(), JsonValue::String("tenant_writer".into()));
        cw.insert("org_slug".into(), JsonValue::String("acme".into()));
        let jw = sign_jwt_hs256(None, &cw, b"strict-secret-key-256bit");
        let vcw = verifier2.verify_jwt_at(&jw, 1_800_000_000).unwrap();
        assert!(!vcw.is_admin);
        assert!(vcw.can_write);
        assert_eq!(vcw.tenant_id.as_deref(), Some("acme"));

        let mut ca = c;
        ca.insert("app_role".into(), JsonValue::String("platform_admin".into()));
        let ja = sign_jwt_hs256(None, &ca, b"strict-secret-key-256bit");
        let vca = verifier2.verify_jwt_at(&ja, 1_800_000_000).unwrap();
        assert!(vca.is_admin);
        assert!(vca.can_write);

        // 3. KMS `decode_http_chunked` overflow & header/path injection defenses
        assert!(decode_http_chunked(b"ffffffffffffffff\r\nhello\r\n").is_err());
        assert!(VaultTransitKmsProvider::new("http://127.0.0.1:8200", "tok\r\nEvil: 1").is_err());
        let vp = VaultTransitKmsProvider::new("http://127.0.0.1:8200", "clean-tok").unwrap();
        assert!(vp.generate_data_key("../secret").is_err());
        assert!(vp.generate_data_key("key?foo=bar").is_err());
        assert!(vp.generate_data_key("key#frag").is_err());
        let gp = GcpKmsProvider::with_endpoint("http://127.0.0.1:8200", "clean-oauth").unwrap();
        assert!(gp.generate_data_key("projects/p/../other").is_err());
        assert!(gp.generate_data_key("projects/p?alt=json").is_err());

        // 4. KMS atomic rotation rollback on KeyRing collision + bootstrap_keyring active_kid order
        let dir = std::env::temp_dir().join(format!("trajectdb_kms_atom_{}", SpanId::new_random().to_hex()));
        let env_path = dir.join("envelopes.json");
        let kms = Arc::new(LocalKmsProvider::from_secret("atom-master-key"));
        let mgr = KmsEnvelopeManager::open(kms.clone(), "k1", &env_path, Duration::from_secs(60)).unwrap();
        let kr = mgr.bootstrap_keyring().unwrap();
        assert_eq!(kr.active_kid().unwrap(), 1);
        // Pre-occupy kid=2 on KeyRing to force `kr.rotate(2, dek)` failure!
        kr.rotate(2, derive_key_from_secret("pre-existing-kid2")).unwrap();
        assert!(mgr.rotate_active_key().is_err(), "kr.rotate error MUST propagate");
        assert_eq!(mgr.active_kid().unwrap(), 1, "RAM active_kid MUST stay rolled back to 1");
        let disk_doc = json::parse(&fs::read_to_string(&env_path).unwrap()).unwrap();
        assert_eq!(disk_doc.get("active_kid").and_then(|v| v.as_i64()), Some(1));

        // Verify bootstrap_keyring activates persisted `active_kid` last even when higher kids exist!
        let mgr_clean = KmsEnvelopeManager::open(kms.clone(), "k1", &env_path, Duration::from_secs(60)).unwrap();
        mgr_clean.rotate_active_key().unwrap(); // kid=2
        mgr_clean.rotate_active_key().unwrap(); // kid=3
        // Re-pin persisted `active_kid` to 2 while envelopes still contain [1, 2, 3]
        let mut pinned = fs::read_to_string(&env_path).unwrap();
        pinned = pinned.replacen("\"active_kid\":3", "\"active_kid\":2", 1);
        fs::write(&env_path, pinned).unwrap();
        let mgr_reopen = KmsEnvelopeManager::open(kms, "k1", &env_path, Duration::from_secs(60)).unwrap();
        let kr_boot = mgr_reopen.bootstrap_keyring().unwrap();
        assert_eq!(kr_boot.active_kid().unwrap(), 2, "bootstrap_keyring MUST activate persisted active_kid=2 last!");

        // 5. AuditLogger::log_event_buffered chains seamlessly with log_event
        let audit_path = dir.join("audit.jsonl");
        let al = AuditLogger::open(&audit_path, true).unwrap();
        let a1 = al.log_event("admin", "admin", "*", "auth.success", "/api/v1/query", "allow").unwrap();
        let a2 = al.log_event_buffered("alice", "analyst", "acme", "sql.query", "SELECT 1", "allow").unwrap();
        let a3 = al.log_event("admin", "admin", "*", "kms.rotate", "kid=2", "success").unwrap();
        assert_eq!(a2.prev_hash, a1.entry_hash);
        assert_eq!(a3.prev_hash, a2.entry_hash);
        let rep = al.verify_chain().unwrap();
        assert!(rep.valid);
        assert_eq!(rep.total_entries, 3);

        let _ = fs::remove_dir_all(&dir);
    }
}
