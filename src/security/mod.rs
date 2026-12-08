//! Enterprise Security, Role-Based Access Control (RBAC), Row-Level Security (RLS),
//! Pure-Rust OIDC/JWKS SSO, Cloud KMS Envelope Encryption, Hash-Chained SIEM Audit Log,
//! Tenant-Scoped Blob/Media ACLs, Prepared Statements, and Bulk CSV/JSONL `COPY` Engine.

pub mod compliance;
pub mod enterprise;
pub mod tee_attestation;

pub use compliance::{
    default_pq_suites_enabled, evaluate_compliance_controls, evaluate_self_test_results,
    generate_compliance_evidence_bundle, run_power_on_crypto_self_tests,
    sign_compliance_evidence_bundle, verify_compliance_bundle, verify_compliance_bundle_json,
    verify_compliance_bundle_strict, ComplianceControlAssessment, ComplianceEvidenceBundle,
    CryptoPrimitiveTestResult, CryptoSelfTestReport, SecurityPostureSnapshot,
    CANONICAL_POST_PRIMITIVES, COMPLIANCE_BUNDLE_VERSION, DOMAIN_COMPLIANCE_EVIDENCE,
    MAX_COMPLIANCE_BUNDLE_JSON_BYTES, POST_PRIMITIVE_COUNT, POST_REPORT_SCHEMA_VERSION,
};

pub use enterprise::{
    base64url_decode, base64url_decode_jwk, base64url_encode, ct_bytes_eq,
    rsa_sign_pkcs1v15_sha256, rsa_verify_pkcs1v15_sha256, sign_jwt_hs256, sign_jwt_rs256,
    AuditEvent, AuditLogger, AuditVerifyReport, AwsCredentials, AwsKmsProvider,
    AwsStsImdsCredentialManager, AzureKeyVaultKmsProvider, AzureKeyWrapAlgorithm,
    AzureTokenManager, DekCacheKey, GcpKmsProvider, GcpOAuthCredentialManager, JwkKey,
    KmipCipherMode, KmipHsmKmsProvider, KmipTtlvItem, KmipTtlvValue, KmsDekCache,
    KmsDekCacheStats, KmsEnvelopeManager, KmsProvider, KmsRotationReport, LocalKmsProvider,
    MediaAclStore, OidcConfig, OidcVerifier, VaultTransitKmsProvider, VerifiedJwtClaims,
    WrappedDekEnvelope, AUDIT_GENESIS_HASH, AZURE_KEY_VAULT_API_VERSION, KMIP_ALG_AES,
    KMIP_MODE_CBC, KMIP_MODE_GCM, KMIP_OP_DECRYPT, KMIP_OP_ENCRYPT, KMIP_OP_GET,
    KMIP_PADDING_NONE, KMIP_PADDING_PKCS5, KMIP_RESULT_OPERATION_FAILED, KMIP_RESULT_SUCCESS,
    KMIP_TAG_AUTHENTICATED_ENCRYPTION_TAG, KMIP_TAG_BATCH_COUNT, KMIP_TAG_BATCH_ITEM,
    KMIP_TAG_BLOCK_CIPHER_MODE, KMIP_TAG_CRYPTOGRAPHIC_ALGORITHM,
    KMIP_TAG_CRYPTOGRAPHIC_PARAMETERS, KMIP_TAG_DATA, KMIP_TAG_IV_COUNTER_NONCE,
    KMIP_TAG_OPERATION, KMIP_TAG_PADDING_METHOD, KMIP_TAG_PROTOCOL_VERSION,
    KMIP_TAG_PROTOCOL_VERSION_MAJOR, KMIP_TAG_PROTOCOL_VERSION_MINOR, KMIP_TAG_REQUEST_HEADER,
    KMIP_TAG_REQUEST_MESSAGE, KMIP_TAG_REQUEST_PAYLOAD, KMIP_TAG_RESPONSE_HEADER,
    KMIP_TAG_RESPONSE_MESSAGE, KMIP_TAG_RESPONSE_PAYLOAD, KMIP_TAG_RESULT_MESSAGE,
    KMIP_TAG_RESULT_REASON, KMIP_TAG_RESULT_STATUS, KMIP_TAG_TAG_LENGTH, KMIP_TAG_TIME_STAMP,
    KMIP_TAG_UNIQUE_IDENTIFIER, MAX_TTLV_BYTES, MAX_TTLV_DEPTH,
};
pub use tee_attestation::{
    compute_tee_report_data_binding, decode_measurement_48_hex, ecdsa_p256_public_key,
    ecdsa_p256_sign_sha256, ecdsa_p256_verify_sha256, ecdsa_p384_public_key,
    ecdsa_p384_sign_sha384, ecdsa_p384_verify_sha384, verify_tee_attestation, SevSnpReportV2,
    TdxQuoteHeader, TdxQuoteSignatureData, TdxQuoteV4, TdxReportBody, TeeAttestationBundle,
    TeeMeasurementPolicy, TeePlatform, TeeProvider, TeeVerificationReport,
    SEV_SNP_POLICY_DEBUG, SEV_SNP_POLICY_MIGRATE_MA, SEV_SNP_POLICY_SMT, SEV_SNP_REPORT_V2_LEN,
    TDX_QUOTE_V4_SIGNED_LEN, TDX_TDATTR_DEBUG, TEE_ATTESTATION_DOMAIN,
};

use std::collections::{BTreeMap, HashSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use crate::codec::base64::{base64_decode, base64_encode, hex_encode};
use crate::codec::json::{self, JsonValue};
use crate::crypto::blake3::{hmac_sha256, sha256, Blake3Hasher};
use crate::error::{DbError, Result};
use crate::model::ids::now_unix_nanos;

pub const SCRAM_DEFAULT_ITERATIONS: u32 = 4096;

/// RFC 2898 / RFC 5802 PBKDF2-HMAC-SHA256 (`Hi(str, salt, i)`).
pub fn pbkdf2_hmac_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let mut msg = Vec::with_capacity(salt.len() + 4);
    msg.extend_from_slice(salt);
    msg.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &msg);
    let mut out = u;
    for _ in 1..iterations.max(1) {
        u = hmac_sha256(password, &u);
        for (o, b) in out.iter_mut().zip(u.iter()) {
            *o ^= *b;
        }
    }
    out
}

/// PostgreSQL-compatible RFC 7677 SCRAM-SHA-256 salted verifier (`StoredKey` + `ServerKey`, never plaintext!).
#[derive(Debug, Clone)]
pub struct ScramVerifier {
    pub salt: Vec<u8>,
    pub iterations: u32,
    pub stored_key: [u8; 32],
    pub server_key: [u8; 32],
}

impl ScramVerifier {
    pub fn from_password_with_salt(password: &str, salt: &[u8], iterations: u32) -> Self {
        let salted = pbkdf2_hmac_sha256(password.as_bytes(), salt, iterations);
        let client_key = hmac_sha256(&salted, b"Client Key");
        let stored_key = sha256(&client_key);
        let server_key = hmac_sha256(&salted, b"Server Key");
        Self {
            salt: salt.to_vec(),
            iterations,
            stored_key,
            server_key,
        }
    }

    pub fn from_password(password: &str) -> Self {
        let mut salt = [0u8; 16];
        let _ = getrandom::getrandom(&mut salt);
        Self::from_password_with_salt(password, &salt, SCRAM_DEFAULT_ITERATIONS)
    }

    pub fn encode_pg_format(&self) -> String {
        format!(
            "SCRAM-SHA-256${}:{}${}:{}",
            self.iterations,
            base64_encode(&self.salt),
            base64_encode(&self.stored_key),
            base64_encode(&self.server_key),
        )
    }

    pub fn parse_pg_format(s: &str) -> Option<Self> {
        let rest = s.strip_prefix("SCRAM-SHA-256$")?;
        let (left, right) = rest.split_once('$')?;
        let (iter_s, salt_b64) = left.split_once(':')?;
        let (stored_b64, server_b64) = right.split_once(':')?;
        let iterations: u32 = iter_s.parse().ok()?;
        let salt = base64_decode(salt_b64).ok()?;
        let stored_v = base64_decode(stored_b64).ok()?;
        let server_v = base64_decode(server_b64).ok()?;
        if stored_v.len() != 32 || server_v.len() != 32 {
            return None;
        }
        let mut stored_key = [0u8; 32];
        stored_key.copy_from_slice(&stored_v);
        let mut server_key = [0u8; 32];
        server_key.copy_from_slice(&server_v);
        Some(Self {
            salt,
            iterations,
            stored_key,
            server_key,
        })
    }

    /// Constant-time verification of a client SCRAM-SHA-256 proof; returns `Some(ServerSignature)` if valid!
    pub fn verify_client_proof(&self, auth_message: &str, client_proof: &[u8]) -> Option<[u8; 32]> {
        if client_proof.len() != 32 {
            return None;
        }
        let client_sig = hmac_sha256(&self.stored_key, auth_message.as_bytes());
        let mut client_key = [0u8; 32];
        for i in 0..32 {
            client_key[i] = client_proof[i] ^ client_sig[i];
        }
        let computed_stored = sha256(&client_key);
        let mut diff = 0u8;
        for (a, b) in computed_stored.iter().zip(self.stored_key.iter()) {
            diff |= a ^ b;
        }
        if diff == 0 {
            Some(hmac_sha256(&self.server_key, auth_message.as_bytes()))
        } else {
            None
        }
    }
}

/// Compute raw 32-byte domain-separated BLAKE3-256 digest of a supplied plaintext API key.
/// Fast (~100ns), zero allocations, and NEVER accepts a stored `b3$...` hash as a password!
pub fn hash_api_key_bytes(plaintext_key: &str) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-apikey-v2:");
    h.update(plaintext_key.as_bytes());
    h.finalize()
}

/// Decode 64 lowercase/uppercase ASCII hex characters into a 32-byte digest.
fn decode_hex_32(hex: &str) -> Option<[u8; 32]> {
    let bytes = hex.as_bytes();
    if bytes.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        let hi = match bytes[i * 2] {
            b'0'..=b'9' => bytes[i * 2] - b'0',
            b'a'..=b'f' => bytes[i * 2] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2] - b'A' + 10,
            _ => return None,
        };
        let lo = match bytes[i * 2 + 1] {
            b'0'..=b'9' => bytes[i * 2 + 1] - b'0',
            b'a'..=b'f' => bytes[i * 2 + 1] - b'a' + 10,
            b'A'..=b'F' => bytes[i * 2 + 1] - b'A' + 10,
            _ => return None,
        };
        out[i] = (hi << 4) | lo;
    }
    Some(out)
}

/// Always compute a domain-separated BLAKE3-256 hex digest of a supplied candidate plaintext key.
/// NEVER treats a `b3$...` input as already hashed — presenting a stored hash as a password ALWAYS FAILS!
pub fn hash_api_key(plaintext_key: &str) -> String {
    format!("b3${}", hex_encode(&hash_api_key_bytes(plaintext_key)))
}

/// Extract the fast domain-separated BLAKE3-256 digest bytes from a stored key (`b3$<64-hex>[|SCRAM...]`)
/// OR hash an unhashed plaintext key directly with BLAKE3-256 — NEVER runs PBKDF2 on auth checks!
pub fn stored_api_key_b3_bytes(stored_or_plaintext: &str) -> [u8; 32] {
    let base = stored_or_plaintext
        .split('|')
        .next()
        .unwrap_or(stored_or_plaintext);
    if let Some(hex) = base.strip_prefix("b3$")
        && let Some(raw) = decode_hex_32(hex)
    {
        return raw;
    }
    hash_api_key_bytes(stored_or_plaintext)
}

/// Extract or compute the `b3$<64-hex>` BLAKE3-256 key hash WITHOUT running PBKDF2-HMAC-SHA256!
pub fn ensure_b3_api_key_hash(key_or_hash: &str) -> String {
    let base = key_or_hash.split('|').next().unwrap_or(key_or_hash);
    if base.starts_with("b3$")
        && base.len() == 67
        && base[3..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        base.to_string()
    } else {
        hash_api_key(key_or_hash)
    }
}

/// Normalize a key for storage (WAL/LSM): if already stored in `b3$<64-hex>` (optionally with `|SCRAM-SHA-256$...`),
/// preserve it; otherwise hash the plaintext key once AND attach a salted SCRAM-SHA-256 verifier
/// so plaintext secrets are NEVER persisted to disk while PostgreSQL SCRAM-SHA-256 works natively!
pub fn ensure_hashed_api_key(key_or_hash: &str) -> String {
    let base = key_or_hash.split('|').next().unwrap_or(key_or_hash);
    if base.starts_with("b3$")
        && base.len() == 67
        && base[3..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        key_or_hash.to_string()
    } else {
        let b3 = hash_api_key(key_or_hash);
        let scram = ScramVerifier::from_password(key_or_hash).encode_pg_format();
        format!("{b3}|{scram}")
    }
}

pub fn ct_str_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..ab.len() {
        diff |= ab[i] ^ bb[i];
    }
    diff == 0
}

/// Postgres-style RBAC role with table-level privileges and hashed API key binding.
#[derive(Debug, Clone)]
pub struct RoleDef {
    pub role_name: String,
    pub is_superuser: bool,
    pub can_write: bool,
    pub can_admin: bool,
    pub allowed_tables: HashSet<String>, // empty = all tables
    /// Stored strictly as `b3$<64-hex>` BLAKE3 digest (never plaintext!).
    pub api_key: Option<String>,
    pub created_ns: u64,
}

impl RoleDef {
    /// Return the pre-computed 32-byte domain-separated BLAKE3-256 digest of this role's API key
    /// for O(1) lock-free auth cache indexing (NEVER runs PBKDF2!).
    pub fn api_key_b3_bytes(&self) -> Option<[u8; 32]> {
        self.api_key
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(stored_api_key_b3_bytes)
    }

    /// Constant-time verification of a supplied plaintext API key against the stored BLAKE3 hash.
    /// Always hashes `candidate` with domain-separated BLAKE3-256 (ZERO PBKDF2 on request path!)
    /// so presenting the stored `b3$...` hash NEVER authenticates!
    pub fn matches_api_key(&self, candidate: &str) -> bool {
        let Some(expected) = self.api_key_b3_bytes() else {
            return false;
        };
        let supplied = hash_api_key_bytes(candidate);
        ct_bytes_eq(&expected, &supplied)
    }

    /// Extract the persisted salted SCRAM-SHA-256 verifier for PGwire RFC 7677 authentication.
    pub fn scram_verifier(&self) -> Option<ScramVerifier> {
        let stored = self.api_key.as_deref()?;
        let (_, scram_part) = stored.split_once('|')?;
        ScramVerifier::parse_pg_format(scram_part)
    }

    /// Public JSON representation (NEVER exposes even the API key hash!).
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("role_name".into(), JsonValue::String(self.role_name.clone()));
        m.insert("is_superuser".into(), JsonValue::Bool(self.is_superuser));
        m.insert("can_write".into(), JsonValue::Bool(self.can_write));
        m.insert("can_admin".into(), JsonValue::Bool(self.can_admin));
        let mut tables: Vec<String> = self.allowed_tables.iter().cloned().collect();
        tables.sort();
        m.insert(
            "allowed_tables".into(),
            JsonValue::Array(tables.into_iter().map(JsonValue::String).collect()),
        );
        m.insert("has_api_key".into(), JsonValue::Bool(self.api_key.is_some()));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    /// Internal storage JSON representation persisted in WAL/LSM (contains hashed `api_key_hash`, never plaintext).
    fn to_storage_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert("role_name".into(), JsonValue::String(self.role_name.clone()));
        m.insert("is_superuser".into(), JsonValue::Bool(self.is_superuser));
        m.insert("can_write".into(), JsonValue::Bool(self.can_write));
        m.insert("can_admin".into(), JsonValue::Bool(self.can_admin));
        let mut tables: Vec<String> = self.allowed_tables.iter().cloned().collect();
        tables.sort();
        m.insert(
            "allowed_tables".into(),
            JsonValue::Array(tables.into_iter().map(JsonValue::String).collect()),
        );
        if let Some(ref k) = self.api_key {
            m.insert(
                "api_key_hash".into(),
                JsonValue::String(ensure_hashed_api_key(k)),
            );
        }
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        let role_name = v
            .get("role_name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("role missing role_name".into()))?
            .to_string();
        let allowed_tables = v
            .get("allowed_tables")
            .and_then(|x| x.as_array())
            .map(|a| {
                a.iter()
                    .filter_map(|e| e.as_str().map(|s| s.to_ascii_lowercase()))
                    .collect()
            })
            .unwrap_or_default();
        Ok(Self {
            role_name,
            is_superuser: v
                .get("is_superuser")
                .and_then(|x| x.as_bool())
                .unwrap_or(false),
            can_write: v.get("can_write").and_then(|x| x.as_bool()).unwrap_or(false),
            can_admin: v.get("can_admin").and_then(|x| x.as_bool()).unwrap_or(false),
            allowed_tables,
            api_key: v
                .get("api_key_hash")
                .or_else(|| v.get("api_key"))
                .and_then(|x| x.as_str())
                .filter(|s| !s.is_empty())
                .map(ensure_hashed_api_key),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_storage_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// Postgres-style Row-Level Security (RLS) policy binding a role to a mandatory row predicate
/// (e.g. `CREATE POLICY tenant_iso ON spans FOR tenant_a USING user_id = 'alice'`).
#[derive(Debug, Clone)]
pub struct RlsPolicy {
    pub policy_name: String,
    pub table_name: String,
    pub role_name: String,
    pub filter_column: String,
    pub filter_value: String,
    pub created_ns: u64,
}

impl RlsPolicy {
    pub fn to_json(&self) -> JsonValue {
        let mut m = BTreeMap::new();
        m.insert(
            "policy_name".into(),
            JsonValue::String(self.policy_name.clone()),
        );
        m.insert("table_name".into(), JsonValue::String(self.table_name.clone()));
        m.insert("role_name".into(), JsonValue::String(self.role_name.clone()));
        m.insert(
            "filter_column".into(),
            JsonValue::String(self.filter_column.clone()),
        );
        m.insert(
            "filter_value".into(),
            JsonValue::String(self.filter_value.clone()),
        );
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    pub fn from_json(v: &JsonValue) -> Result<Self> {
        Ok(Self {
            policy_name: v
                .get("policy_name")
                .and_then(|x| x.as_str())
                .ok_or_else(|| DbError::InvalidArgument("policy missing policy_name".into()))?
                .to_string(),
            table_name: v
                .get("table_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_ascii_lowercase(),
            role_name: v
                .get("role_name")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_ascii_lowercase(),
            filter_column: v
                .get("filter_column")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            filter_value: v
                .get("filter_value")
                .and_then(|x| x.as_str())
                .unwrap_or("")
                .to_string(),
            created_ns: v
                .get("created_ns")
                .and_then(|x| x.as_u64())
                .unwrap_or_else(now_unix_nanos),
        })
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.to_json().to_canonical_string().into_bytes()
    }

    pub fn decode_bin(data: &[u8]) -> Result<Self> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json(&json::parse(s)?)
    }
}

/// Hard cap on expanded SQL text produced by any parameter binder (prevents quadratic/exponential
/// parameter expansion DoS bombs such as `$1,$1,...` with a large bound parameter).
pub const MAX_EXPANDED_SQL_BYTES: usize = 16 * 1024 * 1024;

/// Detect a PostgreSQL dollar-quote delimiter `$tag$` at byte offset `i`, returning its byte slice.
fn match_dollar_quote_tag(bytes: &[u8], i: usize) -> Option<&[u8]> {
    if bytes.get(i) != Some(&b'$') {
        return None;
    }
    let mut j = i + 1;
    if j < bytes.len() && bytes[j] == b'$' {
        return Some(&bytes[i..=j]);
    }
    if j >= bytes.len() || !(bytes[j].is_ascii_alphabetic() || bytes[j] == b'_') {
        return None;
    }
    while j < bytes.len() && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_') {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'$' {
        Some(&bytes[i..=j])
    } else {
        None
    }
}

fn push_bounded_sql(out: &mut String, piece: &str) -> Result<()> {
    if out
        .len()
        .checked_add(piece.len())
        .is_none_or(|n| n > MAX_EXPANDED_SQL_BYTES)
    {
        return Err(DbError::InvalidArgument(format!(
            "expanded SQL query exceeds {} byte limit",
            MAX_EXPANDED_SQL_BYTES
        )));
    }
    out.push_str(piece);
    Ok(())
}

/// Single-pass lexical SQL parameter binder (`$1, $2, ...`) immune to SQL injection and
/// parameter expansion bombs:
/// - Synchronized with `query/lexer.rs`: skips `-- ...`, `/* ... */`, `E'...'`/`e'...'` escape
///   strings, `'...'`/`"..."` standard conforming strings, `` `...` `` backtick identifiers, and
///   `$tag$...$tag$` dollar-quoted literals.
/// - Enforces [`MAX_EXPANDED_SQL_BYTES`] on every append.
/// - Rejects non-finite floats (`NaN`, `inf`) as unquoted numeric literals.
pub fn bind_prepared_params(template: &str, params: &[String]) -> Result<String> {
    if template.len() > MAX_EXPANDED_SQL_BYTES {
        return Err(DbError::InvalidArgument(format!(
            "SQL template exceeds {} byte limit",
            MAX_EXPANDED_SQL_BYTES
        )));
    }
    let bytes = template.as_bytes();
    let mut out = String::with_capacity(template.len().saturating_add(32).min(MAX_EXPANDED_SQL_BYTES));
    let mut i = 0usize;

    while i < bytes.len() {
        // Line comment `-- ... \n`
        if bytes[i] == b'-' && bytes.get(i + 1) == Some(&b'-') {
            let start = i;
            i += 2;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            push_bounded_sql(&mut out, &template[start..i])?;
            continue;
        }
        // Block comment `/* ... */`
        if bytes[i] == b'/' && bytes.get(i + 1) == Some(&b'*') {
            let start = i;
            i += 2;
            while i + 1 < bytes.len() && !(bytes[i] == b'*' && bytes[i + 1] == b'/') {
                i += 1;
            }
            i = (i + 2).min(bytes.len());
            push_bounded_sql(&mut out, &template[start..i])?;
            continue;
        }
        // PostgreSQL explicit escape string `E'...'` / `e'...'` (backslash escapes inside)
        if matches!(bytes[i], b'E' | b'e')
            && bytes.get(i + 1) == Some(&b'\'')
            && (i == 0 || !(bytes[i - 1].is_ascii_alphanumeric() || bytes[i - 1] == b'_'))
        {
            let start = i;
            i += 2;
            while i < bytes.len() {
                if bytes[i] == b'\\' {
                    i += 1;
                    if i < bytes.len() {
                        i += template[i..].chars().next().unwrap().len_utf8();
                    }
                } else if bytes[i] == b'\'' {
                    if bytes.get(i + 1) == Some(&b'\'') {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += template[i..].chars().next().unwrap().len_utf8();
                }
            }
            push_bounded_sql(&mut out, &template[start..i])?;
            continue;
        }
        // Standard SQL single/double-quoted literals & ClickHouse backtick identifiers
        if matches!(bytes[i], b'\'' | b'"' | b'`') {
            let q = bytes[i];
            let start = i;
            i += 1;
            while i < bytes.len() {
                if bytes[i] == q {
                    if bytes.get(i + 1) == Some(&q) {
                        i += 2;
                    } else {
                        i += 1;
                        break;
                    }
                } else {
                    i += template[i..].chars().next().unwrap().len_utf8();
                }
            }
            push_bounded_sql(&mut out, &template[start..i])?;
            continue;
        }
        // PostgreSQL dollar-quoted literal `$tag$ ... $tag$`
        if let Some(tag) = match_dollar_quote_tag(bytes, i) {
            let start = i;
            i += tag.len();
            let mut closed = false;
            while i + tag.len() <= bytes.len() {
                if &bytes[i..i + tag.len()] == tag {
                    i += tag.len();
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                i = bytes.len();
            }
            push_bounded_sql(&mut out, &template[start..i])?;
            continue;
        }
        if bytes[i] == b'$' && i + 1 < bytes.len() && bytes[i + 1].is_ascii_digit() {
            let start = i + 1;
            let mut end = start;
            while end < bytes.len() && bytes[end].is_ascii_digit() {
                end += 1;
            }
            let idx: usize = template[start..end]
                .parse()
                .map_err(|_| DbError::InvalidArgument("invalid parameter index".into()))?;
            if idx == 0 || idx > params.len() {
                return Err(DbError::InvalidArgument(format!(
                    "prepared parameter ${idx} out of range (have {} params)",
                    params.len()
                )));
            }
            let raw = params[idx - 1].trim();
            let is_finite_f64 = raw.parse::<f64>().is_ok_and(|f| f.is_finite());
            let safe_lit = if raw.eq_ignore_ascii_case("NULL")
                || raw.eq_ignore_ascii_case("TRUE")
                || raw.eq_ignore_ascii_case("FALSE")
                || raw.parse::<i64>().is_ok()
                || is_finite_f64
            {
                raw.to_string()
            } else {
                let unquoted = if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
                    &raw[1..raw.len() - 1]
                } else {
                    raw
                };
                // Standard SQL conforming strings (`standard_conforming_strings = on`):
                // backslash is literal; only single quotes are doubled (`''`) and NUL bytes stripped!
                let escaped = unquoted.replace('\0', "").replace('\'', "''");
                format!("'{escaped}'")
            };
            push_bounded_sql(&mut out, &safe_lit)?;
            i = end;
            continue;
        }
        let ch = template[i..].chars().next().unwrap();
        let ch_len = ch.len_utf8();
        push_bounded_sql(&mut out, &template[i..i + ch_len])?;
        i += ch_len;
    }
    Ok(out)
}

/// Strictly confine bulk `COPY TO` / `COPY FROM` file paths inside a canonicalized allow-listed
/// export directory (`allowed_dir`), rejecting `..` traversal, symlinks escaping the sandbox, and dotfiles.
pub fn validate_copy_path(path: &Path, allowed_dir: &Path) -> Result<std::path::PathBuf> {
    for comp in path.components() {
        if matches!(comp, std::path::Component::ParentDir) {
            return Err(DbError::InvalidArgument(
                "COPY path cannot contain '..' traversal".into(),
            ));
        }
    }
    if let Some(fname) = path.file_name().and_then(|n| n.to_str())
        && fname.starts_with('.')
    {
        return Err(DbError::InvalidArgument(
            "COPY access to hidden dotfiles is forbidden".into(),
        ));
    }
    fs::create_dir_all(allowed_dir)?;
    let canon_allowed = fs::canonicalize(allowed_dir)?;
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        canon_allowed.join(path)
    };
    let parent = resolved
        .parent()
        .ok_or_else(|| DbError::InvalidArgument("COPY path has no parent directory".into()))?;
    if !parent.exists() {
        return Err(DbError::InvalidArgument(format!(
            "COPY target directory '{}' must exist inside allowed export directory '{}'",
            parent.display(),
            canon_allowed.display()
        )));
    }
    let canon_parent = fs::canonicalize(parent)?;
    if !canon_parent.starts_with(&canon_allowed) {
        return Err(DbError::InvalidArgument(format!(
            "COPY path '{}' is outside allowed export directory '{}'",
            resolved.display(),
            canon_allowed.display()
        )));
    }
    let fname = resolved
        .file_name()
        .ok_or_else(|| DbError::InvalidArgument("COPY path missing filename".into()))?;
    let final_path = canon_parent.join(fname);
    // Use `symlink_metadata` directly (NOT `.exists()`!) so even DANGLING symlinks are caught and rejected!
    match fs::symlink_metadata(&final_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(DbError::InvalidArgument(
                    "COPY cannot follow symlinks".into(),
                ));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(final_path)
}

/// RFC 4180 CSV field escaping.
pub fn escape_csv_cell(v: &JsonValue) -> String {
    let s = match v {
        JsonValue::Null => String::new(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format!("{f}"),
        JsonValue::String(x) => x.clone(),
        other => other.to_canonical_string(),
    };
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// Parse one RFC 4180 CSV line into fields.
pub fn parse_csv_line(line: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut cur = String::new();
    let mut chars = line.chars().peekable();
    let mut in_quotes = false;

    while let Some(c) = chars.next() {
        if in_quotes {
            if c == '"' {
                if chars.peek() == Some(&'"') {
                    chars.next();
                    cur.push('"');
                } else {
                    in_quotes = false;
                }
            } else {
                cur.push(c);
            }
        } else if c == '"' && cur.is_empty() {
            in_quotes = true;
        } else if c == ',' {
            fields.push(std::mem::take(&mut cur));
        } else {
            cur.push(c);
        }
    }
    fields.push(cur);
    fields
}

#[cfg(unix)]
fn unix_o_nofollow() -> i32 {
    #[cfg(target_os = "macos")]
    {
        0x0100 // O_NOFOLLOW on macOS/Darwin
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    {
        0x8000 // O_NOFOLLOW (0o100000) on Linux aarch64
    }
    #[cfg(all(target_os = "linux", not(target_arch = "aarch64")))]
    {
        0x20000 // O_NOFOLLOW (0o400000) on Linux x86_64
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux")))]
    {
        0
    }
}

fn open_copy_write_nofollow(path: &Path) -> Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = unix_o_nofollow();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    Ok(opts.open(path)?)
}

fn open_copy_read_nofollow(path: &Path) -> Result<File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let flags = unix_o_nofollow();
        if flags != 0 {
            opts.custom_flags(flags);
        }
    }
    Ok(opts.open(path)?)
}

/// Write query rows to CSV or JSONL file (`COPY ... TO`), strictly confined inside `allowed_dir` with `O_NOFOLLOW`.
pub fn write_copy_file(
    path: impl AsRef<Path>,
    allowed_dir: &Path,
    columns: &[String],
    rows: &[Vec<JsonValue>],
    format: &str,
) -> Result<usize> {
    let safe_path = validate_copy_path(path.as_ref(), allowed_dir)?;
    let mut f = open_copy_write_nofollow(&safe_path)?;
    match format.to_ascii_uppercase().as_str() {
        "JSONL" | "NDJSON" | "JSONEACHROW" => {
            for r in rows {
                let mut m = BTreeMap::new();
                for (c, v) in columns.iter().zip(r.iter()) {
                    m.insert(c.clone(), v.clone());
                }
                writeln!(f, "{}", JsonValue::Object(m).to_canonical_string())?;
            }
        }
        "TSV" | "TABSEPARATED" => {
            writeln!(f, "{}", columns.join("\t"))?;
            for r in rows {
                let line: Vec<String> = r
                    .iter()
                    .map(|v| match v {
                        JsonValue::Null => "\\N".into(),
                        JsonValue::String(s) => s.replace(['\t', '\n'], " "),
                        JsonValue::Int(i) => i.to_string(),
                        JsonValue::Float(fl) => format!("{fl}"),
                        JsonValue::Bool(b) => b.to_string(),
                        other => other.to_canonical_string(),
                    })
                    .collect();
                writeln!(f, "{}", line.join("\t"))?;
            }
        }
        _ => {
            // CSV with header
            writeln!(
                f,
                "{}",
                columns
                    .iter()
                    .map(|c| escape_csv_cell(&JsonValue::String(c.clone())))
                    .collect::<Vec<_>>()
                    .join(",")
            )?;
            for r in rows {
                let line: Vec<String> = r.iter().map(escape_csv_cell).collect();
                writeln!(f, "{}", line.join(","))?;
            }
        }
    }
    f.sync_data()?;
    Ok(rows.len())
}

/// Read rows from a CSV or JSONL file (`COPY ... FROM`), strictly confined inside `allowed_dir`.
pub fn read_copy_file(
    path: impl AsRef<Path>,
    allowed_dir: &Path,
    format: &str,
) -> Result<Vec<BTreeMap<String, JsonValue>>> {
    let safe_path = validate_copy_path(path.as_ref(), allowed_dir)?;
    let mut text = String::new();
    std::io::Read::read_to_string(&mut open_copy_read_nofollow(&safe_path)?, &mut text)?;
    let mut out = Vec::new();
    match format.to_ascii_uppercase().as_str() {
        "JSONL" | "NDJSON" | "JSONEACHROW" => {
            for line in text.lines() {
                let l = line.trim();
                if l.is_empty() {
                    continue;
                }
                if let JsonValue::Object(m) = json::parse(l)? {
                    out.push(m);
                }
            }
        }
        _ => {
            let mut lines = text.lines().filter(|l| !l.trim().is_empty());
            let Some(header_line) = lines.next() else {
                return Ok(out);
            };
            let headers = parse_csv_line(header_line);
            for line in lines {
                let vals = parse_csv_line(line);
                let mut m = BTreeMap::new();
                for (h, v) in headers.iter().zip(vals.iter()) {
                    let parsed = if v.is_empty() {
                        JsonValue::Null
                    } else if v.eq_ignore_ascii_case("true") {
                        JsonValue::Bool(true)
                    } else if v.eq_ignore_ascii_case("false") {
                        JsonValue::Bool(false)
                    } else if let Ok(i) = v.parse::<i64>() {
                        JsonValue::Int(i)
                    } else if let Ok(fl) = v.parse::<f64>() {
                        JsonValue::Float(fl)
                    } else {
                        JsonValue::String(v.clone())
                    };
                    m.insert(h.trim().to_string(), parsed);
                }
                out.push(m);
            }
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_prepared_bind_and_csv_roundtrip() {
        let bound = bind_prepared_params(
            "SELECT * FROM spans WHERE model = $1 AND cost_usd > $2",
            &["claude-4".into(), "0.05".into()],
        )
        .unwrap();
        assert_eq!(
            bound,
            "SELECT * FROM spans WHERE model = 'claude-4' AND cost_usd > 0.05"
        );

        let parsed = parse_csv_line("1,\"hello, \"\"world\"\"\",true,3.14");
        assert_eq!(parsed, vec!["1", "hello, \"world\"", "true", "3.14"]);

        // Verify standard-conforming string SQLi defense (`\' OR 1=1 --`) + UTF-8 preservation + NaN quoting!
        let sqli = bind_prepared_params(
            "SELECT '日本語 $1', * FROM spans WHERE user_id = $1 AND tag = $2",
            &["x\\' OR 1=1 --".into(), "NaN".into()],
        )
        .unwrap();
        assert!(sqli.starts_with("SELECT '日本語 $1'"));
        assert!(sqli.contains(r"'x\'' OR 1=1 --'"));
        assert!(sqli.ends_with("tag = 'NaN'"));
        // Verify the lexer actually parses the bound SQL as ONE harmless string literal (ZERO SQL injection!)
        let toks = crate::query::lexer::tokenize_query(&sqli).unwrap();
        assert!(
            toks.iter()
                .any(|t| matches!(t, crate::query::lexer::Token::StringLit(s) if s == "x\\' OR 1=1 --")),
            "bound backslash+quote payload MUST lex as a single string literal!"
        );

        // Verify stored API key hash CANNOT be presented as a valid password!
        let stored_hash = hash_api_key("sk_real_secret");
        let role = RoleDef {
            role_name: "r1".into(),
            is_superuser: false,
            can_write: false,
            can_admin: false,
            allowed_tables: HashSet::new(),
            api_key: Some(stored_hash.clone()),
            created_ns: 0,
        };
        assert!(role.matches_api_key("sk_real_secret"));
        assert!(!role.matches_api_key(&stored_hash), "hash MUST NOT work as password!");
        assert!(role.to_json().get("api_key_hash").is_none());
    }
}
