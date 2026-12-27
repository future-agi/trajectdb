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

use std::collections::{BTreeMap, HashMap, HashSet};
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
    crate::crypto::blake3::pbkdf2_hmac_sha256(password, salt, iterations)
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

/// Persisted lifecycle origin of an RBAC role.
///
/// Used by CLI boot key reconciliation (`sync_cli_api_key_roles`) so removing keys from
/// `--api-keys-file` / `TRAJECTDB_API_KEYS` (including emptying the file or removing the flag)
/// revokes ONLY CLI-managed roles and never drops roles created via SQL `CREATE ROLE ... API_KEY`.
///
/// Pre-upgrade roles persisted before origin tracking have no `"origin"` field and decode as
/// `RoleOrigin::Legacy`. On boot, legacy roles present in `--api-keys-file` are adopted as
/// `CliManaged`; unlisted legacy keyed roles are revoked whenever the CLI key list is non-empty,
/// and when the CLI key list is empty, all legacy superuser keyed roles (`is_superuser`, `admin`,
/// `superuser`, `root`), positional `user_N` roles, and built-in CLI read-only role names
/// (`analyst`, `reader`, `readonly`, `viewer`, `auditor`, `ro_*`, `read_*`, `*_readonly`) are
/// revoked while custom-named non-superuser legacy keyed roles are preserved with a startup
/// security warning so pre-upgrade SQL `CREATE ROLE ... API_KEY` roles are not silently dropped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoleOrigin {
    /// Registered and reconciled from `--api-keys-file` / `TRAJECTDB_API_KEYS`.
    CliManaged,
    /// Created via SQL `CREATE ROLE` or direct `TrajectDb::create_role*` API.
    SqlManaged,
    /// Dynamically provisioned for a tenant-scoped OIDC JWT principal.
    OidcScoped,
    /// Persisted by a pre-origin-tracking binary (lacks `"origin"` metadata).
    Legacy,
}

impl RoleOrigin {
    pub fn as_str(self) -> Option<&'static str> {
        match self {
            RoleOrigin::CliManaged => Some("cli"),
            RoleOrigin::SqlManaged => Some("sql"),
            RoleOrigin::OidcScoped => Some("oidc"),
            RoleOrigin::Legacy => None,
        }
    }

    pub fn parse_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "cli" => RoleOrigin::CliManaged,
            "sql" => RoleOrigin::SqlManaged,
            "oidc" => RoleOrigin::OidcScoped,
            _ => RoleOrigin::Legacy,
        }
    }
}

/// Postgres-style RBAC role with table-level privileges and hashed API key binding.
#[derive(Debug, Clone)]
pub struct RoleDef {
    pub role_name: String,
    pub is_superuser: bool,
    pub can_write: bool,
    pub can_admin: bool,
    pub allowed_tables: HashSet<String>, // empty = no tables granted; "*" = all tables
    /// Stored strictly as `b3$<64-hex>` BLAKE3 digest (never plaintext!).
    pub api_key: Option<String>,
    pub created_ns: u64,
}

/// A role and its SQL grants. Keep `RoleDef` as the source-compatible bootstrap input:
/// its `can_write` means role-wide WRITE, never a summary of table grants.
#[derive(Debug, Clone)]
pub struct GrantedRole {
    pub definition: RoleDef,
    pub write_tables: HashSet<String>,
    pub write_exceptions: HashSet<String>,
    // Preserve the ambiguity across WAL replay, compaction and stateless snapshots.
    pub(crate) legacy_broad_write: bool,
    // CLI name defaults must not undo an explicit REVOKE WRITE ON * on restart.
    pub(crate) suppress_cli_write_default: bool,
}

impl From<RoleDef> for GrantedRole {
    fn from(definition: RoleDef) -> Self {
        Self {
            definition,
            write_tables: HashSet::new(),
            write_exceptions: HashSet::new(),
            legacy_broad_write: false,
            suppress_cli_write_default: false,
        }
    }
}

impl std::ops::Deref for GrantedRole {
    type Target = RoleDef;

    fn deref(&self) -> &RoleDef {
        &self.definition
    }
}

impl std::ops::DerefMut for GrantedRole {
    fn deref_mut(&mut self) -> &mut RoleDef {
        &mut self.definition
    }
}

impl GrantedRole {
    // Warn during cache construction, not on every SQL role lookup or on superseded WAL records.
    pub(crate) fn warn_if_legacy_writer(&self) {
        if !self.legacy_broad_write || !self.can_write || self.is_superuser {
            return;
        }
        static WARNED: std::sync::OnceLock<std::sync::Mutex<HashSet<String>>> =
            std::sync::OnceLock::new();
        if WARNED
            .get_or_init(Default::default)
            .lock()
            .is_ok_and(|mut names| names.insert(self.role_name.to_ascii_lowercase()))
        {
            eprintln!(
                "[SECURITY WARNING] Pre-v3 role '{}' retains role-wide WRITE on accessible tables. Review grants; use REVOKE WRITE ON * and re-grant individual tables to narrow access.",
                self.role_name
            );
        }
    }

    pub fn has_global_write(&self) -> bool {
        self.is_superuser || self.can_admin || self.can_write || self.write_tables.contains("*")
    }

    /// Coarse admission only. Never use this to authorize a mutation.
    pub fn has_any_write(&self) -> bool {
        self.is_superuser || self.can_admin || self.can_write || !self.write_tables.is_empty()
    }

    pub fn allows_write(&self, table: &str) -> bool {
        if self.is_superuser {
            return true;
        }
        let lower;
        let name = if table.bytes().any(|b| b.is_ascii_uppercase()) {
            lower = table.to_ascii_lowercase();
            lower.as_str()
        } else {
            table
        };
        !self.write_exceptions.contains(name)
            && (self.write_tables.contains(name) || self.has_global_write())
            && (self.allowed_tables.contains("*") || self.allowed_tables.contains(name))
    }

    /// True when the role holds an explicit per-table `GRANT WRITE ON <table>`
    /// rather than inheriting write permission from a role-wide write flag plus `GRANT SELECT`.
    pub fn has_explicit_table_write(&self, table: &str) -> bool {
        let lower;
        let name = if table.bytes().any(|b| b.is_ascii_uppercase()) {
            lower = table.to_ascii_lowercase();
            lower.as_str()
        } else {
            table
        };
        !self.write_exceptions.contains(name)
            && self.write_tables.contains(name)
            && (self.allowed_tables.contains("*") || self.allowed_tables.contains(name))
    }

    /// Ingest accepts several names for one physical table. A wildcard exception must
    /// not be defeated by trying another alias of the same target.
    pub(crate) fn allows_write_aliases(&self, names: &[&str]) -> bool {
        self.is_superuser
            || ((self.write_exceptions.is_empty()
                || !names.iter().any(|n| self.write_exceptions.contains(*n)))
                && names.iter().any(|n| self.allows_write(n)))
    }

    pub(crate) fn grant(&mut self, table: String, write: bool) {
        if write {
            if table == "*" {
                self.write_exceptions.clear();
            } else {
                self.write_exceptions.remove(&table);
            }
            self.write_tables.insert(table.clone());
        }
        self.definition.allowed_tables.insert(table);
    }

    pub(crate) fn revoke(&mut self, table: String, read: bool, write: bool) {
        if table == "*" {
            if read {
                self.definition.allowed_tables.clear();
            }
            if write {
                self.definition.can_write = false;
                self.legacy_broad_write = false;
                self.suppress_cli_write_default = true;
                self.write_exceptions.clear();
            }
            self.write_tables.clear();
        } else {
            if read {
                self.definition.allowed_tables.remove(&table);
            }
            self.write_tables.remove(&table);
            if write && self.has_global_write() {
                self.write_exceptions.insert(table);
            }
        }
    }

    fn add_grants(&self, json: &mut JsonValue) {
        if let JsonValue::Object(m) = json {
            if self.legacy_broad_write && self.can_write {
                m.insert("legacy_broad_write".into(), JsonValue::Bool(true));
            }
            if self.suppress_cli_write_default {
                m.insert("suppress_cli_write_default".into(), JsonValue::Bool(true));
            }
            for (key, tables) in [
                ("write_tables", &self.write_tables),
                ("write_exceptions", &self.write_exceptions),
            ] {
                let mut names: Vec<_> = tables.iter().cloned().collect();
                names.sort();
                m.insert(
                    key.into(),
                    JsonValue::Array(names.into_iter().map(JsonValue::String).collect()),
                );
            }
        }
    }

    pub fn to_json(&self) -> JsonValue {
        let mut json = self.definition.to_json();
        self.add_grants(&mut json);
        json
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.encode_bin_with_origin(RoleOrigin::SqlManaged)
    }

    pub(crate) fn to_storage_json_with_origin(&self, origin: RoleOrigin) -> JsonValue {
        let mut json = self.definition.to_storage_json_with_origin(origin);
        self.add_grants(&mut json);
        json
    }

    pub fn encode_bin_with_origin(&self, origin: RoleOrigin) -> Vec<u8> {
        self.to_storage_json_with_origin(origin)
            .to_canonical_string()
            .into_bytes()
    }
}

impl RoleDef {
    /// Returns `true` iff this role is authorized to access `table` (case-insensitive).
    /// Only superusers bypass table allow-lists (`can_admin` non-superusers remain bound by
    /// `allowed_tables`). For non-superusers, an empty `allowed_tables` set grants NO tables
    /// (fail-closed); only `"*"` or an explicit table match grants access.
    pub fn allows_table(&self, table: &str) -> bool {
        if self.is_superuser {
            return true;
        }
        self.allowed_tables.contains("*")
            || self.allowed_tables.contains(table)
            || self.allowed_tables.contains(&table.to_ascii_lowercase())
    }

    /// Returns `true` iff this role is authorized to access at least one table in `tables`.
    /// Only superusers bypass table allow-lists.
    pub fn allows_any_table(&self, tables: &[&str]) -> bool {
        if self.is_superuser {
            return true;
        }
        if self.allowed_tables.contains("*") {
            return true;
        }
        tables.iter().any(|t| {
            self.allowed_tables.contains(*t)
                || self.allowed_tables.contains(&t.to_ascii_lowercase())
        })
    }

    /// Return the pre-computed 32-byte domain-separated BLAKE3-256 digest of this role's API key
    /// for O(1) lock-free auth cache indexing (NEVER runs PBKDF2!).
    pub fn api_key_b3_bytes(&self) -> Option<[u8; 32]> {
        self.api_key
            .as_deref()
            .filter(|s| !s.is_empty())
            .map(stored_api_key_b3_bytes)
    }

    /// Constant-time verification of a supplied plaintext API key against the stored BLAKE3 hash.
    /// Always hashes `candidate` with domain-separated BLAKE3-256 (zero PBKDF2 on request path!)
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
    pub(crate) fn to_storage_json_with_origin(&self, origin: RoleOrigin) -> JsonValue {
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
        if let Some(tag) = origin.as_str() {
            m.insert("origin".into(), JsonValue::String(tag.into()));
        }
        m.insert("table_acl_v".into(), JsonValue::Int(3));
        m.insert("created_ns".into(), JsonValue::Int(self.created_ns as i64));
        JsonValue::Object(m)
    }

    /// Decode a complete [`GrantedRole`]. Keep the wrapper when updating fields:
    /// the bootstrap definition alone cannot represent table writes and exceptions.
    pub fn from_json(v: &JsonValue) -> Result<GrantedRole> {
        Ok(Self::from_json_with_origin(v)?.0)
    }

    pub fn from_json_with_origin(v: &JsonValue) -> Result<(GrantedRole, RoleOrigin)> {
        let role_name = v
            .get("role_name")
            .and_then(|x| x.as_str())
            .ok_or_else(|| DbError::InvalidArgument("role missing role_name".into()))?
            .to_string();
        let tables = |key: &str| -> Result<HashSet<String>> {
            let Some(value) = v.get(key) else {
                return Ok(HashSet::new());
            };
            let invalid = || DbError::Codec(format!("invalid role ACL: {key}"));
            value
                .as_array()
                .ok_or_else(invalid)?
                .iter()
                .map(|e| e.as_str().map(str::to_ascii_lowercase).ok_or_else(invalid))
                .collect()
        };
        let mut allowed_tables = tables("allowed_tables")?;
        let origin = v
            .get("origin")
            .and_then(|x| x.as_str())
            .map(RoleOrigin::parse_str)
            .unwrap_or(RoleOrigin::Legacy);
        let is_superuser = v
            .get("is_superuser")
            .and_then(|x| x.as_bool())
            .unwrap_or(false);
        let can_write = v.get("can_write").and_then(|x| x.as_bool()).unwrap_or(false);
        let can_admin = v.get("can_admin").and_then(|x| x.as_bool()).unwrap_or(false);
        // Pre-v2 persisted storage migration: prior versions persisted an empty
        // `allowed_tables` set to represent "all tables". Migrate legacy persisted storage records
        // (lacking `"table_acl_v": 2` and not public `to_json()` views) to explicit `"*"` with a
        // deduplicated (once per role per process) security warning so existing deployments do not
        // silently flip access on upgrade or spam stderr on every SST `get_role()` decode.
        let is_public_json = v.get("has_api_key").is_some();
        let table_acl_v = v.get("table_acl_v").and_then(|x| x.as_u64()).unwrap_or(1);
        if !is_public_json && table_acl_v < 2 && !is_superuser && allowed_tables.is_empty() {
            allowed_tables.insert("*".to_string());
            static WARNED_PRE_V2_ROLES: std::sync::OnceLock<std::sync::Mutex<HashSet<String>>> =
                std::sync::OnceLock::new();
            let should_warn = WARNED_PRE_V2_ROLES
                .get_or_init(|| std::sync::Mutex::new(HashSet::new()))
                .lock()
                .map(|mut set| set.insert(role_name.to_ascii_lowercase()))
                .unwrap_or(true);
            if should_warn {
                eprintln!(
                    "[SECURITY WARNING] Migrated pre-v2 persisted role '{role_name}' with empty allowed_tables to explicit wildcard '*'; run `REVOKE SELECT ON * FROM {role_name}` and explicit `GRANT SELECT ON <table> TO {role_name}` to restrict table access."
                );
            }
        }
        let legacy_broad_write = can_write
            && !is_superuser
            && ((!is_public_json && table_acl_v < 3)
                || v.get("legacy_broad_write").and_then(|x| x.as_bool()) == Some(true));
        let definition = Self {
            role_name,
            is_superuser,
            can_write,
            can_admin,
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
        };
        Ok((
            GrantedRole {
                definition,
                write_tables: tables("write_tables")?,
                write_exceptions: tables("write_exceptions")?,
                legacy_broad_write,
                suppress_cli_write_default: v
                    .get("suppress_cli_write_default")
                    .and_then(|x| x.as_bool())
                    .unwrap_or(false),
            },
            origin,
        ))
    }

    pub fn encode_bin(&self) -> Vec<u8> {
        self.encode_bin_with_origin(RoleOrigin::SqlManaged)
    }

    pub fn encode_bin_with_origin(&self, origin: RoleOrigin) -> Vec<u8> {
        self.to_storage_json_with_origin(origin)
            .to_canonical_string()
            .into_bytes()
    }

    /// Decode the full persisted record, including any per-table grants and exceptions.
    pub fn decode_bin(data: &[u8]) -> Result<GrantedRole> {
        Ok(Self::decode_bin_with_origin(data)?.0)
    }

    pub fn decode_bin_with_origin(data: &[u8]) -> Result<(GrantedRole, RoleOrigin)> {
        let s = std::str::from_utf8(data).map_err(|e| DbError::Codec(e.to_string()))?;
        Self::from_json_with_origin(&json::parse(s)?)
    }
}

/// Postgres-style Row-Level Security (RLS) policy binding a role to a mandatory row predicate
/// (e.g. `CREATE POLICY tenant_iso ON spans FOR tenant_a USING user_id = 'alice'`).
#[derive(Debug, Clone, PartialEq, Eq)]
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

/// PostgreSQL identifier continuation bytes (`ident_cont`): ASCII letters and
/// digits, `_`, `$` and every byte >= 0x80. A `$` right after one of these is
/// identifier text, so it starts neither a dollar quote nor a `$n` parameter.
fn is_pg_identifier_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'$' || b >= 0x80
}

/// Detect a PostgreSQL dollar-quote delimiter `$tag$` at byte offset `i`, returning its byte slice.
/// Tags follow PostgreSQL's `dolq_start`/`dolq_cont`, which include bytes >= 0x80.
fn match_dollar_quote_tag(bytes: &[u8], i: usize) -> Option<&[u8]> {
    if bytes.get(i) != Some(&b'$') {
        return None;
    }
    if i > 0 && is_pg_identifier_byte(bytes[i - 1]) {
        return None;
    }
    let mut j = i + 1;
    if j < bytes.len() && bytes[j] == b'$' {
        return Some(&bytes[i..=j]);
    }
    if j >= bytes.len()
        || !(bytes[j].is_ascii_alphabetic() || bytes[j] == b'_' || bytes[j] >= 0x80)
    {
        return None;
    }
    while j < bytes.len()
        && (bytes[j].is_ascii_alphanumeric() || bytes[j] == b'_' || bytes[j] >= 0x80)
    {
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
/// - Puts a space between a `-` and a negative numeric literal so they never form `--`.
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
        if bytes[i] == b'$'
            && i + 1 < bytes.len()
            && bytes[i + 1].is_ascii_digit()
            && (i == 0 || !is_pg_identifier_byte(bytes[i - 1]))
        {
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
            // A `-` before the placeholder must not merge with a negative literal into a `--`
            // line comment (`end_ns-$1` with `-1` binds as `end_ns- -1`). A literal never starts
            // with `*`, so no `/*` can form. Multi-Raft entries below level 3 keep the earlier
            // unspaced binding so mixed-version replicas run the same SQL text; direct statements,
            // standalone migrations, and level-3 entries insert the space.
            if out.ends_with('-')
                && safe_lit.starts_with('-')
                && crate::cluster::apply_level::apply_semantics_at_least(
                    crate::cluster::apply_level::LEVEL_PREPARED_NEGATIVE_PARAM,
                )
            {
                push_bounded_sql(&mut out, " ")?;
            }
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
    let canon_parent = fs::canonicalize(parent).map_err(|e| {
        if e.kind() == std::io::ErrorKind::InvalidFilename {
            DbError::InvalidArgument("file name is too long".into())
        } else {
            e.into()
        }
    })?;
    if !canon_parent.starts_with(&canon_allowed) {
        return Err(DbError::InvalidArgument(format!(
            "COPY path '{}' is outside allowed export directory '{}'",
            resolved.display(),
            canon_allowed.display()
        )));
    }
    if canon_parent != canon_allowed && !fs::metadata(&canon_parent)?.is_dir() {
        return Err(DbError::InvalidArgument(
            "the parent of this path is not a directory".into(),
        ));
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
        Err(e) if e.kind() == std::io::ErrorKind::InvalidFilename => {
            return Err(DbError::InvalidArgument("file name is too long".into()));
        }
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
        JsonValue::Float(f) => crate::codec::json::format_f64_shortest(*f),
        JsonValue::String(x) => x.clone(),
        other => other.to_canonical_string(),
    };
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

/// ClickHouse-compatible CSV cell encoding: emits `null_repr` (default `\N`) for `NULL`,
/// keeps numeric and boolean values unquoted, and double-quotes strings so `NULL` (`\N`)
/// and empty strings (`""`) stay distinguishable on round-trip.
pub fn escape_clickhouse_csv_cell(v: &JsonValue, null_repr: &str) -> String {
    match v {
        JsonValue::Null => null_repr.to_string(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format!("{f}"),
        JsonValue::String(x) => format!("\"{}\"", x.replace('"', "\"\"")),
        other => format!("\"{}\"", other.to_canonical_string().replace('"', "\"\"")),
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
    #[cfg(windows)]
    windows_open_reparse_point(&mut opts);
    let file = opts.open(path)?;
    #[cfg(windows)]
    reject_opened_symlink(&file)?;
    Ok(file)
}

pub(crate) fn open_copy_read_nofollow(path: &Path) -> Result<File> {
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
    #[cfg(windows)]
    windows_open_reparse_point(&mut opts);
    let file = opts.open(path)?;
    #[cfg(windows)]
    reject_opened_symlink(&file)?;
    Ok(file)
}

/// Windows counterpart of `O_NOFOLLOW` for `COPY`: `FILE_FLAG_OPEN_REPARSE_POINT` opens a
/// symlink at the path itself instead of its target, so `COPY` never reads or writes a file
/// outside the allowed directory through a symlink created after `validate_copy_path`.
#[cfg(windows)]
fn windows_open_reparse_point(opts: &mut fs::OpenOptions) {
    use std::os::windows::fs::OpenOptionsExt;
    opts.custom_flags(0x0020_0000);
}

/// Fail when the handle opened with `windows_open_reparse_point` is a symlink.
#[cfg(windows)]
fn reject_opened_symlink(file: &File) -> Result<()> {
    if file.metadata()?.file_type().is_symlink() {
        return Err(DbError::InvalidArgument(
            "COPY cannot follow symlinks".into(),
        ));
    }
    Ok(())
}

/// Target column kind used by `COPY ... FROM` to parse text cells strictly by column type
/// instead of guessing types from cell text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyColKind {
    Int,
    Float,
    Numeric,
    Bool,
    Text,
    Json,
}

impl CopyColKind {
    pub fn from_type_str(raw: &str) -> Self {
        let mut s = raw.trim();
        loop {
            if let Some(inner) = strip_copy_type_wrapper(s, "NULLABLE") {
                s = inner.trim();
            } else if let Some(inner) = strip_copy_type_wrapper(s, "LOWCARDINALITY") {
                s = inner.trim();
            } else {
                break;
            }
        }
        let up = s.to_ascii_uppercase();
        if up.ends_with("[]") {
            return Self::Json;
        }
        let base = up.split('(').next().unwrap_or(&up).trim();
        match base {
            "INT" | "INTEGER" | "INT2" | "INT4" | "INT8" | "INT16" | "INT32" | "INT64"
            | "INT128" | "SMALLINT" | "BIGINT" | "TINYINT" | "UINT8" | "UINT16" | "UINT32"
            | "UINT64" | "UINT128" => Self::Int,
            "FLOAT" | "DOUBLE" | "DOUBLE PRECISION" | "REAL" | "FLOAT4" | "FLOAT8"
            | "FLOAT32" | "FLOAT64" => Self::Float,
            "NUMERIC" | "DECIMAL" => Self::Numeric,
            "BOOL" | "BOOLEAN" => Self::Bool,
            "JSON" | "JSONB" | "DYNAMIC" | "ARRAY" | "MAP" | "TUPLE" | "OBJECT" | "VECTOR" => {
                Self::Json
            }
            _ => Self::Text,
        }
    }
}

fn strip_copy_type_wrapper<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let plen = prefix.len();
    if s.len() > plen + 1
        && s.is_char_boundary(plen)
        && s[..plen].eq_ignore_ascii_case(prefix)
        && s.as_bytes()[plen] == b'('
        && s.ends_with(')')
    {
        Some(&s[plen + 1..s.len() - 1])
    } else {
        None
    }
}

fn escape_copy_csv_str(s: &str) -> String {
    if s.is_empty()
        || s.contains(',')
        || s.contains('"')
        || s.contains('\n')
        || s.contains('\r')
    {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn format_copy_float(f: f64) -> String {
    if f.is_nan() {
        "NaN".into()
    } else if f == f64::INFINITY {
        "Infinity".into()
    } else if f == f64::NEG_INFINITY {
        "-Infinity".into()
    } else {
        format!("{f}")
    }
}

fn sanitize_jsonl_non_finite(v: &JsonValue) -> JsonValue {
    match v {
        JsonValue::Float(f) if !f.is_finite() => JsonValue::String(format_copy_float(*f)),
        JsonValue::Array(arr) => {
            JsonValue::Array(arr.iter().map(sanitize_jsonl_non_finite).collect())
        }
        JsonValue::Object(map) => JsonValue::Object(
            map.iter()
                .map(|(k, val)| (k.clone(), sanitize_jsonl_non_finite(val)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn escape_copy_csv_cell(v: &JsonValue) -> String {
    match v {
        JsonValue::Null => String::new(),
        JsonValue::Bool(b) => b.to_string(),
        JsonValue::Int(i) => i.to_string(),
        JsonValue::Float(f) => format_copy_float(*f),
        JsonValue::String(x) => escape_copy_csv_str(x),
        other => escape_copy_csv_str(&other.to_canonical_string()),
    }
}

fn escape_tsv_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out
}

fn unescape_tsv_str(s: &str, line_no: usize) -> Result<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('t') => out.push('\t'),
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('b') => out.push('\u{0008}'),
                Some('f') => out.push('\u{000C}'),
                Some('v') => out.push('\u{000B}'),
                Some(other) => out.push(other),
                None => {
                    return Err(DbError::InvalidArgument(format!(
                        "COPY TSV parse error at line {line_no}: trailing bare backslash"
                    )));
                }
            }
        } else {
            out.push(c);
        }
    }
    Ok(out)
}

struct CsvField {
    value: String,
    quoted: bool,
}

/// Parse an RFC 4180 CSV document into `(1-based start line, fields)` records, preserving
/// quoted empty strings vs unquoted NULLs and embedded newlines inside quoted fields.
fn parse_csv_records(text: &str) -> Result<Vec<(usize, Vec<CsvField>)>> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut chars = text.chars().peekable();
    let mut line_no = 1usize;
    let mut records = Vec::new();

    while chars.peek().is_some() {
        let rec_start_line = line_no;
        let mut fields = Vec::new();
        loop {
            let field_start_line = line_no;
            if chars.peek() == Some(&'"') {
                chars.next();
                let mut val = String::new();
                let mut closed = false;
                while let Some(c) = chars.next() {
                    if c == '"' {
                        if chars.peek() == Some(&'"') {
                            chars.next();
                            val.push('"');
                        } else {
                            closed = true;
                            break;
                        }
                    } else {
                        if c == '\n' {
                            line_no += 1;
                        }
                        val.push(c);
                    }
                }
                if !closed {
                    return Err(DbError::InvalidArgument(format!(
                        "COPY CSV parse error at line {field_start_line}: unterminated quoted field"
                    )));
                }
                fields.push(CsvField {
                    value: val,
                    quoted: true,
                });
                match chars.peek().copied() {
                    Some(',') => {
                        chars.next();
                        continue;
                    }
                    Some('\r') => {
                        chars.next();
                        if chars.peek() == Some(&'\n') {
                            chars.next();
                        }
                        line_no += 1;
                        break;
                    }
                    Some('\n') => {
                        chars.next();
                        line_no += 1;
                        break;
                    }
                    None => break,
                    Some(other) => {
                        return Err(DbError::InvalidArgument(format!(
                            "COPY CSV parse error at line {line_no}: unexpected character '{other}' after closing quote"
                        )));
                    }
                }
            } else {
                let mut val = String::new();
                let mut ended_with_comma = false;
                while let Some(c) = chars.next() {
                    match c {
                        ',' => {
                            ended_with_comma = true;
                            break;
                        }
                        '\r' => {
                            if chars.peek() == Some(&'\n') {
                                chars.next();
                            }
                            line_no += 1;
                            break;
                        }
                        '\n' => {
                            line_no += 1;
                            break;
                        }
                        '"' => {
                            return Err(DbError::InvalidArgument(format!(
                                "COPY CSV parse error at line {line_no}: unexpected quote inside unquoted field"
                            )));
                        }
                        other => val.push(other),
                    }
                }
                fields.push(CsvField {
                    value: val,
                    quoted: false,
                });
                if ended_with_comma {
                    continue;
                }
                break;
            }
        }
        records.push((rec_start_line, fields));
    }

    Ok(records)
}

fn parse_copy_cell_by_kind(
    col: &str,
    raw: &str,
    is_null: bool,
    kind: Option<CopyColKind>,
    line_no: usize,
) -> Result<JsonValue> {
    if is_null {
        return Ok(JsonValue::Null);
    }
    match kind {
        Some(CopyColKind::Text) | None => Ok(JsonValue::String(raw.to_string())),
        Some(CopyColKind::Int) => {
            let t = raw.trim();
            t.parse::<i64>().map(JsonValue::Int).map_err(|_| {
                DbError::InvalidArgument(format!(
                    "COPY parse error at line {line_no} column '{col}': invalid integer '{raw}'"
                ))
            })
        }
        Some(CopyColKind::Float) => {
            let t = raw.trim();
            match t.to_ascii_lowercase().as_str() {
                "nan" => Ok(JsonValue::Float(f64::NAN)),
                "inf" | "+inf" | "infinity" | "+infinity" => Ok(JsonValue::Float(f64::INFINITY)),
                "-inf" | "-infinity" => Ok(JsonValue::Float(f64::NEG_INFINITY)),
                _ => t.parse::<f64>().map(JsonValue::Float).map_err(|_| {
                    DbError::InvalidArgument(format!(
                        "COPY parse error at line {line_no} column '{col}': invalid float '{raw}'"
                    ))
                }),
            }
        }
        Some(CopyColKind::Numeric) => {
            let t = raw.trim();
            let lower = t.to_ascii_lowercase();
            if lower == "nan" {
                return Ok(JsonValue::String("NaN".into()));
            }
            if matches!(lower.as_str(), "inf" | "+inf" | "infinity" | "+infinity") {
                return Ok(JsonValue::String("Infinity".into()));
            }
            if matches!(lower.as_str(), "-inf" | "-infinity") {
                return Ok(JsonValue::String("-Infinity".into()));
            }
            let body = t.strip_prefix(['+', '-']).unwrap_or(t);
            let (mantissa, exp_ok) = match body.split_once(['e', 'E']) {
                Some((m, e)) => {
                    let e_body = e.strip_prefix(['+', '-']).unwrap_or(e);
                    (m, !e_body.is_empty() && e_body.bytes().all(|b| b.is_ascii_digit()))
                }
                None => (body, true),
            };
            let mant_ok = match mantissa.split_once('.') {
                Some((int_p, frac_p)) => {
                    (!int_p.is_empty() || !frac_p.is_empty())
                        && int_p.bytes().all(|b| b.is_ascii_digit())
                        && frac_p.bytes().all(|b| b.is_ascii_digit())
                }
                None => !mantissa.is_empty() && mantissa.bytes().all(|b| b.is_ascii_digit()),
            };
            if !(exp_ok && mant_ok) {
                return Err(DbError::InvalidArgument(format!(
                    "COPY parse error at line {line_no} column '{col}': invalid numeric '{raw}'"
                )));
            }
            if !t.contains(['.', 'e', 'E'])
                && let Ok(i) = t.parse::<i64>()
            {
                return Ok(JsonValue::Int(i));
            }
            Ok(JsonValue::String(t.to_string()))
        }
        Some(CopyColKind::Bool) => match raw.trim().to_ascii_lowercase().as_str() {
            "true" | "t" | "1" | "yes" | "y" | "on" => Ok(JsonValue::Bool(true)),
            "false" | "f" | "0" | "no" | "n" | "off" => Ok(JsonValue::Bool(false)),
            _ => Err(DbError::InvalidArgument(format!(
                "COPY parse error at line {line_no} column '{col}': invalid boolean '{raw}'"
            ))),
        },
        Some(CopyColKind::Json) => json::parse(raw).map_err(|e| {
            DbError::InvalidArgument(format!(
                "COPY parse error at line {line_no} column '{col}': invalid JSON: {e}"
            ))
        }),
    }
}

/// Write query rows to CSV, TSV, or JSONL file (`COPY ... TO`), strictly confined inside `allowed_dir` with `O_NOFOLLOW`.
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
                    m.insert(c.clone(), sanitize_jsonl_non_finite(v));
                }
                writeln!(f, "{}", JsonValue::Object(m).to_canonical_string())?;
            }
        }
        "TSV" | "TABSEPARATED" | "TABSEPARATEDWITHNAMES" => {
            writeln!(
                f,
                "{}",
                columns
                    .iter()
                    .map(|c| escape_tsv_str(c))
                    .collect::<Vec<_>>()
                    .join("\t")
            )?;
            for r in rows {
                let line: Vec<String> = r
                    .iter()
                    .map(|v| match v {
                        JsonValue::Null => "\\N".into(),
                        JsonValue::String(s) => escape_tsv_str(s),
                        JsonValue::Int(i) => i.to_string(),
                        JsonValue::Float(fl) => format_copy_float(*fl),
                        JsonValue::Bool(b) => b.to_string(),
                        other => escape_tsv_str(&other.to_canonical_string()),
                    })
                    .collect();
                writeln!(f, "{}", line.join("\t"))?;
            }
        }
        _ => {
            // CSV with header; empty strings are quoted ("") so unquoted empty fields unambiguously represent NULL.
            writeln!(
                f,
                "{}",
                columns
                    .iter()
                    .map(|c| escape_copy_csv_str(c))
                    .collect::<Vec<_>>()
                    .join(",")
            )?;
            for r in rows {
                let line: Vec<String> = r.iter().map(escape_copy_csv_cell).collect();
                writeln!(f, "{}", line.join(","))?;
            }
        }
    }
    f.sync_data()?;
    Ok(rows.len())
}

/// Read rows from a CSV, TSV, or JSONL file (`COPY ... FROM`), strictly confined inside `allowed_dir`.
pub fn read_copy_file(
    path: impl AsRef<Path>,
    allowed_dir: &Path,
    format: &str,
) -> Result<Vec<BTreeMap<String, JsonValue>>> {
    read_copy_file_with_schema(path, allowed_dir, format, &[])
}

/// Legacy `COPY ... FROM` reader preserved for Multi-Raft entries stamped below
/// `LEVEL_COPY_SCHEMA_TYPED` and migration replays: skips blank lines and infers scalar types
/// from CSV cell text without schema lookups.
pub fn read_copy_file_legacy(
    path: impl AsRef<Path>,
    allowed_dir: &Path,
    format: &str,
) -> Result<Vec<BTreeMap<String, JsonValue>>> {
    read_copy_file_legacy_cancellable(path, allowed_dir, format, || Ok(()))
}

/// Read rows from a CSV or JSONL file (`COPY ... FROM`) with periodic cooperative cancellation
/// checks so long imports abort promptly on query timeout or server shutdown.
pub fn read_copy_file_cancellable(
    path: impl AsRef<Path>,
    allowed_dir: &Path,
    format: &str,
    check_cancel: impl FnMut() -> Result<()>,
) -> Result<Vec<BTreeMap<String, JsonValue>>> {
    read_copy_file_legacy_cancellable(path, allowed_dir, format, check_cancel)
}

pub fn read_copy_file_legacy_cancellable(
    path: impl AsRef<Path>,
    allowed_dir: &Path,
    format: &str,
    mut check_cancel: impl FnMut() -> Result<()>,
) -> Result<Vec<BTreeMap<String, JsonValue>>> {
    check_cancel()?;
    let safe_path = validate_copy_path(path.as_ref(), allowed_dir)?;
    let mut text = String::new();
    std::io::Read::read_to_string(&mut open_copy_read_nofollow(&safe_path)?, &mut text)?;
    check_cancel()?;
    let mut out = Vec::new();
    match format.to_ascii_uppercase().as_str() {
        "JSONL" | "NDJSON" | "JSONEACHROW" => {
            for (idx, line) in text.lines().enumerate() {
                if idx & 63 == 0 {
                    check_cancel()?;
                }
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
            for (idx, line) in lines.enumerate() {
                if idx & 63 == 0 {
                    check_cancel()?;
                }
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

/// Schema-aware `COPY ... FROM` reader: parses CSV, TSV, and JSONL according to target column
/// types, preserves empty strings vs NULL and multiline CSV values, and rejects malformed input
/// with the failing 1-based line number.
pub fn read_copy_file_with_schema(
    path: impl AsRef<Path>,
    allowed_dir: &Path,
    format: &str,
    schema: &[(String, CopyColKind)],
) -> Result<Vec<BTreeMap<String, JsonValue>>> {
    let safe_path = validate_copy_path(path.as_ref(), allowed_dir)?;
    let mut text = String::new();
    std::io::Read::read_to_string(&mut open_copy_read_nofollow(&safe_path)?, &mut text)?;
    let schema_map: HashMap<String, (&str, CopyColKind)> = schema
        .iter()
        .map(|(name, kind)| (name.to_ascii_lowercase(), (name.as_str(), *kind)))
        .collect();
    let mut out = Vec::new();
    match format.to_ascii_uppercase().as_str() {
        "JSONL" | "NDJSON" | "JSONEACHROW" => {
            for (idx, line) in text.lines().enumerate() {
                let line_no = idx + 1;
                let l = line.trim();
                if l.is_empty() {
                    continue;
                }
                let parsed = json::parse(l).map_err(|e| {
                    DbError::InvalidArgument(format!(
                        "COPY JSONL parse error at line {line_no}: {e}"
                    ))
                })?;
                match parsed {
                    JsonValue::Object(m) => {
                        if schema_map.is_empty() {
                            out.push(m);
                        } else {
                            let mut norm = BTreeMap::new();
                            for (k, v) in m {
                                let low = k.to_ascii_lowercase();
                                if let Some(&(canon, kind)) = schema_map.get(&low) {
                                    let coerced = match (kind, v) {
                                        (CopyColKind::Float, JsonValue::String(ref s)) => {
                                            parse_copy_cell_by_kind(
                                                canon,
                                                s,
                                                false,
                                                Some(CopyColKind::Float),
                                                line_no,
                                            )?
                                        }
                                        (_, other) => other,
                                    };
                                    norm.insert(canon.to_string(), coerced);
                                } else {
                                    norm.insert(k, v);
                                }
                            }
                            out.push(norm);
                        }
                    }
                    _ => {
                        return Err(DbError::InvalidArgument(format!(
                            "COPY JSONL parse error at line {line_no}: expected JSON object"
                        )));
                    }
                }
            }
        }
        "TSV" | "TABSEPARATED" | "TABSEPARATEDWITHNAMES" => {
            let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
            let mut lines = text.lines().enumerate();
            let Some((_, header_line)) = lines.next() else {
                return Ok(out);
            };
            let header_line = header_line.strip_suffix('\r').unwrap_or(header_line);
            let mut headers = Vec::new();
            for raw_h in header_line.split('\t') {
                let h = unescape_tsv_str(raw_h, 1)?;
                let low = h.trim().to_ascii_lowercase();
                if let Some(&(canon, kind)) = schema_map.get(&low) {
                    headers.push((canon.to_string(), Some(kind)));
                } else {
                    headers.push((h.trim().to_string(), None));
                }
            }
            for (idx, raw_line) in lines {
                let line_no = idx + 1;
                let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
                let raw_fields: Vec<&str> = line.split('\t').collect();
                if raw_fields.len() != headers.len() {
                    return Err(DbError::InvalidArgument(format!(
                        "COPY TSV parse error at line {line_no}: expected {} fields, got {}",
                        headers.len(),
                        raw_fields.len()
                    )));
                }
                let mut m = BTreeMap::new();
                for ((col_name, kind), raw_field) in headers.iter().zip(raw_fields.iter()) {
                    let val = if *raw_field == "\\N" {
                        JsonValue::Null
                    } else {
                        let unescaped = unescape_tsv_str(raw_field, line_no)?;
                        parse_copy_cell_by_kind(col_name, &unescaped, false, *kind, line_no)?
                    };
                    m.insert(col_name.clone(), val);
                }
                out.push(m);
            }
        }
        _ => {
            let records = parse_csv_records(&text)?;
            let mut rec_iter = records.into_iter();
            let Some((_, header_fields)) = rec_iter.next() else {
                return Ok(out);
            };
            let headers: Vec<(String, Option<CopyColKind>)> = header_fields
                .into_iter()
                .map(|f| {
                    let trimmed = f.value.trim();
                    let low = trimmed.to_ascii_lowercase();
                    if let Some(&(canon, kind)) = schema_map.get(&low) {
                        (canon.to_string(), Some(kind))
                    } else {
                        (trimmed.to_string(), None)
                    }
                })
                .collect();
            for (line_no, fields) in rec_iter {
                if fields.len() != headers.len() {
                    return Err(DbError::InvalidArgument(format!(
                        "COPY CSV parse error at line {line_no}: expected {} fields, got {}",
                        headers.len(),
                        fields.len()
                    )));
                }
                let mut m = BTreeMap::new();
                for ((col_name, kind), field) in headers.iter().zip(fields.iter()) {
                    let is_null = !field.quoted && field.value.is_empty();
                    let val =
                        parse_copy_cell_by_kind(col_name, &field.value, is_null, *kind, line_no)?;
                    m.insert(col_name.clone(), val);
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
        // Verify the lexer actually parses the bound SQL as ONE harmless string literal (zero SQL injection!)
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

    #[test]
    fn prepared_bind_follows_postgres_identifier_and_dollar_tag_bytes() {
        // `a$$` and `€$$` are identifier text in PostgreSQL, so `$1` after them
        // is a real parameter, not part of a dollar-quoted literal.
        for prefix in ["a$$", "€$$", "_$$"] {
            let bound = bind_prepared_params(
                &format!("SELECT {prefix} AS x, $1 AS y"),
                &["7".into()],
            )
            .unwrap();
            assert_eq!(bound, format!("SELECT {prefix} AS x, 7 AS y"), "{prefix}");
        }
        // A real dollar-quoted literal (including a non-ASCII tag) keeps `$1` as text.
        for tag in ["$$", "$q$", "$é$"] {
            let template = format!("SELECT {tag}keep $1{tag} AS x, $1 AS y");
            let bound = bind_prepared_params(&template, &["7".into()]).unwrap();
            assert_eq!(bound, format!("SELECT {tag}keep $1{tag} AS x, 7 AS y"), "{tag}");
        }
        // `x$1` is one identifier in PostgreSQL and in the engine lexer.
        let bound = bind_prepared_params("SELECT x$1, $1", &["7".into()]).unwrap();
        assert_eq!(bound, "SELECT x$1, 7");
    }

    /// `PREPARE... end_ns-$1... AND user_id = $2` executed with a negative number must
    /// not turn `-$1` into a `--` comment that hides the tenant filter after it.
    #[test]
    fn prepared_bind_keeps_minus_and_negative_param_apart() {
        let template = "SELECT name FROM spans WHERE end_ns-$1 >= start_ns AND user_id = $2";
        for neg in ["-1", "-1.5", " -1 "] {
            let bound = bind_prepared_params(template, &[neg.into(), "acme".into()]).unwrap();
            assert!(!bound.contains("--"), "{neg:?} formed a comment: {bound}");
            assert!(bound.ends_with("AND user_id = 'acme'"), "{neg:?}: {bound}");
        }
        assert_eq!(
            bind_prepared_params("SELECT 1-$1", &["-5".into()]).unwrap(),
            "SELECT 1- -5"
        );
        assert_eq!(
            bind_prepared_params("SELECT 1-$1, 1 - $1", &["5".into()]).unwrap(),
            "SELECT 1-5, 1 - 5"
        );

        let dir = std::env::temp_dir().join(format!(
            "trajectdb_tra399_prepared_{}",
            crate::SpanId::new_random().to_hex()
        ));
        let db = crate::TrajectDb::open(crate::DbConfig::new(&dir)).unwrap();
        let span = |user: &str| crate::model::span::Span {
            trace_id: crate::TraceId::new_random(),
            span_id: crate::SpanId::new_random(),
            name: format!("{user}_span"),
            user_id: user.into(),
            start_ns: 1_000,
            end_ns: 1_000,
            ..Default::default()
        };
        db.ingest_spans(vec![span("acme"), span("other")]).unwrap();
        db.prepare_statement("tra399_q", template).unwrap();
        for neg in ["-1", "-1.5"] {
            let rows = db
                .execute_prepared("tra399_q", &[neg.into(), "acme".into()])
                .unwrap()
                .rows;
            assert_eq!(rows, vec![vec![JsonValue::String("acme_span".into())]], "{neg}");
            // A newline payload in the tenant parameter stays inside its string literal.
            let injected = db
                .execute_prepared("tra399_q", &[neg.into(), "nobody\n0 OR 1=1 --".into()])
                .unwrap()
                .rows;
            assert!(injected.is_empty(), "{neg}: payload escaped its literal: {injected:?}");
        }
        drop(db);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn prepared_bind_negative_param_follows_apply_level_3() {
        use crate::cluster::apply_level::{ApplyLevelScope, LEVEL_PREPARED_NEGATIVE_PARAM};
        use crate::engine::ReplicatedApplyGuard;

        assert_eq!(LEVEL_PREPARED_NEGATIVE_PARAM, 3);

        // Standalone migrations enter ReplicatedApplyGuard without an ApplyLevelScope and
        // must separate `-` from a negative numeric parameter immediately.
        {
            let _rep = ReplicatedApplyGuard::enter(0);
            assert_eq!(
                bind_prepared_params("SELECT 1-$1", &["-5".into()]).unwrap(),
                "SELECT 1- -5",
                "ReplicatedApplyGuard without ApplyLevelScope must insert space"
            );
            {
                let _l1 = ApplyLevelScope::enter(1);
                assert_eq!(
                    bind_prepared_params("SELECT 1-$1", &["-5".into()]).unwrap(),
                    "SELECT 1--5",
                    "apply level 1 under ReplicatedApplyGuard must preserve unspaced binding"
                );
            }
            {
                let _l2 = ApplyLevelScope::enter(2);
                assert_eq!(
                    bind_prepared_params("SELECT 1-$1", &["-5".into()]).unwrap(),
                    "SELECT 1--5",
                    "apply level 2 under ReplicatedApplyGuard must preserve unspaced binding"
                );
            }
            {
                let _l3 = ApplyLevelScope::enter(LEVEL_PREPARED_NEGATIVE_PARAM);
                assert_eq!(
                    bind_prepared_params("SELECT 1-$1", &["-5".into()]).unwrap(),
                    "SELECT 1- -5",
                    "apply level 3 under ReplicatedApplyGuard must insert space"
                );
            }
        }

        // Leader pre-checks enter ApplyLevelScope without ReplicatedApplyGuard.
        {
            let _l2 = ApplyLevelScope::enter(2);
            assert_eq!(
                bind_prepared_params("SELECT 1-$1", &["-5".into()]).unwrap(),
                "SELECT 1--5",
                "ApplyLevelScope(2) alone must preserve unspaced binding"
            );
        }
        {
            let _l3 = ApplyLevelScope::enter(LEVEL_PREPARED_NEGATIVE_PARAM);
            assert_eq!(
                bind_prepared_params("SELECT 1-$1", &["-5".into()]).unwrap(),
                "SELECT 1- -5",
                "ApplyLevelScope(3) alone must insert space"
            );
        }
    }

    #[test]
    fn validate_copy_path_rejects_overlong_filename_as_invalid_argument() {
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_validate_copy_path_len_{}",
            crate::SpanId::new_random().to_hex()
        ));
        let allowed_dir = dir.join("exports");
        std::fs::create_dir_all(&allowed_dir).unwrap();

        let overlong = "a".repeat(300);
        let err = validate_copy_path(Path::new(&overlong), &allowed_dir)
            .expect_err("300-char filename must be rejected");
        match err {
            DbError::InvalidArgument(msg) => assert_eq!(msg, "file name is too long"),
            other => panic!("expected InvalidArgument for overlong filename, got {other:?}"),
        }

        let max_valid = "a".repeat(255);
        let accepted = validate_copy_path(Path::new(&max_valid), &allowed_dir)
            .expect("255-char filename must be accepted");
        assert_eq!(
            accepted.file_name().and_then(|n| n.to_str()),
            Some(max_valid.as_str())
        );
        assert!(accepted.starts_with(std::fs::canonicalize(&allowed_dir).unwrap()));

        // Other I/O errors must stay DbError::Io rather than being reclassified.
        let blocker = dir.join("not_a_dir");
        std::fs::write(&blocker, b"file").unwrap();
        let io_err = validate_copy_path(Path::new("out.csv"), &blocker)
            .expect_err("regular file allowed_dir must fail with I/O error");
        assert!(
            matches!(io_err, DbError::Io(_)),
            "expected DbError::Io for non-directory allowed_dir, got {io_err:?}"
        );

        let file_parent = allowed_dir.join("regular_parent");
        std::fs::write(&file_parent, b"file").unwrap();
        let notdir_err = validate_copy_path(Path::new("regular_parent/child"), &allowed_dir)
            .expect_err("regular file parent must be rejected");
        match notdir_err {
            DbError::InvalidArgument(msg) => {
                assert_eq!(msg, "the parent of this path is not a directory");
            }
            other => panic!("expected InvalidArgument for non-directory parent, got {other:?}"),
        }

        let _ = std::fs::remove_dir_all(&dir);
    }
}
