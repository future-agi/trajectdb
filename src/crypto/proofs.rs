//! Verifiable Cryptographic Inclusion Proofs (`PROVE TRACE`) and Signed Cluster-Wide
//! GDPR Crypto-Erasure Receipts (`PROVE ERASURE`) with Offline Verification (`VERIFY PROOF`).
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
use crate::crypto::mlkem768::sha3_256;
use crate::error::{DbError, Result};

/// Canonical schema version for [`TraceInclusionProof`].
pub const INCLUSION_PROOF_VERSION: &str = "tdb-merkle-inclusion-v1";
/// Canonical schema version for [`CryptoErasureProof`].
pub const ERASURE_PROOF_VERSION: &str = "tdb-crypto-erasure-v1";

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

        Ok(Self {
            entries: entries.to_vec(),
            layers,
        })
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
        };
        proof.attestation_mac = compute_inclusion_attestation_mac(&proof, attestation_key);
        Ok(proof)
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

/// Compute the quantum-resistant hybrid (`SHA3-256` + `BLAKE3-256`) attestation MAC over a [`TraceInclusionProof`].
pub fn compute_inclusion_attestation_mac(
    proof: &TraceInclusionProof,
    attestation_key: &[u8; 32],
) -> [u8; 32] {
    let stmt = serialize_inclusion_statement(proof);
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
    if !verify_inclusion_proof_merkle_only(proof, expected_root)? {
        return Ok(false);
    }
    let expected_mac = compute_inclusion_attestation_mac(proof, verify_key);
    Ok(ct_eq_32(&expected_mac, &proof.attestation_mac))
}

impl TraceInclusionProof {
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

/// Cryptographically bound, tamper-evident GDPR/HIPAA crypto-erasure destruction receipt
/// (`PROVE ERASURE` / `VERIFY PROOF`).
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
pub fn compute_erasure_receipt_tag(
    proof: &CryptoErasureProof,
    receipt_signing_key: &[u8; 32],
) -> [u8; 32] {
    let stmt = serialize_erasure_statement(proof);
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
    /// Construct and cryptographically sign a cluster-wide GDPR crypto-erasure receipt.
    pub fn issue(params: CryptoErasureParams, receipt_signing_key: &[u8; 32]) -> Result<Self> {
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

        let mut proof = Self {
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
        };
        proof.pq_or_hmac_receipt_tag = compute_erasure_receipt_tag(&proof, receipt_signing_key);
        Ok(proof)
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
