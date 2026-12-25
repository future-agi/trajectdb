//! Authenticated encryption (AEAD) and KMS envelope key ring.
//!
//! - Agile Multi-Cipher Format (`TAE3`):
//!   Wire format:
//!   `[magic: b"TAE3" (4B)][cipher_id: u8][kdf_id: u8][flags: u16 LE][kid: u32 LE][nonce_len: u8][nonce: 12B|24B][body]`
//!   Supports 6 cryptographic suites with full header authentication (zero cipher/KDF downgrade):
//!   1. `Aes256Gcm` — KeyRing writes TAE2 with HKDF-SHA256. The explicit TAE3
//!      suite writer uses HKDF-SHA512 for suite 1. Neither selects a validated mode.
//!   2. `XChaCha20Poly1305` — RFC 8439 + draft-irtf-cfrg-xchacha (192-bit nonce, constant-time ARX)
//!   3. `CascadeAes256GcmXChaCha20` — Dual-family defense-in-depth cascade (inner XChaCha20-Poly1305
//!      with BLAKE3-KDF + outer AES-256-GCM with HKDF-SHA512)
//!   4. `SivXChaCha20Blake3` — Nonce-Misuse-Resistant 192-bit Synthetic-IV AEAD (BLAKE3-SIV + XChaCha20-Poly1305)
//!   5. `AppleDataProtectionHybrid` — Per-block ephemeral 256-bit File DEK wrapped via HKDF-SHA512 +
//!      AES-256-GCM and payload sealed via XChaCha20-Poly1305 (192-bit nonce)
//!   6. `PqHybridMlKem768XChaCha20` — Post-Quantum Hybrid KEM + AEAD: per-envelope NIST FIPS 203
//!      `ML-KEM-768` + RFC 7748 `X25519` hybrid encapsulation combined via BLAKE3 + `XChaCha20-Poly1305`
//!      (KeyRing TDE mode derives the hybrid keypair deterministically from the 256-bit KMS master key;
//!      `PqHybridPublicKey` / `encrypt_aead_pq_hybrid_with_public_key` supports independent public-key-only
//!      encryption with a separately held decapsulation key)
//! - Default wire format (`TAE2`): **NIST SP 800-38D AES-256-GCM** (`aes-gcm` crate) with
//!   **HKDF-SHA256** per-domain DEK derivation, OS CSPRNG 96-bit nonces (`getrandom`),
//!   and explicit 32-bit Key IDs (`kid`) enabling zero-downtime live KMS key rotation!
//!   Wire format: `[magic: b"TAE2"][kid: 4B LE][nonce: 12B][ciphertext + 16B GCM tag]`.
//! - Legacy compatibility (`TAE1`): transparently verifies and decrypts legacy BLAKE3-AEAD envelopes.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::{Sha256, Sha512};

use crate::crypto::blake3::Blake3Hasher;
use crate::crypto::mlkem768::{
    MLKEM768_CT_LEN, MLKEM768_EK_LEN, MlKem768Ciphertext, MlKem768EncapsulationKey,
    MlKem768KeyPair, Shake256Xof,
};
use crate::crypto::x25519::{X25519_KEY_LEN, X25519PublicKey, X25519SecretKey};
use crate::crypto::xchacha20::{xchacha20_poly1305_decrypt, xchacha20_poly1305_encrypt};
use crate::error::{DbError, Result};

const AEAD_MAGIC_V1: &[u8; 4] = b"TAE1";
const AEAD_MAGIC_V2: &[u8; 4] = b"TAE2";
const AEAD_MAGIC_V3: &[u8; 4] = b"TAE3";
const TAE2_HEADER_LEN: usize = 4 + 4 + 12; // magic + kid + 96-bit nonce
const TAE2_MIN_LEN: usize = TAE2_HEADER_LEN + 16; // + 128-bit GCM auth tag
const TAE3_PREFIX_LEN: usize = 4 + 1 + 1 + 2 + 4 + 1; // magic(4) + cipher_id(1) + kdf_id(1) + flags(2) + kid(4) + nonce_len(1) = 13B
const SIV_SALT_LEN: usize = 16;
const APPLE_WRAPPED_DEK_LEN: usize = 32 + 16; // 256-bit ephemeral DEK + 128-bit GCM tag
const PQ_HYBRID_KEM_HEADER_LEN: usize = MLKEM768_CT_LEN + X25519_KEY_LEN; // 1088 + 32 = 1120B

/// Maximum AEAD envelope overhead across all `TAE2` and `TAE3` suites (including Suite 6
/// `PqHybridMlKem768XChaCha20` at `13 + 24 + 1088 + 32 + 16 = 1,173` bytes).
pub const TAE_MAX_ENVELOPE_OVERHEAD: usize = 2048;

/// Multi-cipher cryptographic suite for `TAE3` (and default `TAE2`) AEAD envelopes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CipherSuite {
    /// AES-256-GCM. KeyRing writes use TAE2 with HKDF-SHA256.
    /// The explicit TAE3 suite writer uses HKDF-SHA512.
    #[default]
    Aes256Gcm,
    /// RFC 8439 + draft-irtf-cfrg-xchacha XChaCha20-Poly1305 (192-bit nonce, constant-time ARX).
    XChaCha20Poly1305,
    /// Dual-Family Defense-in-Depth Cascade: Inner XChaCha20-Poly1305 (BLAKE3-KDF) + Outer AES-256-GCM (HKDF-SHA512).
    /// Survives complete cryptanalytic break of EITHER AES/SHA-2 OR ChaCha20/BLAKE3!
    CascadeAes256GcmXChaCha20,
    /// Nonce-Misuse-Resistant Synthetic-IV AEAD (BLAKE3-Keyed 192-bit SIV + XChaCha20-Poly1305).
    /// Immune to catastrophic VM snapshot rollback / CSPRNG nonce reuse!
    SivXChaCha20Blake3,
    /// Apple Data Protection / FileVault-inspired Hybrid Class-Key Envelope:
    /// Per-block ephemeral 256-bit File DEK wrapped via HKDF-SHA512 + Dual-Layer AES-256-GCM + XChaCha20-Poly1305!
    AppleDataProtectionHybrid,
    /// Post-Quantum Hybrid KEM + AEAD (`TAE3` Suite 6):
    /// Per-envelope NIST FIPS 203 `ML-KEM-768` + RFC 7748 `X25519` hybrid encapsulation combined
    /// via domain-separated BLAKE3/SHAKE256 + 192-bit-nonce `XChaCha20-Poly1305`.
    PqHybridMlKem768XChaCha20,
}

impl CipherSuite {
    /// Parse a cipher suite from a canonical name or common alias (case-insensitive).
    pub fn parse(s: &str) -> Result<Self> {
        match s.trim().to_ascii_uppercase().as_str() {
            "AES256_GCM" | "AES-256-GCM" | "AES256GCM" => Ok(Self::Aes256Gcm),
            "FIPS" => Err(DbError::InvalidArgument(
                "unsupported cipher suite 'FIPS': this build has no FIPS-validated mode".into(),
            )),
            "XCHACHA20_POLY1305" | "XCHACHA20-POLY1305" | "XCHACHA20" => {
                Ok(Self::XChaCha20Poly1305)
            }
            "CASCADE"
            | "CASCADE_AES_XCHACHA"
            | "CASCADE_AES256GCM_XCHACHA20"
            | "HYBRID_CASCADE" => Ok(Self::CascadeAes256GcmXChaCha20),
            "SIV" | "SIV_XCHACHA20_BLAKE3" | "NMR" => Ok(Self::SivXChaCha20Blake3),
            "APPLE_HYBRID"
            | "APPLE_DATA_PROTECTION"
            | "APPLE_DATA_PROTECTION_HYBRID"
            | "SECURE_ENCLAVE_HYBRID" => Ok(Self::AppleDataProtectionHybrid),
            "PQ_HYBRID_MLKEM768_XCHACHA20"
            | "PQ_HYBRID"
            | "ML_KEM_768"
            | "ML-KEM-768"
            | "MLKEM768"
            | "POST_QUANTUM"
            | "PQ"
            | "HYBRID_PQ" => Ok(Self::PqHybridMlKem768XChaCha20),
            other => Err(DbError::InvalidArgument(format!(
                "unsupported cipher suite '{other}' (expected AES256_GCM, XCHACHA20_POLY1305, CASCADE_AES_XCHACHA, SIV_XCHACHA20_BLAKE3, APPLE_DATA_PROTECTION, or PQ_HYBRID_MLKEM768_XCHACHA20)"
            ))),
        }
    }

    /// Canonical string name (round-trips through `CipherSuite::parse`).
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Aes256Gcm => "AES256_GCM",
            Self::XChaCha20Poly1305 => "XCHACHA20_POLY1305",
            Self::CascadeAes256GcmXChaCha20 => "CASCADE_AES_XCHACHA",
            Self::SivXChaCha20Blake3 => "SIV_XCHACHA20_BLAKE3",
            Self::AppleDataProtectionHybrid => "APPLE_DATA_PROTECTION",
            Self::PqHybridMlKem768XChaCha20 => "PQ_HYBRID_MLKEM768_XCHACHA20",
        }
    }

    /// Stable 1-byte wire identifier stored in the `TAE3` header (`1..=6`).
    pub fn cipher_id(&self) -> u8 {
        match self {
            Self::Aes256Gcm => 1,
            Self::XChaCha20Poly1305 => 2,
            Self::CascadeAes256GcmXChaCha20 => 3,
            Self::SivXChaCha20Blake3 => 4,
            Self::AppleDataProtectionHybrid => 5,
            Self::PqHybridMlKem768XChaCha20 => 6,
        }
    }

    /// Decode a `TAE3` 1-byte `cipher_id` into a `CipherSuite`.
    pub fn from_cipher_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::Aes256Gcm),
            2 => Some(Self::XChaCha20Poly1305),
            3 => Some(Self::CascadeAes256GcmXChaCha20),
            4 => Some(Self::SivXChaCha20Blake3),
            5 => Some(Self::AppleDataProtectionHybrid),
            6 => Some(Self::PqHybridMlKem768XChaCha20),
            _ => None,
        }
    }

    /// Nonce length in bytes stored in the `TAE3` header (`12` or `24`).
    pub fn nonce_len(&self) -> usize {
        match self {
            Self::Aes256Gcm => 12,
            Self::XChaCha20Poly1305
            | Self::CascadeAes256GcmXChaCha20
            | Self::SivXChaCha20Blake3
            | Self::AppleDataProtectionHybrid
            | Self::PqHybridMlKem768XChaCha20 => 24,
        }
    }

    /// Default KDF suite bound into the `TAE3` header for this cipher suite.
    pub fn default_kdf(&self) -> KdfSuite {
        match self {
            Self::Aes256Gcm => KdfSuite::HkdfSha512,
            Self::XChaCha20Poly1305 | Self::SivXChaCha20Blake3 => KdfSuite::Blake3Kdf,
            Self::CascadeAes256GcmXChaCha20 | Self::AppleDataProtectionHybrid => {
                KdfSuite::HybridHkdfSha512Blake3
            }
            Self::PqHybridMlKem768XChaCha20 => KdfSuite::PqHybridShake256Blake3,
        }
    }

    fn min_body_len(&self) -> usize {
        match self {
            Self::Aes256Gcm | Self::XChaCha20Poly1305 => 16,
            Self::CascadeAes256GcmXChaCha20 => 32,
            Self::SivXChaCha20Blake3 => SIV_SALT_LEN + 16,
            Self::AppleDataProtectionHybrid => APPLE_WRAPPED_DEK_LEN + 16,
            Self::PqHybridMlKem768XChaCha20 => PQ_HYBRID_KEM_HEADER_LEN + 16,
        }
    }
}

/// Key Derivation Function suite recorded in `TAE3` headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum KdfSuite {
    /// RFC 5869 HKDF-SHA256 (`TAE2` legacy default).
    HkdfSha256,
    /// CNSA 2.0 / NIST SP 800-56C RFC 5869 HKDF-SHA512.
    #[default]
    HkdfSha512,
    /// Domain-separated BLAKE3-256 KDF.
    Blake3Kdf,
    /// Dual-family hybrid KDF combining HKDF-SHA512 and BLAKE3-KDF.
    HybridHkdfSha512Blake3,
    /// Post-quantum hybrid KEM combiner (`SHAKE256` key derivation + `BLAKE3` transcript combiner).
    PqHybridShake256Blake3,
}

impl KdfSuite {
    pub fn kdf_id(&self) -> u8 {
        match self {
            Self::HkdfSha256 => 1,
            Self::HkdfSha512 => 2,
            Self::Blake3Kdf => 3,
            Self::HybridHkdfSha512Blake3 => 4,
            Self::PqHybridShake256Blake3 => 5,
        }
    }

    pub fn from_kdf_id(id: u8) -> Option<Self> {
        match id {
            1 => Some(Self::HkdfSha256),
            2 => Some(Self::HkdfSha512),
            3 => Some(Self::Blake3Kdf),
            4 => Some(Self::HybridHkdfSha512Blake3),
            5 => Some(Self::PqHybridShake256Blake3),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::HkdfSha256 => "HKDF_SHA256",
            Self::HkdfSha512 => "HKDF_SHA512",
            Self::Blake3Kdf => "BLAKE3_KDF",
            Self::HybridHkdfSha512Blake3 => "HYBRID_HKDF_SHA512_BLAKE3",
            Self::PqHybridShake256Blake3 => "PQ_HYBRID_SHAKE256_BLAKE3",
        }
    }
}

/// Best-effort volatile zeroization of sensitive key material so the compiler cannot elide it.
#[inline(never)]
pub fn zeroize_bytes(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: `b` is a valid, aligned, exclusively borrowed mutable reference to a `u8`.
        unsafe { std::ptr::write_volatile(b, 0u8) };
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

/// Metadata summary for a named KMS encryption key (NEVER exposes raw key material!).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedKeyInfo {
    pub name: String,
    pub active_kid: u32,
    pub key_count: usize,
    pub cipher_suite: CipherSuite,
}

/// Password-KDF record stored in the sealed named-key vault next to a key version derived by
/// `CREATE/ROTATE ENCRYPTION KEY ... FROM SECRET` (TRA-153): KDF id, iteration count and the
/// per-version OS-RNG salt. The derived key itself is sealed too, so nothing re-derives it on
/// open; the record documents how the version was made. Vault JSON per version:
/// `"kdf": {"<kid>": {"algorithm": .., "iterations": .., "salt_b64": ..}}`. Older builds ignore
/// the field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NamedKeyKdf {
    pub algorithm: String,
    pub iterations: u32,
    pub salt: Vec<u8>,
}

/// Validate a named KMS key identifier (1..=128 ASCII chars: `[A-Za-z0-9_.:-]`).
pub fn validate_named_key_name(name: &str) -> Result<String> {
    let trimmed = name.trim();
    if trimmed.is_empty() || trimmed.len() > 128 {
        return Err(DbError::InvalidArgument(
            "encryption key name must be 1..=128 ASCII characters".into(),
        ));
    }
    if !trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
    {
        return Err(DbError::InvalidArgument(format!(
            "invalid encryption key name '{trimmed}': only [A-Za-z0-9_.:-] allowed"
        )));
    }
    Ok(trimmed.to_string())
}

fn csprng_96bit_nonce() -> Result<[u8; 12]> {
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|e| {
        DbError::Io(std::io::Error::other(format!(
            "OS CSPRNG getrandom failed for AES-256-GCM nonce: {e}"
        )))
    })?;
    Ok(nonce)
}

fn csprng_192bit_nonce() -> Result<[u8; 24]> {
    let mut nonce = [0u8; 24];
    getrandom::getrandom(&mut nonce).map_err(|e| {
        DbError::Io(std::io::Error::other(format!(
            "OS CSPRNG getrandom failed for 192-bit TAE3 nonce: {e}"
        )))
    })?;
    Ok(nonce)
}

fn csprng_128bit_salt() -> Result<[u8; 16]> {
    let mut salt = [0u8; 16];
    getrandom::getrandom(&mut salt).map_err(|e| {
        DbError::Io(std::io::Error::other(format!(
            "OS CSPRNG getrandom failed for 128-bit SIV salt: {e}"
        )))
    })?;
    Ok(salt)
}

/// Derive a domain-separated 256-bit subkey using standard RFC 5869 HKDF-SHA256 (`TAE2`).
fn hkdf_derive_256(master_key: &[u8; 32], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), master_key);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .expect("32-byte HKDF-SHA256 output length is always valid");
    okm
}

/// Derive a domain-separated 256-bit subkey using CNSA 2.0 / NIST SP 800-56C RFC 5869 HKDF-SHA512.
pub fn hkdf_sha512_derive_256(master_key: &[u8; 32], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha512>::new(Some(salt), master_key);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .expect("32-byte HKDF-SHA512 output length is always valid");
    okm
}

/// Derive a domain-separated 256-bit subkey using length-prefixed BLAKE3-KDF.
pub fn blake3_kdf_derive_256(master_key: &[u8; 32], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-blake3-kdf-v3\0");
    h.update(master_key);
    h.update(&(salt.len() as u64).to_le_bytes());
    h.update(salt);
    h.update(&(info.len() as u64).to_le_bytes());
    h.update(info);
    h.finalize()
}

/// Legacy custom salted BLAKE3 + HKDF-SHA512 helper using a 1 MiB scratchpad.
///
/// Retained solely for backward-compatible testing and legacy unwrap. This construction has not
/// undergone independent cryptanalysis and a 1 MiB scratchpad is not memory-hard against GPU/ASIC
/// brute-force attacks. For all new password/passphrase key derivation, use
/// [`crate::crypto::blake3::pbkdf2_hmac_sha256`] with at least `PBKDF2_SHA256_MIN_ITERATIONS`
/// (`600,000`) iterations and a random `>= 16`-byte OS-CSPRNG salt.
pub fn derive_key_hardened_passphrase(passphrase: &str, salt: &[u8], iterations: u32) -> [u8; 32] {
    const BLOCK_BYTES: usize = 64;
    const NUM_BLOCKS: usize = 16_384; // 16,384 * 64B = exact 1 MiB scratchpad
    const SCRATCH_BYTES: usize = NUM_BLOCKS * BLOCK_BYTES;

    let effective_iters = iterations.max(1);
    let mut init_info = Vec::with_capacity(32 + 4);
    init_info.extend_from_slice(b"trajectdb-hardened-kdf-init-v3:");
    init_info.extend_from_slice(&effective_iters.to_le_bytes());

    let hk_init = Hkdf::<Sha512>::new(Some(salt), passphrase.as_bytes());
    let mut init_block = [0u8; BLOCK_BYTES];
    hk_init
        .expand(&init_info, &mut init_block)
        .expect("64-byte HKDF-SHA512 expand valid");

    let mut salt_hash = crate::crypto::blake3::hash(salt);
    let mut mem = vec![0u8; SCRATCH_BYTES];
    mem[..BLOCK_BYTES].copy_from_slice(&init_block);

    // Phase 1: Sequential fill across the entire 1 MiB scratchpad (block[i] depends on block[i-1]).
    let mut work = [0u8; BLOCK_BYTES];
    for i in 1..NUM_BLOCKS {
        let prev_off = (i - 1) * BLOCK_BYTES;
        work.copy_from_slice(&mem[prev_off..prev_off + BLOCK_BYTES]);
        let idx_bytes = (i as u64).to_le_bytes();
        for j in 0..8 {
            work[j] ^= idx_bytes[j];
        }
        for j in 0..32 {
            work[32 + j] ^= salt_hash[j];
        }
        let mut h = Blake3Hasher::new();
        h.update(&work);
        let cur_off = i * BLOCK_BYTES;
        h.finalize_xof(&mut mem[cur_off..cur_off + BLOCK_BYTES]);
    }

    // Phase 2: Data-dependent random-access memory mixing across the 1 MiB scratchpad.
    let mut acc = [0u8; BLOCK_BYTES];
    acc.copy_from_slice(&mem[SCRATCH_BYTES - BLOCK_BYTES..SCRATCH_BYTES]);
    let total_steps = NUM_BLOCKS.saturating_add(effective_iters as usize);
    for step in 0..total_steps {
        let lane = u64::from_le_bytes(acc[0..8].try_into().unwrap()) as usize % NUM_BLOCKS;
        let off = lane * BLOCK_BYTES;
        for j in 0..BLOCK_BYTES {
            work[j] = acc[j] ^ mem[off + j];
        }
        let step_bytes = (step as u64).to_le_bytes();
        for j in 0..8 {
            work[8 + j] ^= step_bytes[j];
        }
        let mut h = Blake3Hasher::new();
        h.update(&work);
        h.finalize_xof(&mut acc);
        // Feed updated state back into scratchpad lane to enforce full 1 MiB RAM residency.
        for j in 0..BLOCK_BYTES {
            mem[off + j] ^= acc[j];
        }
    }

    // Phase 3: Fold scratchpad anchors + accumulator into HKDF-SHA512 finalization.
    let mut fold = Blake3Hasher::new();
    fold.update(b"trajectdb-hardened-kdf-fold-v3\0");
    fold.update(&effective_iters.to_le_bytes());
    fold.update(&acc);
    fold.update(&mem[..BLOCK_BYTES]);
    fold.update(&mem[SCRATCH_BYTES / 2..SCRATCH_BYTES / 2 + BLOCK_BYTES]);
    fold.update(&mem[SCRATCH_BYTES - BLOCK_BYTES..SCRATCH_BYTES]);
    let mut folded = fold.finalize();

    let mut final_info = Vec::with_capacity(32 + 4);
    final_info.extend_from_slice(b"trajectdb-hardened-kdf-out-v3:");
    final_info.extend_from_slice(&effective_iters.to_le_bytes());
    let out = hkdf_sha512_derive_256(&folded, salt, &final_info);

    // Volatile-zeroize entire 1 MiB scratchpad and all intermediate key buffers.
    zeroize_bytes(&mut mem);
    zeroize_bytes(&mut acc);
    zeroize_bytes(&mut work);
    zeroize_bytes(&mut init_block);
    zeroize_bytes(&mut folded);
    zeroize_bytes(&mut salt_hash);
    out
}

/// Derive a 32-byte master key from a passphrase/KMS secret with an explicit salt via HKDF-SHA256.
pub fn derive_key_with_salt(secret: &str, salt: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), secret.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(b"trajectdb-kms-master-v2", &mut okm)
        .expect("32-byte HKDF-SHA256 expand valid");
    okm
}

/// Legacy deterministic HKDF-SHA256 helper with a fixed salt (zero password work factor).
///
/// Do NOT use for deriving new keys from human-chosen secrets or passphrases; retained only for
/// legacy unwrap compatibility and deterministic test fixtures.
pub fn derive_key_from_secret(secret: &str) -> [u8; 32] {
    derive_key_with_salt(secret, b"trajectdb-default-kms-salt-v2")
}

/// Generate a fresh cryptographically random 256-bit Data Encryption Key (DEK) from the OS CSPRNG.
pub fn generate_random_key() -> Result<[u8; 32]> {
    let mut k = [0u8; 32];
    getrandom::getrandom(&mut k).map_err(|e| {
        DbError::Io(std::io::Error::other(format!(
            "OS CSPRNG getrandom failed for DEK generation: {e}"
        )))
    })?;
    Ok(k)
}

#[inline(never)]
fn ct_eq_24(a: &[u8; 24], b: &[u8; 24]) -> bool {
    let mut diff = 0u8;
    for i in 0..24 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

fn parse_tae3_header(bytes: &[u8]) -> Option<(CipherSuite, KdfSuite, u16, u32, usize)> {
    if bytes.len() < TAE3_PREFIX_LEN || &bytes[0..4] != AEAD_MAGIC_V3 {
        return None;
    }
    let suite = CipherSuite::from_cipher_id(bytes[4])?;
    let kdf = KdfSuite::from_kdf_id(bytes[5])?;
    let flags = u16::from_le_bytes([bytes[6], bytes[7]]);
    let kid = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if kid == 0 {
        return None;
    }
    let nonce_len = bytes[12] as usize;
    if nonce_len != suite.nonce_len() {
        return None;
    }
    let min_total = TAE3_PREFIX_LEN + nonce_len + suite.min_body_len();
    if bytes.len() < min_total {
        return None;
    }
    Some((suite, kdf, flags, kid, nonce_len))
}

/// Returns true if `bytes` carries a recognized TrajectDB AEAD envelope (`TAE3`, `TAE2`, or legacy `TAE1`).
pub fn is_aead_envelope(bytes: &[u8]) -> bool {
    parse_tae3_header(bytes).is_some()
        || (bytes.len() >= TAE2_MIN_LEN && &bytes[0..4] == AEAD_MAGIC_V2)
        || (bytes.len() >= 4 + 16 + 32 && &bytes[0..4] == AEAD_MAGIC_V1)
}

/// Extract the 32-bit KMS Key ID (`kid`) from a `TAE3` or `TAE2` envelope (returns `Some(0)` for legacy `TAE1`).
pub fn envelope_key_id(bytes: &[u8]) -> Option<u32> {
    if let Some((_, _, _, kid, _)) = parse_tae3_header(bytes) {
        Some(kid)
    } else if bytes.len() >= TAE2_MIN_LEN && &bytes[0..4] == AEAD_MAGIC_V2 {
        Some(u32::from_le_bytes(bytes[4..8].try_into().unwrap()))
    } else if bytes.len() >= 4 + 16 + 32 && &bytes[0..4] == AEAD_MAGIC_V1 {
        Some(0)
    } else {
        None
    }
}

/// Extract the `CipherSuite` recorded in a `TAE3` or `TAE2` envelope header (`None` for legacy `TAE1` or invalid bytes).
pub fn envelope_cipher_suite(bytes: &[u8]) -> Option<CipherSuite> {
    if let Some((suite, _, _, _, _)) = parse_tae3_header(bytes) {
        Some(suite)
    } else if bytes.len() >= TAE2_MIN_LEN && &bytes[0..4] == AEAD_MAGIC_V2 {
        Some(CipherSuite::Aes256Gcm)
    } else {
        None
    }
}

/// Extract the `KdfSuite` recorded in a `TAE3` or `TAE2` envelope header.
pub fn envelope_kdf_suite(bytes: &[u8]) -> Option<KdfSuite> {
    if let Some((_, kdf, _, _, _)) = parse_tae3_header(bytes) {
        Some(kdf)
    } else if bytes.len() >= TAE2_MIN_LEN && &bytes[0..4] == AEAD_MAGIC_V2 {
        Some(KdfSuite::HkdfSha256)
    } else {
        None
    }
}

fn build_tae3_prefix(suite: CipherSuite, kdf: KdfSuite, flags: u16, kid: u32) -> [u8; TAE3_PREFIX_LEN] {
    let mut prefix = [0u8; TAE3_PREFIX_LEN];
    prefix[0..4].copy_from_slice(AEAD_MAGIC_V3);
    prefix[4] = suite.cipher_id();
    prefix[5] = kdf.kdf_id();
    prefix[6..8].copy_from_slice(&flags.to_le_bytes());
    prefix[8..12].copy_from_slice(&kid.to_le_bytes());
    prefix[12] = suite.nonce_len() as u8;
    prefix
}

fn compute_siv_24(
    k_siv: &[u8; 32],
    header_prefix: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    csprng_salt: &[u8; SIV_SALT_LEN],
) -> [u8; 24] {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-tae3-siv-nonce-v1\0");
    h.update(k_siv);
    h.update(header_prefix);
    h.update(&(aad.len() as u64).to_le_bytes());
    h.update(aad);
    h.update(&(plaintext.len() as u64).to_le_bytes());
    h.update(plaintext);
    h.update(csprng_salt);
    let mut digest = h.finalize();
    let mut siv = [0u8; 24];
    siv.copy_from_slice(&digest[..24]);
    zeroize_bytes(&mut digest);
    siv
}

/// Deterministic `SivXChaCha20Blake3` (`TAE3`) encryption using an explicit 16-byte salt.
///
/// Exposed for formal nonce-misuse-resistance verification (e.g. forcing an all-zero salt to
/// simulate catastrophic CSPRNG failure or VM snapshot rollback, proving distinct plaintexts
/// STILL derive distinct 192-bit synthetic nonces with zero XOR plaintext leakage).
pub fn encrypt_siv_with_salt(
    kid: u32,
    master_key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
    csprng_salt: [u8; SIV_SALT_LEN],
) -> Result<Vec<u8>> {
    let suite = CipherSuite::SivXChaCha20Blake3;
    let kdf = suite.default_kdf();
    let prefix = build_tae3_prefix(suite, kdf, 0, kid);

    let mut k_siv = blake3_kdf_derive_256(master_key, &prefix, b"trajectdb-tae3-siv-mac-key");
    let mut k_enc = blake3_kdf_derive_256(master_key, &prefix, b"trajectdb-tae3-siv-enc-key");

    let siv = compute_siv_24(&k_siv, &prefix, aad, plaintext, &csprng_salt);
    zeroize_bytes(&mut k_siv);

    let header_len = TAE3_PREFIX_LEN + 24;
    let mut full_aad = Vec::with_capacity(header_len + aad.len());
    full_aad.extend_from_slice(&prefix);
    full_aad.extend_from_slice(&siv);
    full_aad.extend_from_slice(aad);

    let mut framed_pt = Vec::with_capacity(SIV_SALT_LEN + plaintext.len());
    framed_pt.extend_from_slice(&csprng_salt);
    framed_pt.extend_from_slice(plaintext);

    let ct_and_tag = xchacha20_poly1305_encrypt(&k_enc, &siv, &full_aad, &framed_pt);
    zeroize_bytes(&mut k_enc);
    zeroize_bytes(&mut framed_pt);

    let mut out = Vec::with_capacity(header_len + ct_and_tag.len());
    out.extend_from_slice(&prefix);
    out.extend_from_slice(&siv);
    out.extend_from_slice(&ct_and_tag);
    Ok(out)
}

/// Encrypt & authenticate `plaintext` bound to `aad` using any of the 5 `CipherSuite`s in `TAE3` format.
///
/// Authenticates the ENTIRE `TAE3` header (`magic || cipher_id || kdf_id || flags || kid || nonce_len || nonce`)
/// plus caller `aad` inside AEAD AAD so cipher-downgrade, KDF-downgrade, flag-flip, and key-ID tampering are impossible.
pub fn encrypt_aead_with_suite(
    kid: u32,
    suite: CipherSuite,
    master_key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    match suite {
        CipherSuite::Aes256Gcm => {
            let kdf = suite.default_kdf();
            let prefix = build_tae3_prefix(suite, kdf, 0, kid);
            let nonce_bytes = csprng_96bit_nonce()?;
            let mut dek =
                hkdf_sha512_derive_256(master_key, &nonce_bytes, b"trajectdb-tae3-aes256gcm");
            let cipher_res = Aes256Gcm::new_from_slice(&dek);
            zeroize_bytes(&mut dek);
            let cipher = cipher_res
                .map_err(|e| DbError::Corruption(format!("AES-256-GCM init failed: {e}")))?;

            let header_len = TAE3_PREFIX_LEN + 12;
            let mut full_aad = Vec::with_capacity(header_len + aad.len());
            full_aad.extend_from_slice(&prefix);
            full_aad.extend_from_slice(&nonce_bytes);
            full_aad.extend_from_slice(aad);

            let mut out = Vec::with_capacity(header_len + plaintext.len() + 16);
            out.extend_from_slice(&prefix);
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(plaintext);
            let tag = cipher
                .encrypt_in_place_detached(
                    Nonce::from_slice(&nonce_bytes),
                    &full_aad,
                    &mut out[header_len..],
                )
                .map_err(|_| {
                    zeroize_bytes(&mut out);
                    DbError::Corruption("TAE3 AES-256-GCM encryption failed".into())
                })?;
            out.extend_from_slice(&tag);
            Ok(out)
        }
        CipherSuite::XChaCha20Poly1305 => {
            let kdf = suite.default_kdf();
            let prefix = build_tae3_prefix(suite, kdf, 0, kid);
            let nonce_bytes = csprng_192bit_nonce()?;
            let mut dek = blake3_kdf_derive_256(
                master_key,
                &nonce_bytes,
                b"trajectdb-tae3-xchacha20poly1305",
            );

            let header_len = TAE3_PREFIX_LEN + 24;
            let mut full_aad = Vec::with_capacity(header_len + aad.len());
            full_aad.extend_from_slice(&prefix);
            full_aad.extend_from_slice(&nonce_bytes);
            full_aad.extend_from_slice(aad);

            let ct_and_tag = xchacha20_poly1305_encrypt(&dek, &nonce_bytes, &full_aad, plaintext);
            zeroize_bytes(&mut dek);

            let mut out = Vec::with_capacity(header_len + ct_and_tag.len());
            out.extend_from_slice(&prefix);
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&ct_and_tag);
            Ok(out)
        }
        CipherSuite::CascadeAes256GcmXChaCha20 => {
            let kdf = suite.default_kdf();
            let prefix = build_tae3_prefix(suite, kdf, 0, kid);
            let nonce_bytes = csprng_192bit_nonce()?;

            let header_len = TAE3_PREFIX_LEN + 24;
            let mut full_aad = Vec::with_capacity(header_len + aad.len());
            full_aad.extend_from_slice(&prefix);
            full_aad.extend_from_slice(&nonce_bytes);
            full_aad.extend_from_slice(aad);

            // Inner layer: XChaCha20-Poly1305 with BLAKE3-KDF subkey
            let mut k_inner = blake3_kdf_derive_256(
                master_key,
                &nonce_bytes,
                b"trajectdb-tae3-cascade-inner-xchacha20",
            );
            let mut inner_ct =
                xchacha20_poly1305_encrypt(&k_inner, &nonce_bytes, &full_aad, plaintext);
            zeroize_bytes(&mut k_inner);

            // Outer layer: AES-256-GCM with independent HKDF-SHA512 subkey
            let mut k_outer = hkdf_sha512_derive_256(
                master_key,
                &nonce_bytes,
                b"trajectdb-tae3-cascade-outer-aes256gcm",
            );
            let cipher_res = Aes256Gcm::new_from_slice(&k_outer);
            zeroize_bytes(&mut k_outer);
            let cipher = cipher_res
                .map_err(|e| DbError::Corruption(format!("Cascade AES-256-GCM init failed: {e}")))?;

            let outer_res = cipher.encrypt(
                Nonce::from_slice(&nonce_bytes[..12]),
                Payload {
                    msg: &inner_ct,
                    aad: &full_aad,
                },
            );
            zeroize_bytes(&mut inner_ct);
            let outer_ct = outer_res
                .map_err(|_| DbError::Corruption("TAE3 Cascade outer AES-256-GCM failed".into()))?;

            let mut out = Vec::with_capacity(header_len + outer_ct.len());
            out.extend_from_slice(&prefix);
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&outer_ct);
            Ok(out)
        }
        CipherSuite::SivXChaCha20Blake3 => {
            let salt = csprng_128bit_salt()?;
            encrypt_siv_with_salt(kid, master_key, aad, plaintext, salt)
        }
        CipherSuite::AppleDataProtectionHybrid => {
            let kdf = suite.default_kdf();
            let prefix = build_tae3_prefix(suite, kdf, 0, kid);
            let nonce_bytes = csprng_192bit_nonce()?;

            let header_len = TAE3_PREFIX_LEN + 24;
            let mut wrap_aad = Vec::with_capacity(header_len + aad.len());
            wrap_aad.extend_from_slice(&prefix);
            wrap_aad.extend_from_slice(&nonce_bytes);
            wrap_aad.extend_from_slice(aad);

            // 1. Fresh random 256-bit ephemeral per-block File DEK
            let mut ephemeral_dek = generate_random_key()?;

            // 2. Wrap ephemeral DEK with master/class key via HKDF-SHA512 + AES-256-GCM
            let mut wrap_kek = hkdf_sha512_derive_256(
                master_key,
                &nonce_bytes,
                b"trajectdb-tae3-apple-dp-wrap-v1",
            );
            let wrap_cipher_res = Aes256Gcm::new_from_slice(&wrap_kek);
            zeroize_bytes(&mut wrap_kek);
            let wrap_cipher = match wrap_cipher_res {
                Ok(c) => c,
                Err(e) => {
                    zeroize_bytes(&mut ephemeral_dek);
                    return Err(DbError::Corruption(format!(
                        "Apple Data Protection wrap AES-256-GCM init failed: {e}"
                    )));
                }
            };
            let wrapped_dek = match wrap_cipher.encrypt(
                Nonce::from_slice(&nonce_bytes[..12]),
                Payload {
                    msg: &ephemeral_dek,
                    aad: &wrap_aad,
                },
            ) {
                Ok(w) => w,
                Err(_) => {
                    zeroize_bytes(&mut ephemeral_dek);
                    return Err(DbError::Corruption(
                        "Apple Data Protection ephemeral DEK wrap failed".into(),
                    ));
                }
            };
            debug_assert_eq!(wrapped_dek.len(), APPLE_WRAPPED_DEK_LEN);

            // 3. Encrypt payload with ephemeral DEK via XChaCha20-Poly1305 (192-bit nonce),
            //    binding header + wrapped_dek + caller AAD into the payload MAC!
            let mut payload_aad =
                Vec::with_capacity(header_len + wrapped_dek.len() + aad.len());
            payload_aad.extend_from_slice(&prefix);
            payload_aad.extend_from_slice(&nonce_bytes);
            payload_aad.extend_from_slice(&wrapped_dek);
            payload_aad.extend_from_slice(aad);

            let payload_ct =
                xchacha20_poly1305_encrypt(&ephemeral_dek, &nonce_bytes, &payload_aad, plaintext);
            // Volatile-zeroize ephemeral per-block DEK immediately!
            zeroize_bytes(&mut ephemeral_dek);

            let mut out = Vec::with_capacity(header_len + wrapped_dek.len() + payload_ct.len());
            out.extend_from_slice(&prefix);
            out.extend_from_slice(&nonce_bytes);
            out.extend_from_slice(&wrapped_dek);
            out.extend_from_slice(&payload_ct);
            Ok(out)
        }
        CipherSuite::PqHybridMlKem768XChaCha20 => {
            let kp = PqHybridKeyPair::from_master_key(master_key);
            encrypt_aead_pq_hybrid_with_keypair(kid, &kp, aad, plaintext)
        }
    }
}

/// Deterministic Post-Quantum Hybrid Static KeyPair (`NIST FIPS 203 ML-KEM-768` + `RFC 7748 X25519`)
/// derived from a 256-bit KMS master key via domain-separated `SHAKE256`.
///
/// All secret key material (`mlkem` decapsulation key and `x25519` secret scalar) is
/// volatile-zeroized automatically on `Drop`.
pub struct PqHybridKeyPair {
    mlkem: MlKem768KeyPair,
    x25519_sk: X25519SecretKey,
    x25519_pk: X25519PublicKey,
}

impl std::fmt::Debug for PqHybridKeyPair {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PqHybridKeyPair")
            .field("mlkem", &self.mlkem)
            .field("x25519_pk", &self.x25519_pk)
            .finish()
    }
}

/// Serialized byte length of a [`PqHybridPublicKey`] (`ML-KEM-768 ek (1,184 B) || X25519 pk (32 B)`).
pub const PQ_HYBRID_PK_LEN: usize = MLKEM768_EK_LEN + X25519_KEY_LEN;

/// Public-only Post-Quantum Hybrid encapsulation key (`NIST FIPS 203 ML-KEM-768` + `RFC 7748 X25519`).
///
/// Encryptors holding only this serialized public key can seal `TAE3` Suite 6 envelopes via
/// [`encrypt_aead_pq_hybrid_with_public_key`] without ever holding a master key or decapsulation key.
#[derive(Debug, Clone)]
pub struct PqHybridPublicKey {
    mlkem_ek: MlKem768EncapsulationKey,
    x25519_pk: X25519PublicKey,
}

impl PqHybridPublicKey {
    /// Serialize as canonical `ML-KEM-768 ek (1,184 B) || X25519 pk (32 B)`.
    pub fn to_bytes(&self) -> [u8; PQ_HYBRID_PK_LEN] {
        let mut out = [0u8; PQ_HYBRID_PK_LEN];
        out[..MLKEM768_EK_LEN].copy_from_slice(self.mlkem_ek.as_bytes());
        out[MLKEM768_EK_LEN..].copy_from_slice(self.x25519_pk.as_bytes());
        out
    }

    /// Deserialize & validate a canonical `1,216`-byte [`PqHybridPublicKey`].
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != PQ_HYBRID_PK_LEN {
            return Err(DbError::InvalidArgument(format!(
                "PqHybridPublicKey must be {PQ_HYBRID_PK_LEN} bytes, got {}",
                bytes.len()
            )));
        }
        let mlkem_ek = MlKem768EncapsulationKey::from_bytes(&bytes[..MLKEM768_EK_LEN])?;
        let x25519_pk = X25519PublicKey::from_bytes(&bytes[MLKEM768_EK_LEN..])?;
        Ok(Self {
            mlkem_ek,
            x25519_pk,
        })
    }

    /// Compute a public-only BLAKE3-256 fingerprint of `(ML-KEM ek || X25519 pk)`.
    pub fn public_key_fingerprint(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb-pq-hybrid-pub-fp-v1\0");
        h.update(self.mlkem_ek.as_bytes());
        h.update(self.x25519_pk.as_bytes());
        h.finalize()
    }
}

impl PqHybridKeyPair {
    /// Generate an independent OS-CSPRNG hybrid `(ML-KEM-768, X25519)` keypair whose
    /// decapsulation key is NOT derived from any symmetric KMS master key.
    pub fn generate() -> Result<Self> {
        let mlkem = MlKem768KeyPair::generate()?;
        let x25519_sk = X25519SecretKey::generate()?;
        let x25519_pk = x25519_sk.public_key();
        Ok(Self {
            mlkem,
            x25519_sk,
            x25519_pk,
        })
    }

    /// Extract the serializable public-only encapsulation key component.
    pub fn public_key(&self) -> PqHybridPublicKey {
        PqHybridPublicKey {
            mlkem_ek: self.mlkem.encapsulation_key().clone(),
            x25519_pk: self.x25519_pk,
        }
    }

    /// Deterministically derive a static hybrid `(ML-KEM-768, X25519)` keypair from a 32-byte KMS key.
    ///
    /// Used in symmetric `KeyRing` TDE mode where the caller already holds the 256-bit master key.
    /// For asymmetric separation between encryptors and decryptors, use [`PqHybridKeyPair::generate`]
    /// with [`encrypt_aead_pq_hybrid_with_public_key`].
    pub fn from_master_key(master_key: &[u8; 32]) -> Self {
        let mut mlkem_xof = Shake256Xof::new();
        mlkem_xof.absorb(b"trajectdb-tae3-pq-hybrid-mlkem768-keygen-v1\0");
        mlkem_xof.absorb(master_key);
        let mut mlkem_seed = [0u8; 64];
        mlkem_xof.squeeze(&mut mlkem_seed);
        let d: &[u8; 32] = mlkem_seed[..32].try_into().unwrap();
        let z: &[u8; 32] = mlkem_seed[32..].try_into().unwrap();
        let mlkem = MlKem768KeyPair::from_seed(d, z);
        zeroize_bytes(&mut mlkem_seed);

        let mut x25519_xof = Shake256Xof::new();
        x25519_xof.absorb(b"trajectdb-tae3-pq-hybrid-x25519-keygen-v1\0");
        x25519_xof.absorb(master_key);
        let mut x_seed = [0u8; 32];
        x25519_xof.squeeze(&mut x_seed);
        let x25519_sk = X25519SecretKey::from_bytes(x_seed);
        zeroize_bytes(&mut x_seed);
        let x25519_pk = x25519_sk.public_key();

        Self {
            mlkem,
            x25519_sk,
            x25519_pk,
        }
    }

    /// Borrow the NIST FIPS 203 `ML-KEM-768` keypair component.
    pub fn mlkem(&self) -> &MlKem768KeyPair {
        &self.mlkem
    }

    /// Borrow the static `X25519` public key component.
    pub fn x25519_public_key(&self) -> &X25519PublicKey {
        &self.x25519_pk
    }

    /// Compute a public-only BLAKE3-256 fingerprint of `(ML-KEM ek || X25519 pk)`.
    /// NEVER hashes secret key material; safe to record in `CryptoErasureProof` receipts!
    pub fn public_key_fingerprint(&self) -> [u8; 32] {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb-pq-hybrid-pub-fp-v1\0");
        h.update(self.mlkem.encapsulation_key().as_bytes());
        h.update(self.x25519_pk.as_bytes());
        h.finalize()
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_pq_hybrid_dek(
    mlkem_ss: &[u8; 32],
    x25519_ss: &[u8; 32],
    mlkem_ct: &[u8; MLKEM768_CT_LEN],
    x25519_epk: &[u8; X25519_KEY_LEN],
    x25519_static_pk: &[u8; X25519_KEY_LEN],
    mlkem_ek_hash: &[u8; 32],
    header: &[u8],
    aad: &[u8],
) -> [u8; 32] {
    let mut aad_hasher = Blake3Hasher::new();
    aad_hasher.update(b"trajectdb-tae3-pq-aad-v1\0");
    aad_hasher.update(header);
    aad_hasher.update(&(aad.len() as u64).to_le_bytes());
    aad_hasher.update(aad);
    let aad_hash = aad_hasher.finalize();

    let mut comb = Blake3Hasher::new();
    comb.update(b"tdb-pq-hybrid-v1\0");
    comb.update(mlkem_ss);
    comb.update(x25519_ss);
    comb.update(mlkem_ct);
    comb.update(x25519_epk);
    comb.update(x25519_static_pk);
    comb.update(mlkem_ek_hash);
    comb.update(&aad_hash);
    comb.finalize()
}

/// Encrypt & authenticate `plaintext` in `TAE3` Suite 6 (`PQ_HYBRID_MLKEM768_XCHACHA20`) using
/// ONLY a [`PqHybridPublicKey`] (no master key and no decapsulation key required).
///
/// The resulting envelope can be decrypted only by the holder of the corresponding
/// [`PqHybridKeyPair`] via [`decrypt_aead_pq_hybrid_with_keypair`].
pub fn encrypt_aead_pq_hybrid_with_public_key(
    kid: u32,
    pk: &PqHybridPublicKey,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let suite = CipherSuite::PqHybridMlKem768XChaCha20;
    let kdf = suite.default_kdf();
    let prefix = build_tae3_prefix(suite, kdf, 0, kid);
    let nonce_bytes = csprng_192bit_nonce()?;

    let header_len = TAE3_PREFIX_LEN + 24;
    let mut header = [0u8; TAE3_PREFIX_LEN + 24];
    header[..TAE3_PREFIX_LEN].copy_from_slice(&prefix);
    header[TAE3_PREFIX_LEN..].copy_from_slice(&nonce_bytes);

    let (mlkem_ss, mlkem_ct) = pk.mlkem_ek.encapsulate()?;
    let mlkem_ek_hash = pk.mlkem_ek.hash();

    let ephem_x_sk = X25519SecretKey::generate()?;
    let ephem_x_pk = ephem_x_sk.public_key();
    let x25519_ss = ephem_x_sk.diffie_hellman(&pk.x25519_pk)?;
    drop(ephem_x_sk);

    let mut hybrid_dek = derive_pq_hybrid_dek(
        mlkem_ss.as_bytes(),
        x25519_ss.as_bytes(),
        mlkem_ct.as_bytes(),
        ephem_x_pk.as_bytes(),
        pk.x25519_pk.as_bytes(),
        &mlkem_ek_hash,
        &header,
        aad,
    );
    drop(mlkem_ss);
    drop(x25519_ss);

    let mut payload_aad = Vec::with_capacity(header_len + PQ_HYBRID_KEM_HEADER_LEN + aad.len());
    payload_aad.extend_from_slice(&header);
    payload_aad.extend_from_slice(mlkem_ct.as_bytes());
    payload_aad.extend_from_slice(ephem_x_pk.as_bytes());
    payload_aad.extend_from_slice(aad);

    let payload_ct =
        xchacha20_poly1305_encrypt(&hybrid_dek, &nonce_bytes, &payload_aad, plaintext);
    zeroize_bytes(&mut hybrid_dek);

    let mut out = Vec::with_capacity(header_len + PQ_HYBRID_KEM_HEADER_LEN + payload_ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(mlkem_ct.as_bytes());
    out.extend_from_slice(ephem_x_pk.as_bytes());
    out.extend_from_slice(&payload_ct);
    Ok(out)
}

/// Encrypt & authenticate `plaintext` in `TAE3` Suite 6 (`PQ_HYBRID_MLKEM768_XCHACHA20`) using
/// a pre-derived [`PqHybridKeyPair`].
///
/// Every call encapsulates a fresh ephemeral NIST FIPS 203 `ML-KEM-768` ciphertext (`1,088 B`),
/// a fresh ephemeral RFC 7748 `X25519` public key (`32 B`), and a 192-bit CSPRNG nonce (`24 B`),
/// sealing the payload with `XChaCha20-Poly1305` authenticating header + KEM header + caller AAD.
pub fn encrypt_aead_pq_hybrid_with_keypair(
    kid: u32,
    kp: &PqHybridKeyPair,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let suite = CipherSuite::PqHybridMlKem768XChaCha20;
    let kdf = suite.default_kdf();
    let prefix = build_tae3_prefix(suite, kdf, 0, kid);
    let nonce_bytes = csprng_192bit_nonce()?;

    let header_len = TAE3_PREFIX_LEN + 24;
    let mut header = [0u8; TAE3_PREFIX_LEN + 24];
    header[..TAE3_PREFIX_LEN].copy_from_slice(&prefix);
    header[TAE3_PREFIX_LEN..].copy_from_slice(&nonce_bytes);

    // 1. Fresh per-envelope Post-Quantum ML-KEM-768 encapsulation
    let (mlkem_ss, mlkem_ct) = kp.mlkem.encapsulate_fast()?;

    // 2. Fresh per-envelope Classical X25519 ephemeral DH
    let ephem_x_sk = X25519SecretKey::generate()?;
    let ephem_x_pk = ephem_x_sk.public_key();
    let x25519_ss = ephem_x_sk.diffie_hellman(&kp.x25519_pk)?;
    drop(ephem_x_sk);

    // 3. Hybrid transcript combiner (binds PQ + Classical secrets, ciphertexts, static pk, header, AAD)
    let mut hybrid_dek = derive_pq_hybrid_dek(
        mlkem_ss.as_bytes(),
        x25519_ss.as_bytes(),
        mlkem_ct.as_bytes(),
        ephem_x_pk.as_bytes(),
        kp.x25519_pk.as_bytes(),
        kp.mlkem.ek_hash(),
        &header,
        aad,
    );
    drop(mlkem_ss);
    drop(x25519_ss);

    // 4. Authenticate ENTIRE header + ML-KEM ciphertext + X25519 ephemeral pk + caller AAD in Poly1305
    let mut payload_aad = Vec::with_capacity(header_len + PQ_HYBRID_KEM_HEADER_LEN + aad.len());
    payload_aad.extend_from_slice(&header);
    payload_aad.extend_from_slice(mlkem_ct.as_bytes());
    payload_aad.extend_from_slice(ephem_x_pk.as_bytes());
    payload_aad.extend_from_slice(aad);

    let payload_ct =
        xchacha20_poly1305_encrypt(&hybrid_dek, &nonce_bytes, &payload_aad, plaintext);
    zeroize_bytes(&mut hybrid_dek);

    let mut out = Vec::with_capacity(header_len + PQ_HYBRID_KEM_HEADER_LEN + payload_ct.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(mlkem_ct.as_bytes());
    out.extend_from_slice(ephem_x_pk.as_bytes());
    out.extend_from_slice(&payload_ct);
    Ok(out)
}

/// Decrypt & authenticate a `TAE3` Suite 6 (`PQ_HYBRID_MLKEM768_XCHACHA20`) envelope using
/// a pre-derived [`PqHybridKeyPair`].
pub fn decrypt_aead_pq_hybrid_with_keypair(
    kp: &PqHybridKeyPair,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>> {
    let (suite, kdf, flags, _kid, nonce_len) = parse_tae3_header(sealed).ok_or_else(|| {
        DbError::Corruption("invalid or truncated TAE3 multi-cipher envelope header".into())
    })?;
    if suite != CipherSuite::PqHybridMlKem768XChaCha20 {
        return Err(DbError::Corruption(format!(
            "expected TAE3 PQ_HYBRID_MLKEM768_XCHACHA20 envelope, got {}",
            suite.as_str()
        )));
    }
    if flags != 0 {
        return Err(DbError::Corruption(format!(
            "unsupported or tampered TAE3 flags: 0x{flags:04x}"
        )));
    }
    if kdf != suite.default_kdf() {
        return Err(DbError::Corruption(format!(
            "TAE3 KDF downgrade/mismatch for {}: got {}, expected {}",
            suite.as_str(),
            kdf.as_str(),
            suite.default_kdf().as_str()
        )));
    }
    let header_len = TAE3_PREFIX_LEN + nonce_len;
    let header = &sealed[..header_len];
    let nonce24: [u8; 24] = sealed[TAE3_PREFIX_LEN..header_len].try_into().unwrap();
    let body = &sealed[header_len..];
    decrypt_tae3_pq_hybrid_body(kp, header, &nonce24, aad, body)
}

fn decrypt_tae3_pq_hybrid_body(
    kp: &PqHybridKeyPair,
    header: &[u8],
    nonce24: &[u8; 24],
    aad: &[u8],
    body: &[u8],
) -> Result<Vec<u8>> {
    if body.len() < PQ_HYBRID_KEM_HEADER_LEN + 16 {
        return Err(DbError::Corruption(
            "TAE3 PQ_HYBRID_MLKEM768_XCHACHA20 payload truncated".into(),
        ));
    }
    let mlkem_ct_slice = &body[..MLKEM768_CT_LEN];
    let x25519_epk_slice = &body[MLKEM768_CT_LEN..PQ_HYBRID_KEM_HEADER_LEN];
    let payload_ct = &body[PQ_HYBRID_KEM_HEADER_LEN..];

    let mlkem_ct = MlKem768Ciphertext::from_bytes(mlkem_ct_slice)?;
    let x25519_epk = X25519PublicKey::from_bytes(x25519_epk_slice)?;

    // 1. Post-Quantum ML-KEM-768 decapsulation (constant-time implicit rejection on any tamper)
    let mlkem_ss = kp.mlkem.decapsulate_fast(&mlkem_ct);
    // 2. Classical X25519 DH (rejects low-order points)
    let x25519_ss = kp.x25519_sk.diffie_hellman(&x25519_epk)?;

    // 3. Recompute hybrid DEK
    let mut hybrid_dek = derive_pq_hybrid_dek(
        mlkem_ss.as_bytes(),
        x25519_ss.as_bytes(),
        mlkem_ct.as_bytes(),
        x25519_epk.as_bytes(),
        kp.x25519_pk.as_bytes(),
        kp.mlkem.ek_hash(),
        header,
        aad,
    );
    drop(mlkem_ss);
    drop(x25519_ss);

    let mut payload_aad = Vec::with_capacity(header.len() + PQ_HYBRID_KEM_HEADER_LEN + aad.len());
    payload_aad.extend_from_slice(header);
    payload_aad.extend_from_slice(mlkem_ct_slice);
    payload_aad.extend_from_slice(x25519_epk_slice);
    payload_aad.extend_from_slice(aad);

    let res = xchacha20_poly1305_decrypt(&hybrid_dek, nonce24, &payload_aad, payload_ct);
    zeroize_bytes(&mut hybrid_dek);
    res
}

fn decrypt_tae3(master_key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    let (suite, kdf, flags, _kid, nonce_len) = parse_tae3_header(sealed).ok_or_else(|| {
        DbError::Corruption("invalid or truncated TAE3 multi-cipher envelope header".into())
    })?;
    if flags != 0 {
        return Err(DbError::Corruption(format!(
            "unsupported or tampered TAE3 flags: 0x{flags:04x}"
        )));
    }
    if kdf != suite.default_kdf() {
        return Err(DbError::Corruption(format!(
            "TAE3 KDF downgrade/mismatch for {}: got {}, expected {}",
            suite.as_str(),
            kdf.as_str(),
            suite.default_kdf().as_str()
        )));
    }
    let header_len = TAE3_PREFIX_LEN + nonce_len;
    let header = &sealed[..header_len];
    let prefix = &sealed[..TAE3_PREFIX_LEN];
    let nonce_slice = &sealed[TAE3_PREFIX_LEN..header_len];
    let body = &sealed[header_len..];

    let mut full_aad = Vec::with_capacity(header_len + aad.len());
    full_aad.extend_from_slice(header);
    full_aad.extend_from_slice(aad);

    match suite {
        CipherSuite::Aes256Gcm => {
            let mut dek =
                hkdf_sha512_derive_256(master_key, nonce_slice, b"trajectdb-tae3-aes256gcm");
            let cipher_res = Aes256Gcm::new_from_slice(&dek);
            zeroize_bytes(&mut dek);
            let cipher = cipher_res
                .map_err(|e| DbError::Corruption(format!("AES-256-GCM init failed: {e}")))?;
            cipher
                .decrypt(
                    Nonce::from_slice(nonce_slice),
                    Payload {
                        msg: body,
                        aad: &full_aad,
                    },
                )
                .map_err(|_| {
                    DbError::Corruption(
                        "TAE3 AES-256-GCM authentication tag mismatch (tampering, wrong AAD, or wrong key)"
                            .into(),
                    )
                })
        }
        CipherSuite::XChaCha20Poly1305 => {
            let nonce24: [u8; 24] = nonce_slice.try_into().unwrap();
            let mut dek = blake3_kdf_derive_256(
                master_key,
                &nonce24,
                b"trajectdb-tae3-xchacha20poly1305",
            );
            let res = xchacha20_poly1305_decrypt(&dek, &nonce24, &full_aad, body);
            zeroize_bytes(&mut dek);
            res
        }
        CipherSuite::CascadeAes256GcmXChaCha20 => {
            let nonce24: [u8; 24] = nonce_slice.try_into().unwrap();
            let mut k_outer = hkdf_sha512_derive_256(
                master_key,
                &nonce24,
                b"trajectdb-tae3-cascade-outer-aes256gcm",
            );
            let cipher_res = Aes256Gcm::new_from_slice(&k_outer);
            zeroize_bytes(&mut k_outer);
            let cipher = cipher_res
                .map_err(|e| DbError::Corruption(format!("Cascade AES-256-GCM init failed: {e}")))?;
            let mut inner_ct = cipher
                .decrypt(
                    Nonce::from_slice(&nonce24[..12]),
                    Payload {
                        msg: body,
                        aad: &full_aad,
                    },
                )
                .map_err(|_| {
                    DbError::Corruption(
                        "TAE3 Cascade outer AES-256-GCM authentication failed".into(),
                    )
                })?;

            let mut k_inner = blake3_kdf_derive_256(
                master_key,
                &nonce24,
                b"trajectdb-tae3-cascade-inner-xchacha20",
            );
            let res = xchacha20_poly1305_decrypt(&k_inner, &nonce24, &full_aad, &inner_ct);
            zeroize_bytes(&mut k_inner);
            zeroize_bytes(&mut inner_ct);
            res
        }
        CipherSuite::SivXChaCha20Blake3 => {
            let header_siv: [u8; 24] = nonce_slice.try_into().unwrap();
            let mut k_siv =
                blake3_kdf_derive_256(master_key, prefix, b"trajectdb-tae3-siv-mac-key");
            let mut k_enc =
                blake3_kdf_derive_256(master_key, prefix, b"trajectdb-tae3-siv-enc-key");

            let raw_res = xchacha20_poly1305_decrypt(&k_enc, &header_siv, &full_aad, body);
            zeroize_bytes(&mut k_enc);
            let mut raw = match raw_res {
                Ok(r) => r,
                Err(e) => {
                    zeroize_bytes(&mut k_siv);
                    return Err(e);
                }
            };
            if raw.len() < SIV_SALT_LEN {
                zeroize_bytes(&mut k_siv);
                zeroize_bytes(&mut raw);
                return Err(DbError::Corruption(
                    "TAE3 SIV payload shorter than 16-byte salt".into(),
                ));
            }
            let salt: [u8; SIV_SALT_LEN] = raw[..SIV_SALT_LEN].try_into().unwrap();
            let pt = &raw[SIV_SALT_LEN..];
            let expected_siv = compute_siv_24(&k_siv, prefix, aad, pt, &salt);
            zeroize_bytes(&mut k_siv);
            if !ct_eq_24(&expected_siv, &header_siv) {
                zeroize_bytes(&mut raw);
                return Err(DbError::Corruption(
                    "TAE3 SIV synthetic-IV recomputation mismatch (tampering or nonce forgery)"
                        .into(),
                ));
            }
            let out = pt.to_vec();
            zeroize_bytes(&mut raw);
            Ok(out)
        }
        CipherSuite::AppleDataProtectionHybrid => {
            let nonce24: [u8; 24] = nonce_slice.try_into().unwrap();
            if body.len() < APPLE_WRAPPED_DEK_LEN + 16 {
                return Err(DbError::Corruption(
                    "TAE3 Apple Data Protection payload truncated".into(),
                ));
            }
            let wrapped_dek = &body[..APPLE_WRAPPED_DEK_LEN];
            let payload_ct = &body[APPLE_WRAPPED_DEK_LEN..];

            let mut wrap_kek = hkdf_sha512_derive_256(
                master_key,
                &nonce24,
                b"trajectdb-tae3-apple-dp-wrap-v1",
            );
            let wrap_cipher_res = Aes256Gcm::new_from_slice(&wrap_kek);
            zeroize_bytes(&mut wrap_kek);
            let wrap_cipher = wrap_cipher_res.map_err(|e| {
                DbError::Corruption(format!("Apple Data Protection unwrap init failed: {e}"))
            })?;
            let mut dek_vec = wrap_cipher
                .decrypt(
                    Nonce::from_slice(&nonce24[..12]),
                    Payload {
                        msg: wrapped_dek,
                        aad: &full_aad,
                    },
                )
                .map_err(|_| {
                    DbError::Corruption(
                        "TAE3 Apple Data Protection wrapped File DEK authentication failed".into(),
                    )
                })?;
            if dek_vec.len() != 32 {
                zeroize_bytes(&mut dek_vec);
                return Err(DbError::Corruption(
                    "TAE3 Apple Data Protection unwrapped File DEK invalid length".into(),
                ));
            }
            let mut ephemeral_dek = [0u8; 32];
            ephemeral_dek.copy_from_slice(&dek_vec);
            zeroize_bytes(&mut dek_vec);

            let mut payload_aad =
                Vec::with_capacity(header_len + wrapped_dek.len() + aad.len());
            payload_aad.extend_from_slice(header);
            payload_aad.extend_from_slice(wrapped_dek);
            payload_aad.extend_from_slice(aad);

            let res =
                xchacha20_poly1305_decrypt(&ephemeral_dek, &nonce24, &payload_aad, payload_ct);
            zeroize_bytes(&mut ephemeral_dek);
            res
        }
        CipherSuite::PqHybridMlKem768XChaCha20 => {
            let nonce24: [u8; 24] = nonce_slice.try_into().unwrap();
            let kp = PqHybridKeyPair::from_master_key(master_key);
            decrypt_tae3_pq_hybrid_body(&kp, header, &nonce24, aad, body)
        }
    }
}

/// Encrypt & authenticate `plaintext` bound to `aad` using NIST AES-256-GCM (`TAE2`, `kid = 1`).
pub fn encrypt_aead(master_key: &[u8; 32], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    encrypt_aead_with_kid(1, master_key, aad, plaintext)
}

/// Encrypt & authenticate `plaintext` bound to `aad` using NIST AES-256-GCM (`TAE2`) tagged with explicit `kid`.
pub fn encrypt_aead_with_kid(
    kid: u32,
    master_key: &[u8; 32],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    let nonce_bytes = csprng_96bit_nonce()?;
    let mut dek = hkdf_derive_256(master_key, &nonce_bytes, b"trajectdb-tae2-aes256gcm");
    let cipher_res = Aes256Gcm::new_from_slice(&dek);
    zeroize_bytes(&mut dek);
    let cipher = cipher_res
        .map_err(|e| DbError::Corruption(format!("AES-256-GCM init failed: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Bind magic + kid + caller AAD into GCM authenticated additional data so kid cannot be tampered!
    let mut full_aad = Vec::with_capacity(8 + aad.len());
    full_aad.extend_from_slice(AEAD_MAGIC_V2);
    full_aad.extend_from_slice(&kid.to_le_bytes());
    full_aad.extend_from_slice(aad);

    let mut out = Vec::with_capacity(TAE2_HEADER_LEN + plaintext.len() + 16);
    out.extend_from_slice(AEAD_MAGIC_V2);
    out.extend_from_slice(&kid.to_le_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(plaintext);
    let tag = cipher
        .encrypt_in_place_detached(nonce, &full_aad, &mut out[TAE2_HEADER_LEN..])
        .map_err(|_| {
            zeroize_bytes(&mut out);
            DbError::Corruption("AES-256-GCM encryption failed".into())
        })?;
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Verify authentication tag & decrypt `TAE3` (multi-cipher), `TAE2` (NIST AES-256-GCM),
/// or legacy `TAE1` envelope.
pub fn decrypt_aead(master_key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() >= 4 && &sealed[0..4] == AEAD_MAGIC_V3 {
        decrypt_tae3(master_key, aad, sealed)
    } else if sealed.len() >= TAE2_MIN_LEN && &sealed[0..4] == AEAD_MAGIC_V2 {
        let kid = u32::from_le_bytes(sealed[4..8].try_into().unwrap());
        if kid == 0 {
            return Err(DbError::Corruption(
                "TAE2 envelope requires kid >= 1 (kid 0 is reserved for legacy TAE1)".into(),
            ));
        }
        let nonce_bytes: [u8; 12] = sealed[8..20].try_into().unwrap();
        let ct_and_tag = &sealed[20..];

        let mut dek = hkdf_derive_256(master_key, &nonce_bytes, b"trajectdb-tae2-aes256gcm");
        let cipher_res = Aes256Gcm::new_from_slice(&dek);
        zeroize_bytes(&mut dek);
        let cipher = cipher_res
            .map_err(|e| DbError::Corruption(format!("AES-256-GCM init failed: {e}")))?;
        let nonce = Nonce::from_slice(&nonce_bytes);

        let mut full_aad = Vec::with_capacity(8 + aad.len());
        full_aad.extend_from_slice(AEAD_MAGIC_V2);
        full_aad.extend_from_slice(&kid.to_le_bytes());
        full_aad.extend_from_slice(aad);

        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ct_and_tag,
                    aad: &full_aad,
                },
            )
            .map_err(|_| {
                DbError::Corruption(
                    "AES-256-GCM authentication tag mismatch (tampering, wrong AAD, or wrong key)"
                        .into(),
                )
            })
    } else if sealed.len() >= 4 + 16 + 32 && &sealed[0..4] == AEAD_MAGIC_V1 {
        decrypt_legacy_tae1(master_key, aad, sealed)
    } else {
        Err(DbError::Corruption(
            "invalid AEAD envelope (expected TAE3, TAE2 AES-256-GCM, or TAE1)".into(),
        ))
    }
}

/// Thread-safe KMS Envelope `KeyRing` supporting zero-downtime live key rotation,
/// multi-cipher cryptographic agility (`TAE3` + `TAE2`), and DEK wrapping.
/// - All new writes encrypt under `active_kid` using the configured `CipherSuite`
///   (`TAE2` for default `Aes256Gcm`, `TAE3` for all agile suites).
/// - Reads inspect the exact `kid` and `CipherSuite` embedded in each envelope header, seamlessly
///   decrypting historical segments/WAL frames encrypted under older keys or prior cipher suites!
#[derive(Clone)]
pub struct KeyRing {
    inner: Arc<RwLock<KeyRingInner>>,
}

#[derive(Clone)]
struct NamedKeySlot {
    active_kid: u32,
    cipher_suite: CipherSuite,
    keys: HashMap<u32, [u8; 32]>,
    pq_cache: HashMap<u32, Arc<PqHybridKeyPair>>,
    /// Password-KDF records for versions derived `FROM SECRET` (absent for random keys).
    kdf: HashMap<u32, NamedKeyKdf>,
}

impl Drop for NamedKeySlot {
    fn drop(&mut self) {
        self.pq_cache.clear();
        for key in self.keys.values_mut() {
            zeroize_bytes(key);
        }
    }
}

struct KeyRingInner {
    active_kid: u32,
    master_configured: bool,
    cipher_suite: CipherSuite,
    keys: HashMap<u32, [u8; 32]>,
    pq_cache: HashMap<u32, Arc<PqHybridKeyPair>>,
    named: HashMap<String, NamedKeySlot>,
}

impl Drop for KeyRingInner {
    fn drop(&mut self) {
        self.pq_cache.clear();
        for key in self.keys.values_mut() {
            zeroize_bytes(key);
        }
    }
}

fn named_key_aad(name: &str, aad: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(6 + 4 + name.len() + aad.len());
    out.extend_from_slice(b"named:");
    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(aad);
    out
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (active, count, named_count, suite) = self
            .inner
            .read()
            .map(|g| (g.active_kid, g.keys.len(), g.named.len(), g.cipher_suite))
            .unwrap_or((0, 0, 0, CipherSuite::Aes256Gcm));
        f.debug_struct("KeyRing")
            .field("active_kid", &active)
            .field("cipher_suite", &suite)
            .field("key_count", &count)
            .field("named_key_count", &named_count)
            .finish()
    }
}

impl KeyRing {
    pub fn new(initial_kid: u32, initial_key: [u8; 32]) -> Self {
        let mut keys = HashMap::new();
        keys.insert(initial_kid, initial_key);
        Self {
            inner: Arc::new(RwLock::new(KeyRingInner {
                active_kid: initial_kid,
                master_configured: true,
                cipher_suite: CipherSuite::Aes256Gcm,
                keys,
                pq_cache: HashMap::new(),
                named: HashMap::new(),
            })),
        }
    }

    /// Builder: configure the active `CipherSuite` on this `KeyRing`.
    pub fn with_cipher_suite(self, suite: CipherSuite) -> Self {
        if let Ok(mut g) = self.inner.write() {
            g.cipher_suite = suite;
        }
        self
    }

    /// Live-switch the active `CipherSuite` for future writes without rewriting historical envelopes!
    pub fn set_cipher_suite(&self, suite: CipherSuite) -> Result<()> {
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.cipher_suite = suite;
        Ok(())
    }

    /// Return the active `CipherSuite` configured on this `KeyRing`.
    pub fn cipher_suite(&self) -> CipherSuite {
        self.inner
            .read()
            .map(|g| g.cipher_suite)
            .unwrap_or(CipherSuite::Aes256Gcm)
    }

    /// Create an empty vault-only `KeyRing` (for per-column named KMS keys without whole-DB TDE).
    pub fn new_named_vault_only() -> Self {
        Self {
            inner: Arc::new(RwLock::new(KeyRingInner {
                active_kid: 0,
                master_configured: false,
                cipher_suite: CipherSuite::Aes256Gcm,
                keys: HashMap::new(),
                pq_cache: HashMap::new(),
                named: HashMap::new(),
            })),
        }
    }

    /// True if a whole-database master key (`active_kid >= 1`) is configured and unlocked on this `KeyRing`.
    pub fn has_master_key(&self) -> bool {
        self.inner
            .read()
            .map(|g| g.active_kid >= 1 && g.keys.contains_key(&g.active_kid))
            .unwrap_or(false)
    }

    /// True if a master key was configured on this `KeyRing` and is currently locked/zeroized
    /// (or if the internal `RwLock` is poisoned — fail closed!).
    ///
    /// Returns `false` for an unlocked master `KeyRing` OR for a `new_named_vault_only()` `KeyRing`
    /// that never had a whole-DB master key configured.
    pub fn is_master_locked(&self) -> bool {
        match self.inner.read() {
            Ok(g) => g.master_configured && (g.active_kid == 0 || !g.keys.contains_key(&g.active_kid)),
            Err(_) => true,
        }
    }

    /// True for a vault-only `KeyRing` (see [`Self::new_named_vault_only`]): no whole-database
    /// master key was ever configured on it, so it can seal values only under its named keys.
    /// Returns `false` once a master key is restored into it (for example by a TDE upgrade), for a
    /// locked master `KeyRing` (see [`Self::is_master_locked`]), and if the internal lock is
    /// poisoned. Read it at each use: clones share their state, so the answer can change.
    pub fn is_vault_only(&self) -> bool {
        self.inner
            .read()
            .map(|g| !g.master_configured && !g.keys.contains_key(&g.active_kid))
            .unwrap_or(false)
    }

    /// Return the total number of master key versions currently loaded (active + historical).
    pub fn master_key_count(&self) -> usize {
        self.inner.read().map(|g| g.keys.len()).unwrap_or(0)
    }

    /// Immediately volatile-zeroize and evict all master & named keys from RAM (Apple Class A lock).
    /// Every subsequent encrypt/decrypt on this `KeyRing` (and all its clones) fails closed until unlocked.
    pub fn lock_and_zeroize(&self) -> Result<()> {
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.pq_cache.clear();
        for key in g.keys.values_mut() {
            zeroize_bytes(key);
        }
        g.keys.clear();
        g.active_kid = 0;
        for (_, mut slot) in g.named.drain() {
            slot.pq_cache.clear();
            for key in slot.keys.values_mut() {
                zeroize_bytes(key);
            }
            slot.keys.clear();
        }
        Ok(())
    }

    /// Restore a master key `(kid, key)` into a previously locked `KeyRing` (unlocking it).
    pub fn restore_master_key(&self, kid: u32, key: [u8; 32]) -> Result<()> {
        if kid == 0 {
            return Err(DbError::InvalidArgument(
                "KMS key ID 0 is reserved for legacy TAE1 envelopes; use kid >= 1".into(),
            ));
        }
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.pq_cache.remove(&kid);
        g.keys.insert(kid, key);
        g.active_kid = kid;
        g.master_configured = true;
        Ok(())
    }

    /// Snapshot the currently active master key into an isolated standalone `KeyRing` handle
    /// (used for Apple Class B `CompleteUnlessOpen` open sessions that survive lock until dropped).
    pub fn snapshot_active_key(&self) -> Result<Self> {
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let active_key = *g
            .keys
            .get(&g.active_kid)
            .ok_or_else(|| DbError::PermissionDenied("active KMS key missing or locked".into()))?;
        Ok(Self::new(g.active_kid, active_key).with_cipher_suite(g.cipher_suite))
    }

    /// Register a new named KMS key (e.g. for per-column or per-tenant encryption) at `kid = 1`
    /// using default `CipherSuite::Aes256Gcm`.
    pub fn register_named_key(&self, name: &str, key: [u8; 32]) -> Result<u32> {
        self.register_named_key_with_cipher(name, key, CipherSuite::Aes256Gcm)
    }

    /// Register a new named KMS key at `kid = 1` pinned to an explicit `CipherSuite`.
    pub fn register_named_key_with_cipher(
        &self,
        name: &str,
        key: [u8; 32],
        suite: CipherSuite,
    ) -> Result<u32> {
        let clean = validate_named_key_name(name)?;
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if g.named.contains_key(&clean) {
            return Err(DbError::InvalidArgument(format!(
                "encryption key '{clean}' already exists; use ROTATE ENCRYPTION KEY to rotate"
            )));
        }
        let mut keys = HashMap::new();
        keys.insert(1, key);
        g.named.insert(
            clean,
            NamedKeySlot {
                active_kid: 1,
                cipher_suite: suite,
                keys,
                pq_cache: HashMap::new(),
                kdf: HashMap::new(),
            },
        );
        Ok(1)
    }

    /// Record the password-KDF parameters used to derive version `kid` of named key `name`
    /// (`FROM SECRET`). The record is sealed with the key in the named-key vault.
    pub fn set_named_key_kdf(&self, name: &str, kid: u32, kdf: NamedKeyKdf) -> Result<()> {
        let clean = validate_named_key_name(name)?;
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g.named.get_mut(&clean).ok_or_else(|| {
            DbError::NotFound(format!("encryption key '{clean}' not found"))
        })?;
        if !slot.keys.contains_key(&kid) {
            return Err(DbError::NotFound(format!(
                "encryption key '{clean}' has no version {kid}"
            )));
        }
        slot.kdf.insert(kid, kdf);
        Ok(())
    }

    /// Return the stored password-KDF record for version `kid` of named key `name`, if that
    /// version was derived `FROM SECRET` (never returns key material).
    pub fn named_key_kdf(&self, name: &str, kid: u32) -> Result<Option<NamedKeyKdf>> {
        let clean = validate_named_key_name(name)?;
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g.named.get(&clean).ok_or_else(|| {
            DbError::NotFound(format!("encryption key '{clean}' not found"))
        })?;
        Ok(slot.kdf.get(&kid).cloned())
    }

    /// Return the configured `CipherSuite` for named KMS key `name`.
    pub fn named_key_cipher(&self, name: &str) -> Result<CipherSuite> {
        let clean = validate_named_key_name(name)?;
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g.named.get(&clean).ok_or_else(|| {
            DbError::NotFound(format!("encryption key '{clean}' not found"))
        })?;
        Ok(slot.cipher_suite)
    }

    /// Rotate an existing named KMS key to `active_kid + 1`, retaining prior versions for decryption.
    pub fn rotate_named_key(&self, name: &str, new_key: [u8; 32]) -> Result<u32> {
        let clean = validate_named_key_name(name)?;
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let slot = g.named.get_mut(&clean).ok_or_else(|| {
            DbError::NotFound(format!("encryption key '{clean}' not found"))
        })?;
        let next_kid = slot.active_kid.checked_add(1).ok_or_else(|| {
            DbError::InvalidArgument(format!("encryption key '{clean}' kid overflow"))
        })?;
        slot.pq_cache.remove(&next_kid);
        slot.kdf.remove(&next_kid);
        slot.keys.insert(next_kid, new_key);
        slot.active_kid = next_kid;
        Ok(next_kid)
    }

    /// Apply named-key DDL to a private staged catalog and publish it into the live catalog only
    /// after `persist` commits the sealed snapshot to disk. Holding the write lock on `self.inner`
    /// prevents concurrent writers or readers from observing unpersisted keys or versions.
    /// Neither callback may re-enter `self`.
    pub(crate) fn commit_named_key_change(
        &self,
        update: impl FnOnce(&KeyRing) -> Result<u32>,
        persist: impl FnOnce(&KeyRing) -> Result<()>,
    ) -> Result<u32> {
        let mut live = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if live.active_kid == 0 {
            return Err(DbError::PermissionDenied(
                "durable named keys require an active master key".into(),
            ));
        }
        let master = live.keys.get(&live.active_kid).ok_or_else(|| {
            DbError::PermissionDenied("durable named keys require an active master key".into())
        })?;
        let staged = Self::new(live.active_kid, *master).with_cipher_suite(live.cipher_suite);
        staged
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .named = live.named.clone();
        let version = update(&staged)?;
        persist(&staged)?;
        // No fallible step remains after durable commit; swapping publishes atomically and
        // dropping `staged` zeroizes previous slots (or a rejected candidate).
        let mut state = staged.inner.write().unwrap_or_else(|e| e.into_inner());
        std::mem::swap(&mut live.named, &mut state.named);
        Ok(version)
    }

    /// Remove all versions from this in-memory ring only. Direct calls do
    /// not reserve the name. Use `TrajectDb::shred_named_encryption_key` to
    /// persist a local retirement. Pre-shred backups retain their sealed
    /// copies, and separately held FROM SECRET inputs remain outside scope.
    pub fn shred_named_key(&self, name: &str) -> Result<bool> {
        let clean = validate_named_key_name(name)?;
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.named.remove(&clean).is_some())
    }

    /// Check whether a named KMS key is currently loaded (not missing or shredded).
    pub fn has_named_key(&self, name: &str) -> Result<bool> {
        let clean = validate_named_key_name(name)?;
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(g.named.contains_key(&clean))
    }

    /// List all registered named KMS keys (metadata only — never returns raw key bytes).
    pub fn list_named_keys(&self) -> Result<Vec<NamedKeyInfo>> {
        let g = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let mut out: Vec<NamedKeyInfo> = g
            .named
            .iter()
            .map(|(name, slot)| NamedKeyInfo {
                name: name.clone(),
                active_kid: slot.active_kid,
                key_count: slot.keys.len(),
                cipher_suite: slot.cipher_suite,
            })
            .collect();
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    /// Compute a public-only BLAKE3-256 fingerprint for named KMS key `name` (NEVER exposes secret bytes).
    /// Suitable for recording `destroyed_key_fingerprint_blake3` in a `CryptoErasureProof` before shredding.
    pub fn named_key_public_fingerprint(&self, name: &str) -> Result<[u8; 32]> {
        let clean = validate_named_key_name(name)?;
        let (active_kid, suite, cached_kp, mut raw_key) = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let slot = g.named.get(&clean).ok_or_else(|| {
                DbError::NotFound(format!("encryption key '{clean}' not found"))
            })?;
            let k = *slot.keys.get(&slot.active_kid).ok_or_else(|| {
                DbError::Corruption(format!("active version missing for encryption key '{clean}'"))
            })?;
            (
                slot.active_kid,
                slot.cipher_suite,
                slot.pq_cache.get(&slot.active_kid).cloned(),
                k,
            )
        };
        let kp = cached_kp.unwrap_or_else(|| Arc::new(PqHybridKeyPair::from_master_key(&raw_key)));
        zeroize_bytes(&mut raw_key);
        let pub_fp = kp.public_key_fingerprint();
        Ok(crate::crypto::proofs::compute_key_metadata_fingerprint(
            &clean,
            active_kid,
            suite.as_str(),
            &pub_fp,
        ))
    }

    fn get_or_cache_named_pq_keypair(
        &self,
        clean_name: &str,
        kid: u32,
        key: &[u8; 32],
    ) -> Result<Arc<PqHybridKeyPair>> {
        {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let Some(slot) = g.named.get(clean_name) else {
                return Err(DbError::PermissionDenied(format!(
                    "encryption key '{clean_name}' was concurrently shredded or locked"
                )));
            };
            let Some(cur) = slot.keys.get(&kid) else {
                return Err(DbError::PermissionDenied(format!(
                    "encryption key '{clean_name}' version {kid} was concurrently retired or shredded"
                )));
            };
            if !ct_eq_32(cur, key) {
                return Err(DbError::PermissionDenied(format!(
                    "encryption key '{clean_name}' version {kid} was concurrently rotated or replaced"
                )));
            }
            if let Some(kp) = slot.pq_cache.get(&kid) {
                return Ok(Arc::clone(kp));
            }
        }
        let kp = Arc::new(PqHybridKeyPair::from_master_key(key));
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(slot) = g.named.get_mut(clean_name) else {
            return Err(DbError::PermissionDenied(format!(
                "encryption key '{clean_name}' was concurrently shredded or locked"
            )));
        };
        let Some(cur) = slot.keys.get(&kid) else {
            return Err(DbError::PermissionDenied(format!(
                "encryption key '{clean_name}' version {kid} was concurrently retired or shredded"
            )));
        };
        if !ct_eq_32(cur, key) {
            return Err(DbError::PermissionDenied(format!(
                "encryption key '{clean_name}' version {kid} was concurrently rotated or replaced"
            )));
        }
        Ok(Arc::clone(slot.pq_cache.entry(kid).or_insert(kp)))
    }

    fn get_or_cache_master_pq_keypair(
        &self,
        kid: u32,
        key: &[u8; 32],
    ) -> Result<Arc<PqHybridKeyPair>> {
        {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let Some(cur) = g.keys.get(&kid) else {
                return Err(DbError::PermissionDenied(format!(
                    "master KMS key version {kid} was concurrently retired or locked"
                )));
            };
            if !ct_eq_32(cur, key) {
                return Err(DbError::PermissionDenied(format!(
                    "master KMS key version {kid} was concurrently rotated or replaced"
                )));
            }
            if let Some(kp) = g.pq_cache.get(&kid) {
                return Ok(Arc::clone(kp));
            }
        }
        let kp = Arc::new(PqHybridKeyPair::from_master_key(key));
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        let Some(cur) = g.keys.get(&kid) else {
            return Err(DbError::PermissionDenied(format!(
                "master KMS key version {kid} was concurrently retired or locked"
            )));
        };
        if !ct_eq_32(cur, key) {
            return Err(DbError::PermissionDenied(format!(
                "master KMS key version {kid} was concurrently rotated or replaced"
            )));
        }
        Ok(Arc::clone(g.pq_cache.entry(kid).or_insert(kp)))
    }

    /// Encrypt `plaintext` under named KMS key `name` with domain-separated AAD.
    pub fn encrypt_named(&self, name: &str, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let clean = validate_named_key_name(name)?;
        let (kid, suite, mut key, cached_kp) = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let slot = g.named.get(&clean).ok_or_else(|| {
                DbError::PermissionDenied(format!(
                    "encryption key '{clean}' not found or cryptographically shredded"
                ))
            })?;
            let k = *slot.keys.get(&slot.active_kid).ok_or_else(|| {
                DbError::Corruption(format!("active version missing for encryption key '{clean}'"))
            })?;
            let cached = if slot.cipher_suite == CipherSuite::PqHybridMlKem768XChaCha20 {
                slot.pq_cache.get(&slot.active_kid).cloned()
            } else {
                None
            };
            (slot.active_kid, slot.cipher_suite, k, cached)
        };
        let bound_aad = named_key_aad(&clean, aad);
        let res = if suite == CipherSuite::Aes256Gcm {
            encrypt_aead_with_kid(kid, &key, &bound_aad, plaintext)
        } else if suite == CipherSuite::PqHybridMlKem768XChaCha20 {
            let kp = match cached_kp {
                Some(kp) => kp,
                None => self.get_or_cache_named_pq_keypair(&clean, kid, &key)?,
            };
            encrypt_aead_pq_hybrid_with_keypair(kid, &kp, &bound_aad, plaintext)
        } else {
            encrypt_aead_with_suite(kid, suite, &key, &bound_aad, plaintext)
        };
        zeroize_bytes(&mut key);
        res
    }

    /// Decrypt `sealed` under named KMS key `name` using the `kid` & `CipherSuite` embedded in the header.
    pub fn decrypt_named(&self, name: &str, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        let clean = validate_named_key_name(name)?;
        let kid = envelope_key_id(sealed)
            .ok_or_else(|| DbError::Corruption("invalid AEAD envelope header".into()))?;
        if kid == 0 {
            return Err(DbError::Corruption(
                "named encryption key envelopes require TAE2/TAE3 kid >= 1".into(),
            ));
        }
        let env_suite = envelope_cipher_suite(sealed);
        let is_pq = env_suite == Some(CipherSuite::PqHybridMlKem768XChaCha20);
        let (mut key, cached_kp) = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let slot = g.named.get(&clean).ok_or_else(|| {
                DbError::PermissionDenied(format!(
                    "encryption key '{clean}' not found or cryptographically shredded"
                ))
            })?;
            if env_suite != Some(slot.cipher_suite) {
                return Err(DbError::Corruption(format!(
                    "cipher suite downgrade/mismatch for named key '{clean}': key pinned to {}, envelope has {}",
                    slot.cipher_suite.as_str(),
                    env_suite.map_or("UNKNOWN", |s| s.as_str())
                )));
            }
            let k = *slot.keys.get(&kid).ok_or_else(|| {
                DbError::PermissionDenied(format!(
                    "encryption key '{clean}' version {kid} not found or shredded"
                ))
            })?;
            let cached = if is_pq {
                slot.pq_cache.get(&kid).cloned()
            } else {
                None
            };
            (k, cached)
        };
        let bound_aad = named_key_aad(&clean, aad);
        let res = if is_pq {
            let kp = match cached_kp {
                Some(kp) => kp,
                None => self.get_or_cache_named_pq_keypair(&clean, kid, &key)?,
            };
            decrypt_aead_pq_hybrid_with_keypair(&kp, &bound_aad, sealed)
        } else {
            decrypt_aead(&key, &bound_aad, sealed)
        };
        zeroize_bytes(&mut key);
        res
    }

    /// Seal all named KMS keys into an authenticated AEAD vault blob using the master key.
    pub fn export_named_keys_sealed(&self) -> Result<Vec<u8>> {
        use crate::codec::json::JsonValue;
        use std::collections::BTreeMap;
        let payload_json = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let mut root = BTreeMap::new();
            for (name, slot) in &g.named {
                let mut sm = BTreeMap::new();
                sm.insert("active_kid".into(), JsonValue::Int(slot.active_kid as i64));
                sm.insert(
                    "cipher".into(),
                    JsonValue::String(slot.cipher_suite.as_str().into()),
                );
                let mut kmap = BTreeMap::new();
                for (&kid, key_bytes) in &slot.keys {
                    kmap.insert(
                        kid.to_string(),
                        JsonValue::String(crate::codec::base64::hex_encode(key_bytes)),
                    );
                }
                sm.insert("keys".into(), JsonValue::Object(kmap));
                if !slot.kdf.is_empty() {
                    let mut kdf_map = BTreeMap::new();
                    for (&kid, kdf) in &slot.kdf {
                        let mut km = BTreeMap::new();
                        km.insert("algorithm".into(), JsonValue::String(kdf.algorithm.clone()));
                        km.insert("iterations".into(), JsonValue::Int(i64::from(kdf.iterations)));
                        km.insert(
                            "salt_b64".into(),
                            JsonValue::String(crate::codec::base64::base64_encode(&kdf.salt)),
                        );
                        kdf_map.insert(kid.to_string(), JsonValue::Object(km));
                    }
                    sm.insert("kdf".into(), JsonValue::Object(kdf_map));
                }
                root.insert(name.clone(), JsonValue::Object(sm));
            }
            let guarded = ZeroizingJson(JsonValue::Object(root));
            guarded.0.to_canonical_string()
        };
        let mut pt = payload_json.into_bytes();
        let res = self.encrypt(b"trajectdb-kms-named-keys-vault-v1", &pt);
        zeroize_bytes(&mut pt);
        res
    }

    /// Unseal and load named KMS keys from a sealed vault blob using the master key.
    pub fn import_named_keys_sealed(&self, sealed: &[u8]) -> Result<usize> {
        let mut pt = self.decrypt(b"trajectdb-kms-named-keys-vault-v1", sealed)?;
        let parsed = std::str::from_utf8(&pt)
            .map_err(|_| DbError::Corruption("invalid UTF-8 in sealed KMS named-key vault".into()))
            .and_then(crate::codec::json::parse);
        zeroize_bytes(&mut pt);
        let val = ZeroizingJson(parsed?);
        let Some(obj) = val.0.as_object() else {
            return Err(DbError::Corruption(
                "sealed KMS named-key vault must be a JSON object".into(),
            ));
        };
        let mut loaded = HashMap::with_capacity(obj.len());
        for (name, entry) in obj {
            let clean = validate_named_key_name(name)?;
            let active_kid_u64 = entry
                .get("active_kid")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::Corruption("KMS vault entry missing active_kid".into()))?;
            let active_kid = u32::try_from(active_kid_u64).map_err(|_| {
                DbError::Corruption("KMS vault active_kid exceeds u32::MAX".into())
            })?;
            if active_kid == 0 {
                return Err(DbError::Corruption("KMS vault active_kid must be >= 1".into()));
            }
            let cipher_suite = match entry.get("cipher").and_then(|x| x.as_str()) {
                Some(cs) => CipherSuite::parse(cs)?,
                None => CipherSuite::Aes256Gcm,
            };
            let Some(kmap) = entry.get("keys").and_then(|x| x.as_object()) else {
                return Err(DbError::Corruption("KMS vault entry missing keys".into()));
            };
            let mut keys = ZeroizingKeyMap(HashMap::with_capacity(kmap.len()));
            for (ks, kv) in kmap {
                let kid: u32 = ks.parse().map_err(|_| {
                    DbError::Corruption(format!("invalid KMS vault kid '{ks}'"))
                })?;
                if kid == 0 {
                    return Err(DbError::Corruption("KMS vault kid 0 is reserved".into()));
                }
                let hex = kv
                    .as_str()
                    .ok_or_else(|| DbError::Corruption("KMS vault key must be hex string".into()))?;
                let mut raw = crate::codec::base64::hex_decode(hex.trim())?;
                if raw.len() != 32 {
                    zeroize_bytes(&mut raw);
                    return Err(DbError::Corruption("KMS vault key must be 32 bytes".into()));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&raw);
                zeroize_bytes(&mut raw);
                keys.0.insert(kid, arr);
                zeroize_bytes(&mut arr);
            }
            if !keys.0.contains_key(&active_kid) {
                return Err(DbError::Corruption(format!(
                    "KMS vault active_kid {active_kid} missing for '{clean}'"
                )));
            }
            // Optional (TRA-153); vaults written before it have no `kdf` field.
            let mut kdf = HashMap::new();
            if let Some(kdf_val) = entry.get("kdf") {
                let kdf_obj = kdf_val.as_object().ok_or_else(|| {
                    DbError::Corruption("KMS vault kdf must be a JSON object".into())
                })?;
                for (ks, kv) in kdf_obj {
                    let kid: u32 = ks.parse().map_err(|_| {
                        DbError::Corruption(format!("invalid KMS vault kdf kid '{ks}'"))
                    })?;
                    let algorithm = kv
                        .get("algorithm")
                        .and_then(|x| x.as_str())
                        .ok_or_else(|| DbError::Corruption("KMS vault kdf missing algorithm".into()))?
                        .to_string();
                    let iterations = kv
                        .get("iterations")
                        .and_then(|x| x.as_u64())
                        .and_then(|n| u32::try_from(n).ok())
                        .ok_or_else(|| {
                            DbError::Corruption("KMS vault kdf missing iterations".into())
                        })?;
                    let salt = kv
                        .get("salt_b64")
                        .and_then(|x| x.as_str())
                        .ok_or_else(|| DbError::Corruption("KMS vault kdf missing salt_b64".into()))
                        .and_then(|s| {
                            crate::codec::base64::base64_decode(s).map_err(|_| {
                                DbError::Corruption("KMS vault kdf invalid salt_b64".into())
                            })
                        })?;
                    kdf.insert(kid, NamedKeyKdf { algorithm, iterations, salt });
                }
            }
            let finalized_keys = std::mem::take(&mut keys.0);
            loaded.insert(
                clean,
                NamedKeySlot {
                    active_kid,
                    cipher_suite,
                    keys: finalized_keys,
                    pq_cache: HashMap::new(),
                    kdf,
                },
            );
        }
        let count = loaded.len();
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        g.named = loaded;
        Ok(count)
    }

    /// Older library instances opened with DbConfig::encryption_key
    /// derived the audit MAC key from kid 1. Retain that identity across
    /// rotation without exporting a historical storage key.
    pub(crate) fn legacy_audit_mac_key(&self) -> Result<Option<[u8; 32]>> {
        let guard = self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        Ok(guard.keys.get(&1).map(|key| {
            crate::crypto::blake3::hmac_sha256(key, b"trajectdb-siem-audit-mac-key-v2")
        }))
    }

    pub fn active_kid(&self) -> Result<u32> {
        Ok(self
            .inner
            .read()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?
            .active_kid)
    }

    /// Rotate to a new active KEK/master key (`new_kid`) while retaining all previous keys for decryption.
    /// Rejects `new_kid == 0` (reserved for legacy `TAE1`) and rejects overwriting any existing live key ID!
    pub fn rotate(&self, new_kid: u32, new_key: [u8; 32]) -> Result<()> {
        if new_kid == 0 {
            return Err(DbError::InvalidArgument(
                "KMS key ID 0 is reserved for legacy TAE1 envelopes; use kid >= 1".into(),
            ));
        }
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if g.keys.contains_key(&new_kid) {
            return Err(DbError::InvalidArgument(format!(
                "KMS key ID {new_kid} already exists; refusing to overwrite a live key"
            )));
        }
        g.keys.insert(new_kid, new_key);
        g.active_kid = new_kid;
        g.master_configured = true;
        Ok(())
    }

    /// Retire/revoke an old key ID (cannot retire the currently active key!).
    pub fn retire_key(&self, kid: u32) -> Result<bool> {
        let mut g = self
            .inner
            .write()
            .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
        if g.active_kid == kid {
            return Err(DbError::InvalidArgument(
                "cannot retire currently active KMS key; rotate to a new key first".into(),
            ));
        }
        g.pq_cache.remove(&kid);
        if let Some(mut old) = g.keys.remove(&kid) {
            zeroize_bytes(&mut old);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Encrypt under the current `active_kid` using the configured `CipherSuite`
    /// (`TAE2` for default `Aes256Gcm`, `TAE3` for agile suites).
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let (kid, suite, mut key, cached_kp) = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let k = *g
                .keys
                .get(&g.active_kid)
                .ok_or_else(|| DbError::Corruption("active KMS key missing or locked".into()))?;
            let cached = if g.cipher_suite == CipherSuite::PqHybridMlKem768XChaCha20 {
                g.pq_cache.get(&g.active_kid).cloned()
            } else {
                None
            };
            (g.active_kid, g.cipher_suite, k, cached)
        };
        let res = if suite == CipherSuite::Aes256Gcm {
            encrypt_aead_with_kid(kid, &key, aad, plaintext)
        } else if suite == CipherSuite::PqHybridMlKem768XChaCha20 {
            let kp = match cached_kp {
                Some(kp) => kp,
                None => self.get_or_cache_master_pq_keypair(kid, &key)?,
            };
            encrypt_aead_pq_hybrid_with_keypair(kid, &kp, aad, plaintext)
        } else {
            encrypt_aead_with_suite(kid, suite, &key, aad, plaintext)
        };
        zeroize_bytes(&mut key);
        res
    }

    /// Write the AEAD envelope header first, serialize plaintext directly after it, and encrypt
    /// in-place in the same buffer for the default `TAE2` AES-256-GCM suite (eliminating extra
    /// full-payload copies for large secondary indexes). Falls back cleanly for `TAE3` suites.
    pub fn encrypt_with_writer<F>(&self, aad: &[u8], write_plaintext: F) -> Result<Vec<u8>>
    where
        F: FnOnce(&mut Vec<u8>) -> Result<()>,
    {
        let (kid, suite, mut key, cached_kp) = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let k = *g
                .keys
                .get(&g.active_kid)
                .ok_or_else(|| DbError::Corruption("active KMS key missing or locked".into()))?;
            let cached = if g.cipher_suite == CipherSuite::PqHybridMlKem768XChaCha20 {
                g.pq_cache.get(&g.active_kid).cloned()
            } else {
                None
            };
            (g.active_kid, g.cipher_suite, k, cached)
        };
        let res = if suite == CipherSuite::Aes256Gcm {
            let nonce_bytes = match csprng_96bit_nonce() {
                Ok(n) => n,
                Err(e) => {
                    zeroize_bytes(&mut key);
                    return Err(e);
                }
            };
            let mut dek = hkdf_derive_256(&key, &nonce_bytes, b"trajectdb-tae2-aes256gcm");
            let cipher_res = Aes256Gcm::new_from_slice(&dek);
            zeroize_bytes(&mut dek);
            let cipher = match cipher_res {
                Ok(c) => c,
                Err(e) => {
                    zeroize_bytes(&mut key);
                    return Err(DbError::Corruption(format!("AES-256-GCM init failed: {e}")));
                }
            };
            let mut full_aad = Vec::with_capacity(8 + aad.len());
            full_aad.extend_from_slice(AEAD_MAGIC_V2);
            full_aad.extend_from_slice(&kid.to_le_bytes());
            full_aad.extend_from_slice(aad);

            let mut buf = Vec::with_capacity(TAE2_HEADER_LEN);
            buf.extend_from_slice(AEAD_MAGIC_V2);
            buf.extend_from_slice(&kid.to_le_bytes());
            buf.extend_from_slice(&nonce_bytes);
            if let Err(e) = write_plaintext(&mut buf) {
                zeroize_bytes(&mut buf);
                zeroize_bytes(&mut key);
                return Err(e);
            }
            let nonce = Nonce::from_slice(&nonce_bytes);
            let tag = match cipher.encrypt_in_place_detached(
                nonce,
                &full_aad,
                &mut buf[TAE2_HEADER_LEN..],
            ) {
                Ok(t) => t,
                Err(_) => {
                    zeroize_bytes(&mut buf);
                    zeroize_bytes(&mut key);
                    return Err(DbError::Corruption("AES-256-GCM encryption failed".into()));
                }
            };
            buf.extend_from_slice(&tag);
            Ok(buf)
        } else {
            let mut plain = Vec::new();
            if let Err(e) = write_plaintext(&mut plain) {
                zeroize_bytes(&mut plain);
                zeroize_bytes(&mut key);
                return Err(e);
            }
            let r = if suite == CipherSuite::PqHybridMlKem768XChaCha20 {
                let kp = match cached_kp {
                    Some(kp) => kp,
                    None => match self.get_or_cache_master_pq_keypair(kid, &key) {
                        Ok(kp) => kp,
                        Err(e) => {
                            zeroize_bytes(&mut plain);
                            zeroize_bytes(&mut key);
                            return Err(e);
                        }
                    },
                };
                encrypt_aead_pq_hybrid_with_keypair(kid, &kp, aad, &plain)
            } else {
                encrypt_aead_with_suite(kid, suite, &key, aad, &plain)
            };
            zeroize_bytes(&mut plain);
            r
        };
        zeroize_bytes(&mut key);
        res
    }

    /// Wrap an optional static 32-byte key into a `KeyRing` with `kid = 1`.
    pub fn from_optional_key(key: Option<[u8; 32]>) -> Option<Self> {
        key.map(|k| Self::new(1, k))
    }

    /// Parse a KMS key ring from either a 64-char hex 256-bit key (assigned `kid = 1`)
    /// OR a JSON multi-key spec `{"active_kid": 2, "cipher_suite": "CASCADE_AES_XCHACHA", "keys": {"1": "<64-hex>", "2": "<64-hex>"}}`.
    pub fn parse_spec(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.starts_with('{') {
            let v = ZeroizingJson(crate::codec::json::parse(trimmed)?);
            let active_kid = v
                .0
                .get("active_kid")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::InvalidArgument("KMS JSON missing active_kid".into()))?
                as u32;
            if active_kid == 0 {
                return Err(DbError::InvalidArgument("KMS active_kid must be >= 1".into()));
            }
            let cipher_suite = match v
                .0
                .get("cipher_suite")
                .or_else(|| v.0.get("cipher"))
                .and_then(|x| x.as_str())
            {
                Some(cs) => CipherSuite::parse(cs)?,
                None => CipherSuite::Aes256Gcm,
            };
            let Some(crate::codec::json::JsonValue::Object(kmap)) = v.0.get("keys") else {
                return Err(DbError::InvalidArgument("KMS JSON missing keys map".into()));
            };
            let mut keys = ZeroizingKeyMap(HashMap::new());
            for (ks, kv) in kmap {
                let kid: u32 = ks.parse().map_err(|_| {
                    DbError::InvalidArgument(format!("invalid KMS key id '{ks}'"))
                })?;
                if kid == 0 {
                    return Err(DbError::InvalidArgument("KMS key id 0 is reserved".into()));
                }
                let hex = kv
                    .as_str()
                    .ok_or_else(|| DbError::InvalidArgument("KMS key value must be hex string".into()))?;
                let mut bytes = crate::codec::base64::hex_decode(hex.trim())?;
                if bytes.len() != 32 {
                    zeroize_bytes(&mut bytes);
                    return Err(DbError::InvalidArgument(format!(
                        "KMS key {kid} must be 32 bytes (64 hex chars), got {}",
                        bytes.len()
                    )));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                zeroize_bytes(&mut bytes);
                keys.0.insert(kid, arr);
                zeroize_bytes(&mut arr);
            }
            if !keys.0.contains_key(&active_kid) {
                return Err(DbError::InvalidArgument(format!(
                    "KMS active_kid {active_kid} not present in keys map"
                )));
            }
            let finalized_keys = std::mem::take(&mut keys.0);
            return Ok(Self {
                inner: Arc::new(RwLock::new(KeyRingInner {
                    active_kid,
                    master_configured: true,
                    cipher_suite,
                    keys: finalized_keys,
                    pq_cache: HashMap::new(),
                    named: HashMap::new(),
                })),
            });
        }
        let mut raw = crate::codec::base64::hex_decode(trimmed)?;
        if raw.len() != 32 {
            zeroize_bytes(&mut raw);
            return Err(DbError::InvalidArgument(format!(
                "KMS hex key must be 32 bytes (64 hex chars), got {}",
                raw.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        zeroize_bytes(&mut raw);
        Ok(Self::new(1, arr))
    }

    /// Load a KMS key ring from a mounted Kubernetes Secret file.
    pub fn from_file(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let mut text = std::fs::read_to_string(path)?;
        let res = Self::parse_spec(&text);
        // SAFETY: replacing UTF-8 bytes with 0x00 preserves UTF-8 validity before drop.
        unsafe { zeroize_bytes(text.as_bytes_mut()) };
        res
    }

    /// Decrypt any `TAE3`, `TAE2`, or legacy `TAE1` envelope using the exact `kid` & `CipherSuite`
    /// stored in its header!
    pub fn decrypt(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        let is_legacy_tae1 = sealed.len() >= 4 + 16 + 32 && &sealed[0..4] == AEAD_MAGIC_V1;
        let kid = envelope_key_id(sealed)
            .ok_or_else(|| DbError::Corruption("invalid AEAD envelope header".into()))?;
        if kid == 0 && !is_legacy_tae1 {
            return Err(DbError::Corruption(
                "TAE2/TAE3 envelopes require kid >= 1 (kid 0 is reserved for legacy TAE1)".into(),
            ));
        }
        let is_pq = envelope_cipher_suite(sealed) == Some(CipherSuite::PqHybridMlKem768XChaCha20);
        let (mut key, cached_kp) = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if is_legacy_tae1 {
                // Legacy TAE1 envelope -> try kid 1 or active_kid
                let k = *g
                    .keys
                    .get(&1)
                    .or_else(|| g.keys.get(&g.active_kid))
                    .ok_or_else(|| {
                        DbError::Corruption("no KMS key available for legacy TAE1".into())
                    })?;
                (k, None)
            } else {
                let k = *g.keys.get(&kid).ok_or_else(|| {
                    DbError::Corruption(format!("KMS key_id {kid} not found in KeyRing (or locked)"))
                })?;
                let cached = if is_pq {
                    g.pq_cache.get(&kid).cloned()
                } else {
                    None
                };
                (k, cached)
            }
        };
        let res = if is_pq {
            let kp = match cached_kp {
                Some(kp) => kp,
                None => self.get_or_cache_master_pq_keypair(kid, &key)?,
            };
            decrypt_aead_pq_hybrid_with_keypair(&kp, aad, sealed)
        } else {
            decrypt_aead(&key, aad, sealed)
        };
        zeroize_bytes(&mut key);
        res
    }

    /// Decrypt an owned AEAD envelope, decrypting `TAE2` in-place to avoid holding both
    /// ciphertext and plaintext simultaneously and freeing `sealed` immediately for all other suites.
    pub fn decrypt_owned(&self, aad: &[u8], mut sealed: Vec<u8>) -> Result<Vec<u8>> {
        if sealed.len() >= TAE2_MIN_LEN && &sealed[0..4] == AEAD_MAGIC_V2 {
            let kid = u32::from_le_bytes(sealed[4..8].try_into().unwrap());
            if kid == 0 {
                zeroize_bytes(&mut sealed);
                return Err(DbError::Corruption(
                    "TAE2 envelope requires kid >= 1 (kid 0 is reserved for legacy TAE1)".into(),
                ));
            }
            let mut key = {
                let g = self
                    .inner
                    .read()
                    .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
                *g.keys.get(&kid).ok_or_else(|| {
                    DbError::Corruption(format!("KMS key_id {kid} not found in KeyRing (or locked)"))
                })?
            };
            let nonce_bytes: [u8; 12] = sealed[8..20].try_into().unwrap();
            let mut dek = hkdf_derive_256(&key, &nonce_bytes, b"trajectdb-tae2-aes256gcm");
            zeroize_bytes(&mut key);
            let cipher_res = Aes256Gcm::new_from_slice(&dek);
            zeroize_bytes(&mut dek);
            let cipher = cipher_res
                .map_err(|e| DbError::Corruption(format!("AES-256-GCM init failed: {e}")))?;

            let mut full_aad = Vec::with_capacity(8 + aad.len());
            full_aad.extend_from_slice(AEAD_MAGIC_V2);
            full_aad.extend_from_slice(&kid.to_le_bytes());
            full_aad.extend_from_slice(aad);

            let ct_end = sealed.len() - 16;
            let tag_bytes: [u8; 16] = sealed[ct_end..].try_into().unwrap();
            let tag = aes_gcm::Tag::from_slice(&tag_bytes);
            if cipher
                .decrypt_in_place_detached(
                    Nonce::from_slice(&nonce_bytes),
                    &full_aad,
                    &mut sealed[TAE2_HEADER_LEN..ct_end],
                    tag,
                )
                .is_err()
            {
                zeroize_bytes(&mut sealed);
                return Err(DbError::Corruption(
                    "AES-256-GCM authentication tag mismatch (tampering, wrong AAD, or wrong key)"
                        .into(),
                ));
            }
            let plain_len = ct_end - TAE2_HEADER_LEN;
            sealed.copy_within(TAE2_HEADER_LEN..ct_end, 0);
            let total_len = sealed.len();
            zeroize_bytes(&mut sealed[plain_len..total_len]);
            sealed.truncate(plain_len);
            return Ok(sealed);
        }
        let res = self.decrypt(aad, &sealed);
        drop(sealed);
        res
    }

    /// Wrap a per-file Data Encryption Key (DEK) with the active KEK (envelope encryption pattern).
    pub fn wrap_dek(&self, dek: &[u8; 32], context: &[u8]) -> Result<Vec<u8>> {
        self.encrypt(context, dek)
    }

    /// Unwrap a previously wrapped 256-bit DEK.
    pub fn unwrap_dek(&self, wrapped: &[u8], context: &[u8]) -> Result<[u8; 32]> {
        let mut raw = self.decrypt(context, wrapped)?;
        if raw.len() != 32 {
            zeroize_bytes(&mut raw);
            return Err(DbError::Corruption("unwrapped DEK has invalid length".into()));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&raw);
        zeroize_bytes(&mut raw);
        Ok(dek)
    }

    /// Re-encrypt an envelope from an older key ID or cipher suite onto the current active key ID & cipher suite.
    pub fn rewrap_envelope(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        let mut pt = self.decrypt(aad, sealed)?;
        let res = self.encrypt(aad, &pt);
        zeroize_bytes(&mut pt);
        res
    }
}

struct ZeroizingKeyMap(HashMap<u32, [u8; 32]>);

impl Drop for ZeroizingKeyMap {
    fn drop(&mut self) {
        for key in self.0.values_mut() {
            zeroize_bytes(key);
        }
    }
}

fn zeroize_json_value(v: &mut crate::codec::json::JsonValue) {
    use crate::codec::json::JsonValue;
    match v {
        JsonValue::String(s) => {
            // SAFETY: Overwriting every byte with 0x00 (ASCII NUL) preserves UTF-8 validity.
            unsafe { zeroize_bytes(s.as_bytes_mut()) };
        }
        JsonValue::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_json_value(item);
            }
        }
        JsonValue::Object(map) => {
            for val in map.values_mut() {
                zeroize_json_value(val);
            }
        }
        _ => {}
    }
}

struct ZeroizingJson(crate::codec::json::JsonValue);

impl Drop for ZeroizingJson {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

// ---- Legacy TAE1 decryptor for seamless migration compatibility ----

fn legacy_derive_subkey(master_key: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-aead-v2-subkey:");
    h.update(&(domain.len() as u32).to_le_bytes());
    h.update(domain);
    h.update(master_key);
    h.finalize()
}

fn legacy_keystream_xor(enc_key: &[u8; 32], nonce: &[u8; 16], input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; input.len()];
    let mut block_idx = 0u64;
    let mut offset = 0usize;
    while offset < input.len() {
        let mut h = Blake3Hasher::new();
        h.update(b"trajectdb-aead-v2-ks:");
        h.update(enc_key);
        h.update(nonce);
        h.update(&block_idx.to_le_bytes());
        let mask = h.finalize();
        let take = (input.len() - offset).min(32);
        for i in 0..take {
            out[offset + i] = input[offset + i] ^ mask[i];
        }
        offset += take;
        block_idx += 1;
    }
    out
}

fn legacy_compute_mac(
    mac_key: &[u8; 32],
    nonce: &[u8; 16],
    aad: &[u8],
    ciphertext: &[u8],
) -> [u8; 32] {
    let mut h = Blake3Hasher::new();
    h.update(b"trajectdb-aead-v2-mac:");
    h.update(mac_key);
    h.update(nonce);
    h.update(&(aad.len() as u64).to_le_bytes());
    h.update(aad);
    h.update(&(ciphertext.len() as u64).to_le_bytes());
    h.update(ciphertext);
    h.finalize()
}

#[inline(never)]
fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= std::hint::black_box(a[i] ^ b[i]);
    }
    std::hint::black_box(diff) == 0
}

fn decrypt_legacy_tae1(master_key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    let nonce: [u8; 16] = sealed[4..20].try_into().unwrap();
    let ct_end = sealed.len() - 32;
    let ciphertext = &sealed[20..ct_end];
    let tag: [u8; 32] = sealed[ct_end..].try_into().unwrap();

    let mut enc_key = legacy_derive_subkey(master_key, b"enc");
    let mut mac_key = legacy_derive_subkey(master_key, b"mac");
    let expected = legacy_compute_mac(&mac_key, &nonce, aad, ciphertext);
    zeroize_bytes(&mut mac_key);
    if !ct_eq_32(&expected, &tag) {
        zeroize_bytes(&mut enc_key);
        return Err(DbError::Corruption(
            "legacy TAE1 AEAD authentication tag mismatch".into(),
        ));
    }
    let pt = legacy_keystream_xor(&enc_key, &nonce, ciphertext);
    zeroize_bytes(&mut enc_key);
    Ok(pt)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A vault-only ring is told apart from a locked master ring, and stops being vault-only for
    /// every clone once a master key is restored into it.
    #[test]
    fn vault_only_ring_is_told_apart_from_a_locked_master() {
        let vault = KeyRing::new_named_vault_only();
        vault.register_named_key("column_key", [4; 32]).unwrap();
        let clone = vault.clone();
        assert!(vault.is_vault_only());
        assert!(!vault.has_master_key() && !vault.is_master_locked());
        vault.lock_and_zeroize().unwrap();
        assert!(vault.is_vault_only(), "locking a vault-only ring keeps it vault-only");
        vault.restore_master_key(1, [5; 32]).unwrap();
        assert!(!clone.is_vault_only(), "a restored master key applies to every clone");
        assert!(clone.has_master_key());

        let master = KeyRing::new(1, [6; 32]);
        assert!(!master.is_vault_only());
        master.lock_and_zeroize().unwrap();
        assert!(master.is_master_locked());
        assert!(!master.is_vault_only(), "a locked master ring is not vault-only");
    }

    #[test]
    fn tra16_concurrent_handles_cannot_use_staged_versions() {
        let ring = KeyRing::new(1, [1; 32]);
        let observer = ring.clone();
        for rotate in [false, true] {
            if rotate {
                ring.register_named_key("sample", [2; 32]).unwrap();
            }
            let result = ring.commit_named_key_change(
                |staged| {
                    if rotate {
                        staged.rotate_named_key("sample", [3; 32])
                    } else {
                        staged.register_named_key("sample", [2; 32])
                    }
                },
                |staged| {
                    let next = staged.list_named_keys()?[0].active_kid;
                    assert_eq!(next, if rotate { 2 } else { 1 });
                    // Probe the identical lock taken by lookups and column writers
                    // while the durable commit is still outstanding.
                    std::thread::scope(|scope| {
                        scope.spawn(|| {
                            assert!(matches!(
                                observer.inner.try_read(),
                                Err(std::sync::TryLockError::WouldBlock)
                            ));
                        });
                    });
                    Err(DbError::Storage("synthetic persistence failure".into()))
                },
            );
            assert!(matches!(result, Err(DbError::Storage(_))));
            let keys = observer.list_named_keys().unwrap();
            assert_eq!(keys.len(), usize::from(rotate));
            if rotate {
                assert_eq!(keys[0].active_kid, 1);
            }
        }
    }

    #[test]
    fn test_aead_encrypt_decrypt_and_tamper_rejection() {
        let key = derive_key_from_secret("frontier-lab-kms-root-key");
        let pt = b"Confidential agent trajectory with PII & proprietary weights";
        let aad = b"tenant=openai:seg=42";
        let sealed = encrypt_aead(&key, aad, pt).unwrap();
        assert_eq!(&sealed[0..4], b"TAE2");
        assert_ne!(&sealed[20..20 + pt.len()], pt);

        // Two encryptions of identical plaintext MUST use distinct random CSPRNG nonces!
        let sealed2 = encrypt_aead(&key, aad, pt).unwrap();
        assert_ne!(&sealed[8..20], &sealed2[8..20]);

        let dec = decrypt_aead(&key, aad, &sealed).unwrap();
        assert_eq!(dec, pt);

        // Empty plaintext boundary
        let empty_sealed = encrypt_aead(&key, aad, b"").unwrap();
        assert_eq!(empty_sealed.len(), TAE2_MIN_LEN);
        assert_eq!(decrypt_aead(&key, aad, &empty_sealed).unwrap(), b"");

        // Truncated envelopes must fail
        assert!(decrypt_aead(&key, aad, &empty_sealed[..TAE2_MIN_LEN - 1]).is_err());
        assert!(decrypt_aead(&key, aad, b"TAE2").is_err());

        // Tampering with key_id in header must fail GCM auth!
        let mut tampered_kid = sealed.clone();
        tampered_kid[4] ^= 0x01;
        assert!(decrypt_aead(&key, aad, &tampered_kid).is_err());

        // Wrong AAD must fail
        assert!(decrypt_aead(&key, b"tenant=other:seg=42", &sealed).is_err());

        // Single bit-flip in ciphertext must fail authentication
        let mut tampered = sealed.clone();
        tampered[25] ^= 0x01;
        assert!(decrypt_aead(&key, aad, &tampered).is_err());

        // Wrong key must fail authentication
        let wrong_key = derive_key_from_secret("wrong-key");
        assert!(decrypt_aead(&wrong_key, aad, &sealed).is_err());

        // KeyRing live rotation & DEK envelope wrapping!
        let k1 = generate_random_key().unwrap();
        let k2 = generate_random_key().unwrap();
        let kr = KeyRing::new(1, k1);
        let c1 = kr.encrypt(b"seg:1", b"epoch-1-data").unwrap();
        assert_eq!(envelope_key_id(&c1), Some(1));

        kr.rotate(2, k2).unwrap();
        let c2 = kr.encrypt(b"seg:2", b"epoch-2-data").unwrap();
        assert_eq!(envelope_key_id(&c2), Some(2));
        // Both old & new envelopes decrypt transparently!
        assert_eq!(kr.decrypt(b"seg:1", &c1).unwrap(), b"epoch-1-data");
        assert_eq!(kr.decrypt(b"seg:2", &c2).unwrap(), b"epoch-2-data");

        // Rewrap old envelope onto kid=2 and retire kid=1!
        let c1_rewrapped = kr.rewrap_envelope(b"seg:1", &c1).unwrap();
        assert_eq!(envelope_key_id(&c1_rewrapped), Some(2));
        assert!(kr.retire_key(1).unwrap());
        assert!(kr.decrypt(b"seg:1", &c1).is_err());
        assert_eq!(kr.decrypt(b"seg:1", &c1_rewrapped).unwrap(), b"epoch-1-data");

        // DEK wrapping roundtrip
        let file_dek = generate_random_key().unwrap();
        let wrapped = kr.wrap_dek(&file_dek, b"file:seg_000001.tseg").unwrap();
        assert_eq!(
            kr.unwrap_dek(&wrapped, b"file:seg_000001.tseg").unwrap(),
            file_dek
        );
    }

    #[test]
    fn test_keyring_encrypt_with_writer_and_decrypt_owned() {
        let key = generate_random_key().unwrap();
        let kr = KeyRing::new(1, key);
        let payload = b"in-place THN4 vector payload with exact bytes";
        let aad = b"trajectdb:idx:hnsw";

        let sealed = kr
            .encrypt_with_writer(aad, |buf| {
                buf.extend_from_slice(payload);
                Ok(())
            })
            .unwrap();
        assert!(is_aead_envelope(&sealed));
        assert_eq!(kr.decrypt(aad, &sealed).unwrap(), payload);
        assert_eq!(kr.decrypt_owned(aad, sealed.clone()).unwrap(), payload);

        let mut tampered = sealed.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0x01;
        assert!(kr.decrypt_owned(aad, tampered).is_err());
        assert!(kr.decrypt_owned(b"wrong-aad", sealed).is_err());

        let sealed2 = kr.encrypt(aad, payload).unwrap();
        assert_eq!(kr.decrypt_owned(aad, sealed2).unwrap(), payload);

        let kr_xc = KeyRing::new(1, key).with_cipher_suite(CipherSuite::XChaCha20Poly1305);
        let sealed_xc = kr_xc
            .encrypt_with_writer(aad, |buf| {
                buf.extend_from_slice(payload);
                Ok(())
            })
            .unwrap();
        assert!(is_aead_envelope(&sealed_xc));
        assert_eq!(kr_xc.decrypt_owned(aad, sealed_xc).unwrap(), payload);
    }
}
