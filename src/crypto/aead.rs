//! Production Audited Authenticated Encryption (AEAD) & KMS Envelope KeyRing.
//!
//! - Primary format (`TAE2`): **NIST SP 800-38D AES-256-GCM** (`aes-gcm` crate) with
//!   **HKDF-SHA256** per-domain DEK derivation, OS CSPRNG 96-bit nonces (`getrandom`),
//!   and explicit 32-bit Key IDs (`kid`) enabling zero-downtime live KMS key rotation!
//!   Wire format: `[magic: b"TAE2"][kid: 4B LE][nonce: 12B][ciphertext + 16B GCM tag]`.
//! - Legacy compatibility (`TAE1`): transparently verifies and decrypts legacy BLAKE3-AEAD envelopes.

use std::collections::HashMap;
use std::sync::{Arc, RwLock};

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;

use crate::crypto::blake3::Blake3Hasher;
use crate::error::{DbError, Result};

const AEAD_MAGIC_V1: &[u8; 4] = b"TAE1";
const AEAD_MAGIC_V2: &[u8; 4] = b"TAE2";
const TAE2_HEADER_LEN: usize = 4 + 4 + 12; // magic + kid + 96-bit nonce
const TAE2_MIN_LEN: usize = TAE2_HEADER_LEN + 16; // + 128-bit GCM auth tag

fn csprng_96bit_nonce() -> Result<[u8; 12]> {
    let mut nonce = [0u8; 12];
    getrandom::getrandom(&mut nonce).map_err(|e| {
        DbError::Io(std::io::Error::other(format!(
            "OS CSPRNG getrandom failed for AES-256-GCM nonce: {e}"
        )))
    })?;
    Ok(nonce)
}

/// Derive a domain-separated 256-bit AES-GCM subkey using standard RFC 5869 HKDF-SHA256.
fn hkdf_derive_256(master_key: &[u8; 32], salt: &[u8], info: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), master_key);
    let mut okm = [0u8; 32];
    hk.expand(info, &mut okm)
        .expect("32-byte HKDF-SHA256 output length is always valid");
    okm
}

/// Derive a 32-byte master key from a passphrase/KMS secret with an explicit salt via HKDF-SHA256.
pub fn derive_key_with_salt(secret: &str, salt: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(salt), secret.as_bytes());
    let mut okm = [0u8; 32];
    hk.expand(b"trajectdb-kms-master-v2", &mut okm)
        .expect("32-byte HKDF-SHA256 expand valid");
    okm
}

/// Derive a deterministic 32-byte master key from a KMS secret string via HKDF-SHA256.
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

/// Returns true if `bytes` carries a recognized TrajectDB AEAD envelope (`TAE2` AES-256-GCM or legacy `TAE1`).
pub fn is_aead_envelope(bytes: &[u8]) -> bool {
    (bytes.len() >= TAE2_MIN_LEN && &bytes[0..4] == AEAD_MAGIC_V2)
        || (bytes.len() >= 4 + 16 + 32 && &bytes[0..4] == AEAD_MAGIC_V1)
}

/// Extract the 32-bit KMS Key ID (`kid`) from a `TAE2` envelope (returns `Some(0)` for legacy `TAE1`).
pub fn envelope_key_id(bytes: &[u8]) -> Option<u32> {
    if bytes.len() >= TAE2_MIN_LEN && &bytes[0..4] == AEAD_MAGIC_V2 {
        Some(u32::from_le_bytes(bytes[4..8].try_into().unwrap()))
    } else if bytes.len() >= 4 + 16 + 32 && &bytes[0..4] == AEAD_MAGIC_V1 {
        Some(0)
    } else {
        None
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
    let dek = hkdf_derive_256(master_key, &nonce_bytes, b"trajectdb-tae2-aes256gcm");
    let cipher = Aes256Gcm::new_from_slice(&dek)
        .map_err(|e| DbError::Corruption(format!("AES-256-GCM init failed: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);

    // Bind magic + kid + caller AAD into GCM authenticated additional data so kid cannot be tampered!
    let mut full_aad = Vec::with_capacity(8 + aad.len());
    full_aad.extend_from_slice(AEAD_MAGIC_V2);
    full_aad.extend_from_slice(&kid.to_le_bytes());
    full_aad.extend_from_slice(aad);

    let ct_and_tag = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &full_aad,
            },
        )
        .map_err(|_| DbError::Corruption("AES-256-GCM encryption failed".into()))?;

    let mut out = Vec::with_capacity(TAE2_HEADER_LEN + ct_and_tag.len());
    out.extend_from_slice(AEAD_MAGIC_V2);
    out.extend_from_slice(&kid.to_le_bytes());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct_and_tag);
    Ok(out)
}

/// Verify authentication tag & decrypt `TAE2` (NIST AES-256-GCM) or legacy `TAE1` envelope.
pub fn decrypt_aead(master_key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    if sealed.len() >= TAE2_MIN_LEN && &sealed[0..4] == AEAD_MAGIC_V2 {
        let kid = u32::from_le_bytes(sealed[4..8].try_into().unwrap());
        let nonce_bytes: [u8; 12] = sealed[8..20].try_into().unwrap();
        let ct_and_tag = &sealed[20..];

        let dek = hkdf_derive_256(master_key, &nonce_bytes, b"trajectdb-tae2-aes256gcm");
        let cipher = Aes256Gcm::new_from_slice(&dek)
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
            "invalid AEAD envelope (expected TAE2 AES-256-GCM or TAE1)".into(),
        ))
    }
}

/// Thread-safe KMS Envelope `KeyRing` supporting zero-downtime live key rotation and DEK wrapping.
/// - All new writes encrypt under `active_kid` using NIST AES-256-GCM (`TAE2`).
/// - Reads look up the exact `kid` embedded in each envelope header, seamlessly decrypting
///   historical segments/WAL frames encrypted under older rotated keys!
#[derive(Clone)]
pub struct KeyRing {
    inner: Arc<RwLock<KeyRingInner>>,
}

struct KeyRingInner {
    active_kid: u32,
    keys: HashMap<u32, [u8; 32]>,
}

impl std::fmt::Debug for KeyRing {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let (active, count) = self
            .inner
            .read()
            .map(|g| (g.active_kid, g.keys.len()))
            .unwrap_or((0, 0));
        f.debug_struct("KeyRing")
            .field("active_kid", &active)
            .field("key_count", &count)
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
                keys,
            })),
        }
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
        Ok(g.keys.remove(&kid).is_some())
    }

    /// Encrypt under the current `active_kid` using NIST AES-256-GCM (`TAE2`).
    pub fn encrypt(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
        let (kid, key) = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            let k = *g
                .keys
                .get(&g.active_kid)
                .ok_or_else(|| DbError::Corruption("active KMS key missing".into()))?;
            (g.active_kid, k)
        };
        encrypt_aead_with_kid(kid, &key, aad, plaintext)
    }

    /// Wrap an optional static 32-byte key into a `KeyRing` with `kid = 1`.
    pub fn from_optional_key(key: Option<[u8; 32]>) -> Option<Self> {
        key.map(|k| Self::new(1, k))
    }

    /// Parse a KMS key ring from either a 64-char hex 256-bit key (assigned `kid = 1`)
    /// OR a JSON multi-key spec `{"active_kid": 2, "keys": {"1": "<64-hex>", "2": "<64-hex>"}}`.
    pub fn parse_spec(spec: &str) -> Result<Self> {
        let trimmed = spec.trim();
        if trimmed.starts_with('{') {
            let v = crate::codec::json::parse(trimmed)?;
            let active_kid = v
                .get("active_kid")
                .and_then(|x| x.as_u64())
                .ok_or_else(|| DbError::InvalidArgument("KMS JSON missing active_kid".into()))?
                as u32;
            if active_kid == 0 {
                return Err(DbError::InvalidArgument("KMS active_kid must be >= 1".into()));
            }
            let Some(crate::codec::json::JsonValue::Object(kmap)) = v.get("keys") else {
                return Err(DbError::InvalidArgument("KMS JSON missing keys map".into()));
            };
            let mut keys = HashMap::new();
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
                let bytes = crate::codec::base64::hex_decode(hex.trim())?;
                if bytes.len() != 32 {
                    return Err(DbError::InvalidArgument(format!(
                        "KMS key {kid} must be 32 bytes (64 hex chars), got {}",
                        bytes.len()
                    )));
                }
                let mut arr = [0u8; 32];
                arr.copy_from_slice(&bytes);
                keys.insert(kid, arr);
            }
            if !keys.contains_key(&active_kid) {
                return Err(DbError::InvalidArgument(format!(
                    "KMS active_kid {active_kid} not present in keys map"
                )));
            }
            return Ok(Self {
                inner: Arc::new(RwLock::new(KeyRingInner { active_kid, keys })),
            });
        }
        let raw = crate::codec::base64::hex_decode(trimmed)?;
        if raw.len() != 32 {
            return Err(DbError::InvalidArgument(format!(
                "KMS hex key must be 32 bytes (64 hex chars), got {}",
                raw.len()
            )));
        }
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&raw);
        Ok(Self::new(1, arr))
    }

    /// Load a KMS key ring from a mounted Kubernetes Secret file.
    pub fn from_file(path: impl AsRef<std::path::Path>) -> Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Self::parse_spec(&text)
    }

    /// Decrypt any `TAE2` envelope using the exact `kid` stored in its header,
    /// or legacy `TAE1` envelope using key `1` (or active key).
    pub fn decrypt(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        let kid = envelope_key_id(sealed)
            .ok_or_else(|| DbError::Corruption("invalid AEAD envelope header".into()))?;
        let key = {
            let g = self
                .inner
                .read()
                .map_err(|e| DbError::LockPoisoned(e.to_string()))?;
            if kid == 0 {
                // Legacy TAE1 envelope -> try kid 1 or active_kid
                *g.keys
                    .get(&1)
                    .or_else(|| g.keys.get(&g.active_kid))
                    .ok_or_else(|| DbError::Corruption("no KMS key available for legacy TAE1".into()))?
            } else {
                *g.keys.get(&kid).ok_or_else(|| {
                    DbError::Corruption(format!("KMS key_id {kid} not found in KeyRing"))
                })?
            }
        };
        decrypt_aead(&key, aad, sealed)
    }

    /// Wrap a per-file Data Encryption Key (DEK) with the active KEK (envelope encryption pattern).
    pub fn wrap_dek(&self, dek: &[u8; 32], context: &[u8]) -> Result<Vec<u8>> {
        self.encrypt(context, dek)
    }

    /// Unwrap a previously wrapped 256-bit DEK.
    pub fn unwrap_dek(&self, wrapped: &[u8], context: &[u8]) -> Result<[u8; 32]> {
        let raw = self.decrypt(context, wrapped)?;
        if raw.len() != 32 {
            return Err(DbError::Corruption("unwrapped DEK has invalid length".into()));
        }
        let mut dek = [0u8; 32];
        dek.copy_from_slice(&raw);
        Ok(dek)
    }

    /// Re-encrypt an envelope from an older key ID onto the current active key ID without exposing plaintext.
    pub fn rewrap_envelope(&self, aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        let pt = self.decrypt(aad, sealed)?;
        self.encrypt(aad, &pt)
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

fn ct_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for i in 0..32 {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

fn decrypt_legacy_tae1(master_key: &[u8; 32], aad: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
    let nonce: [u8; 16] = sealed[4..20].try_into().unwrap();
    let ct_end = sealed.len() - 32;
    let ciphertext = &sealed[20..ct_end];
    let tag: [u8; 32] = sealed[ct_end..].try_into().unwrap();

    let enc_key = legacy_derive_subkey(master_key, b"enc");
    let mac_key = legacy_derive_subkey(master_key, b"mac");
    let expected = legacy_compute_mac(&mac_key, &nonce, aad, ciphertext);
    if !ct_eq_32(&expected, &tag) {
        return Err(DbError::Corruption(
            "legacy TAE1 AEAD authentication tag mismatch".into(),
        ));
    }
    Ok(legacy_keystream_xor(&enc_key, &nonce, ciphertext))
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
