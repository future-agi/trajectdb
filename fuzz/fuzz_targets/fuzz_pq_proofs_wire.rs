#![no_main]
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use trajectdb::crypto::aead::{
    decrypt_aead, decrypt_aead_pq_hybrid_with_keypair, envelope_cipher_suite, envelope_kdf_suite,
    envelope_key_id, is_aead_envelope, PqHybridKeyPair,
};
use trajectdb::crypto::ed25519::{ed25519_verify, Ed25519VerifyingKey};
use trajectdb::crypto::mldsa65::{
    MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature,
};
use trajectdb::crypto::mlkem768::{
    MlKem768Ciphertext, MlKem768DecapsulationKey, MlKem768EncapsulationKey, MlKem768KeyPair,
};
use trajectdb::crypto::proofs::{
    CryptoErasureProof, HybridPqSignature, HybridPqSigningKey, HybridPqVerifyingKey,
    TraceInclusionProof, VerifiableProof,
};
use trajectdb::crypto::x25519::{X25519PublicKey, X25519SecretKey};
use trajectdb::security::compliance::{
    verify_compliance_bundle_json, ComplianceEvidenceBundle, CryptoSelfTestReport,
};

struct FixedCryptoAnchors {
    master_key: [u8; 32],
    pq_aead_kp: PqHybridKeyPair,
    mlkem_kp: MlKem768KeyPair,
    mldsa_kp: MlDsa65KeyPair,
    x25519_sk: X25519SecretKey,
    hybrid_vk: HybridPqVerifyingKey,
}

fn anchors() -> &'static FixedCryptoAnchors {
    static ANCHORS: OnceLock<FixedCryptoAnchors> = OnceLock::new();
    ANCHORS.get_or_init(|| {
        let master_key = [0x42u8; 32];
        let pq_aead_kp = PqHybridKeyPair::from_master_key(&master_key);
        let mlkem_kp = MlKem768KeyPair::from_seed(&[0x11u8; 32], &[0x22u8; 32]);
        let mldsa_kp = MlDsa65KeyPair::from_seed(&[0x33u8; 32]);
        let x25519_sk = X25519SecretKey::from_bytes([0x55u8; 32]);
        let hybrid_vk = HybridPqSigningKey::from_master_seed(&[0x77u8; 32])
            .verifying_key()
            .clone();
        FixedCryptoAnchors {
            master_key,
            pq_aead_kp,
            mlkem_kp,
            mldsa_kp,
            x25519_sk,
            hybrid_vk,
        }
    })
}

fuzz_target!(|data: &[u8]| {
    let a = anchors();

    // 1. NIST FIPS 203 ML-KEM-768 key & ciphertext decoders + implicit-rejection decapsulate
    let _ = MlKem768EncapsulationKey::from_bytes(data);
    let _ = MlKem768DecapsulationKey::from_bytes(data);
    if let Ok(ct) = MlKem768Ciphertext::from_bytes(data) {
        let _ = a.mlkem_kp.decapsulate_fast(&ct);
    }

    // 2. NIST FIPS 204 ML-DSA-65 public/secret key & signature decoders + verify
    let _ = MlDsa65PublicKey::from_bytes(data);
    let _ = MlDsa65SecretKey::from_bytes(data);
    if let Ok(sig) = MlDsa65Signature::from_bytes(data) {
        let _ = a.mldsa_kp.verify(b"fuzz-msg", &sig, b"");
    }

    // 3. RFC 8032 Ed25519 & RFC 7748 X25519 key/signature decoders (small-order & malleability safety)
    let _ = Ed25519VerifyingKey::from_bytes(data);
    if data.len() >= 96 {
        let _ = ed25519_verify(&data[..32], &data[96..], &data[32..96]);
    }
    if let Ok(pk) = X25519PublicKey::from_bytes(data) {
        let _ = a.x25519_sk.diffie_hellman(&pk);
    }

    // 4. Hybrid PQ wire keys & signatures
    let _ = HybridPqVerifyingKey::from_bytes(data);
    let _ = HybridPqSignature::from_bytes(data);

    // 5. TAE1/TAE2/TAE3 multi-cipher & Suite-6 PQ Hybrid AEAD envelope decoders
    let _ = is_aead_envelope(data);
    let _ = envelope_cipher_suite(data);
    let _ = envelope_kdf_suite(data);
    let _ = envelope_key_id(data);
    let _ = decrypt_aead(&a.master_key, b"fuzz-aad", data);
    let _ = decrypt_aead_pq_hybrid_with_keypair(&a.pq_aead_kp, b"fuzz-aad", data);

    // 6. PROVE Inclusion/Erasure Proof JSON & Compliance Evidence Bundle JSON decoders
    if let Ok(s) = std::str::from_utf8(data) {
        let _ = VerifiableProof::from_json(s);
        let _ = TraceInclusionProof::from_json(s);
        let _ = CryptoErasureProof::from_json(s);
        let _ = HybridPqVerifyingKey::from_json(s);
        let _ = CryptoSelfTestReport::from_json(s);
        let _ = ComplianceEvidenceBundle::from_json(s);
        let _ = verify_compliance_bundle_json(s, &a.hybrid_vk);
    }
});
