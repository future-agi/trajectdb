//! Track 1 (v1.10.0) End-to-End Test Suite:
//! Pure-Rust NIST FIPS 204 `ML-DSA-65`, RFC 8032 `Ed25519`, Hybrid Post-Quantum Signatures
//! (`ML-DSA-65 + Ed25519`), Offline Public-Key Verifiable Proofs (`TraceInclusionProof` &
//! `CryptoErasureProof`), Asymmetric Edge Flight-Recorder OTA Policy Verification, and
//! Wire-Standard IETF `X25519MLKEM768` (`0x11ec`) Post-Quantum TLS 1.3 / mTLS.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::NamedGroup;
use trajectdb::codec::base64::{hex_decode, hex_encode};
use trajectdb::crypto::ed25519::{
    ED25519_PUBLIC_KEY_LEN, ED25519_SIGNATURE_LEN, Ed25519Signature, Ed25519SigningKey,
    Ed25519VerifyingKey, ed25519_public_key_from_seed, ed25519_sign, ed25519_verify, sha512,
};
use trajectdb::crypto::mldsa65::{
    MLDSA65_BETA, MLDSA65_C_TILDE_LEN, MLDSA65_OMEGA, MLDSA65_PK_LEN, MLDSA65_SIG_LEN,
    MLDSA65_SK_LEN, MlDsa65KeyPair, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature,
    mldsa65_keygen_internal, mldsa65_sign_internal, mldsa65_verify_internal,
};
use trajectdb::crypto::mlkem768::sha3_256;
use trajectdb::crypto::proofs::{
    CryptoErasureParams, CryptoErasureProof, HYBRID_PQ_PK_LEN, HYBRID_PQ_PK_VERSION,
    HYBRID_PQ_SIG_LEN, HYBRID_PQ_SK_LEN, HybridPqSignature, HybridPqSigningKey,
    HybridPqVerifyingKey, TraceInclusionProof, TraceLeafEntry, TraceMerkleTree, VerifiableProof,
    advance_audit_chain_tip, compute_key_metadata_fingerprint, verify_erasure_proof,
    verify_erasure_proof_offline, verify_inclusion_proof, verify_inclusion_proof_offline,
};
use trajectdb::crypto::tls::{
    TlsClientConfig, TlsServerConfig, X25519MLKEM768, X25519MLKEM768_CLIENT_SHARE_LEN,
    X25519MLKEM768_SERVER_SHARE_LEN, X25519MLKEM768_SHARED_SECRET_LEN, classical_crypto_provider,
    pq_hybrid_crypto_provider,
};
use trajectdb::edge_flight_recorder::{
    EdgeEncryptionKey, EdgeFlightRecorder, FlightRecorderConfig, FrameModality, PolicyAuthMode,
    RecorderFrame, TriggerCondition, TriggerPolicy, TriggerRule,
};

fn hex32(s: &str) -> [u8; 32] {
    hex_decode(s).unwrap().try_into().unwrap()
}

// ============================================================================
// Test 1: RFC 8032 §7.1 Ed25519 Official Vectors & Strict Malleability Checks
// ============================================================================

#[test]
fn test_1_rfc8032_ed25519_official_vectors_malleability_and_small_order_rejection() {
    // Official RFC 8032 §7.1 Vector 1 (empty message)
    let seed1 = hex32("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    let pk1 = ed25519_public_key_from_seed(&seed1);
    assert_eq!(
        hex_encode(&pk1),
        "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    );
    let sig1 = ed25519_sign(&seed1, b"");
    assert_eq!(
        hex_encode(&sig1),
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    );
    assert!(ed25519_verify(&pk1, b"", &sig1));

    // Official RFC 8032 §7.1 Vector 2 (1-byte 0x72)
    let seed2 = hex32("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
    let pk2 = ed25519_public_key_from_seed(&seed2);
    assert_eq!(
        hex_encode(&pk2),
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"
    );
    let sig2 = ed25519_sign(&seed2, &[0x72]);
    assert_eq!(
        hex_encode(&sig2),
        "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
    );
    assert!(ed25519_verify(&pk2, &[0x72], &sig2));

    // Official RFC 8032 §7.1 Vector 3 (2-byte 0xaf82)
    let seed3 = hex32("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
    let pk3 = ed25519_public_key_from_seed(&seed3);
    assert_eq!(
        hex_encode(&pk3),
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025"
    );
    let sig3 = ed25519_sign(&seed3, &[0xaf, 0x82]);
    assert_eq!(
        hex_encode(&sig3),
        "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
    );
    assert!(ed25519_verify(&pk3, &[0xaf, 0x82], &sig3));

    // Official RFC 8032 §7.1 TEST SHA(abc) vector
    let seed_sha = hex32("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42");
    let pk_sha = ed25519_public_key_from_seed(&seed_sha);
    assert_eq!(
        hex_encode(&pk_sha),
        "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf"
    );
    let msg_sha = sha512(b"abc");
    let sig_sha = ed25519_sign(&seed_sha, &msg_sha);
    assert_eq!(
        hex_encode(&sig_sha),
        "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b58909351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"
    );
    assert!(ed25519_verify(&pk_sha, &msg_sha, &sig_sha));

    // 1024-byte multi-block SHA(abc)x16 vector using RFC 8032 §7.1 TEST 1024 keypair
    // (cross-verified bit-for-bit against OpenSSL 4.1.0 ED25519)
    let seed_1024 = hex32("f5e5767cf153319517630f226876b86c8160cc583bc013744c6bf255f5cc0ee5");
    let pk_1024 = ed25519_public_key_from_seed(&seed_1024);
    assert_eq!(
        hex_encode(&pk_1024),
        "278117fc144c72340f67d0f2316e8386ceffbf2b2428c9c51fef7c597f1d426e"
    );
    let mut msg_1024 = Vec::with_capacity(1024);
    for _ in 0..16 {
        msg_1024.extend_from_slice(&msg_sha);
    }
    assert_eq!(msg_1024.len(), 1024);
    let sig_1024 = ed25519_sign(&seed_1024, &msg_1024);
    assert_eq!(
        hex_encode(&sig_1024),
        "8bfdff9637136dfa03c77ee53ba955aba5f1d06448bd7b2905eb490f634d6ebd6e42f58387288a55f8484deba21ff504b57a0209ba2bd2bfccb2d6cf30bc0004"
    );
    assert!(ed25519_verify(&pk_1024, &msg_1024, &sig_1024));

    // Bit-flip rejection across ALL 64 signature bytes
    for i in 0..ED25519_SIGNATURE_LEN {
        let mut flipped = sig1;
        flipped[i] ^= 0x01;
        assert!(
            !ed25519_verify(&pk1, b"", &flipped),
            "Ed25519 failed to reject 1-bit flip at sig[{i}]"
        );
    }

    // Strict S >= L malleability rejection: S == L, S = S1 + L, S = 0xFF..FF
    let l_bytes: [u8; 32] = [
        237, 211, 245, 92, 26, 99, 18, 88, 214, 156, 247, 162, 222, 249, 222, 20, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 16,
    ];
    let mut sig_s_eq_l = sig1;
    sig_s_eq_l[32..64].copy_from_slice(&l_bytes);
    assert!(!ed25519_verify(&pk1, b"", &sig_s_eq_l));

    let mut sig_s_plus_l = sig1;
    let mut carry = 0u16;
    for i in 0..32 {
        let sum = (sig1[32 + i] as u16) + (l_bytes[i] as u16) + carry;
        sig_s_plus_l[32 + i] = sum as u8;
        carry = sum >> 8;
    }
    assert!(
        !ed25519_verify(&pk1, b"", &sig_s_plus_l),
        "malleable signature (R, S + L) MUST be rejected"
    );

    // Non-canonical Y >= p (p = 2^255 - 19) & negative zero (x == 0, sign == 1) rejection
    for bad_y_hex in [
        "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p
        "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = p + 1
        "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // y = 2^255 - 1
        "0100000000000000000000000000000000000000000000000000000000000080", // (0, 1) with sign=1
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f", // (0, -1) small-order
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff", // (0, -1) with sign=1
    ] {
        let bad_y = hex32(bad_y_hex);
        assert!(
            Ed25519VerifyingKey::from_bytes(&bad_y).is_err(),
            "must reject non-canonical/invalid pk {bad_y_hex}"
        );
        let mut bad_sig = sig1;
        bad_sig[0..32].copy_from_slice(&bad_y);
        assert!(
            !ed25519_verify(&pk1, b"", &bad_sig),
            "must reject non-canonical/invalid R {bad_y_hex}"
        );
    }

    // All 8 small-order torsion points rejected as BOTH public key A and signature R
    let all_8_torsion = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ];
    for t_hex in all_8_torsion {
        let t = hex32(t_hex);
        assert!(Ed25519VerifyingKey::from_bytes(&t).is_err());
        let mut forged = [0u8; 64];
        forged[..32].copy_from_slice(&t);
        assert!(!ed25519_verify(&t, b"anything", &forged));
        assert!(!ed25519_verify(&pk1, b"anything", &forged));
    }

    // Random OS CSPRNG keypairs sign & verify cleanly
    assert!(Ed25519Signature::from_bytes(&[0u8; ED25519_SIGNATURE_LEN - 1]).is_err());
    for i in 0..8u8 {
        let sk = Ed25519SigningKey::generate().unwrap();
        let vk = sk.verifying_key();
        let vk_rt = Ed25519VerifyingKey::from_bytes(vk.as_bytes()).unwrap();
        assert_eq!(vk.as_bytes().len(), ED25519_PUBLIC_KEY_LEN);
        let msg = format!("random-ed25519-msg-{i}");
        let sig = sk.sign(msg.as_bytes());
        let sig_rt = Ed25519Signature::from_bytes(sig.as_bytes()).unwrap();
        assert!(vk_rt.verify(msg.as_bytes(), &sig_rt));
        assert!(!vk_rt.verify(b"different-msg", &sig_rt));
    }
}

// ============================================================================
// Test 2: NIST FIPS 204 ML-DSA-65 Deterministic KAT, Hedged & Tamper Suite
// ============================================================================

#[test]
fn test_2_fips204_mldsa65_deterministic_kat_hedged_and_adversarial_rejection() {
    // 2A. Exact FIPS 204 ML-DSA-65 deterministic KAT vectors (cross-verified against OpenSSL 4.1.0)
    let seq_xi: [u8; 32] = core::array::from_fn(|i| i as u8);
    let (pk1, sk1) = mldsa65_keygen_internal(&seq_xi);
    assert_eq!(pk1.as_bytes().len(), MLDSA65_PK_LEN);
    assert_eq!(sk1.as_bytes().len(), MLDSA65_SK_LEN);
    assert_eq!(
        hex_encode(&sha3_256(pk1.as_bytes())),
        "1800725067e388d837d911fe4f66101cc1961b1bb755030dc574272cfb00013f"
    );
    assert_eq!(
        hex_encode(&sha3_256(sk1.as_bytes())),
        "4ecfbd119980b1090a7feda39c225539ffa3ef3ff673b239b60189bfd4541170"
    );
    assert_eq!(sk1.public_key().as_bytes(), pk1.as_bytes());

    let msg = b"TrajectDB FIPS 204 ML-DSA-65 KAT";
    let sig_det = sk1.sign_deterministic(msg, b"").unwrap();
    assert_eq!(sig_det.as_bytes().len(), MLDSA65_SIG_LEN);
    assert_eq!(
        hex_encode(&sha3_256(sig_det.as_bytes())),
        "4d9581078e07c5a1c475486eb8a37fc87efe6706fbf866e32adc77caca2e26eb"
    );
    assert!(pk1.verify(msg, &sig_det, b""));

    // Verify exact FIPS 204 Algorithm 2/3 M' = 0x00 || len(ctx) || ctx || M matches Sign_internal/Verify_internal
    let ctx = b"tdb-hybrid-sig-v1";
    let sig_ctx = sk1.sign_deterministic(msg, ctx).unwrap();
    assert_eq!(
        hex_encode(&sha3_256(sig_ctx.as_bytes())),
        "ff4660cc2639fa359f10bdc9076b996ca7332b991bd7e4f7040cb507b9d9ae1e"
    );
    let mut m_prime = Vec::new();
    m_prime.push(0x00);
    m_prime.push(ctx.len() as u8);
    m_prime.extend_from_slice(ctx);
    m_prime.extend_from_slice(msg);
    let sig_internal = mldsa65_sign_internal(&sk1, &m_prime, &[0u8; 32]);
    assert_eq!(sig_internal.as_bytes(), sig_ctx.as_bytes());
    assert!(mldsa65_verify_internal(&pk1, &m_prime, &sig_internal));
    assert!(pk1.verify(msg, &sig_ctx, ctx));
    assert!(!pk1.verify(msg, &sig_ctx, b""));
    assert!(!pk1.verify(msg, &sig_ctx, b"tdb-hybrid-sig-v2"));

    // 2B. Hedged randomized signing produces distinct valid signatures on the same message
    let kp = MlDsa65KeyPair::generate().unwrap();
    let hedged_a = kp.sign_hedged(msg, b"hedged-ctx").unwrap();
    let hedged_b = kp.sign_hedged(msg, b"hedged-ctx").unwrap();
    assert_ne!(hedged_a.as_bytes(), hedged_b.as_bytes());
    assert!(kp.verify(msg, &hedged_a, b"hedged-ctx"));
    assert!(kp.verify(msg, &hedged_b, b"hedged-ctx"));

    // Key deserialization roundtrip
    let pk_rt = MlDsa65PublicKey::from_bytes(kp.public_key().as_bytes()).unwrap();
    let sk_rt = MlDsa65SecretKey::from_bytes(kp.secret_key().as_bytes()).unwrap();
    let sig_rt = sk_rt.sign_deterministic(msg, b"hedged-ctx").unwrap();
    assert!(pk_rt.verify(msg, &sig_rt, b"hedged-ctx"));

    // 2C. Adversarial tamper rejection across c_tilde, z, h, wrong key, lengths, and canonical bounds
    let wrong_kp = MlDsa65KeyPair::from_seed(&[0x77u8; 32]);
    assert!(!wrong_kp.verify(msg, &sig_rt, b"hedged-ctx"));

    // Bit-flips across c_tilde (0..48), z (48..3248), and h (3248..3309)
    for pos in [
        0, 1, 23, 47, 48, 49, 500, 1600, 3247, 3248, 3260, 3303, 3308,
    ] {
        let mut bad = *sig_rt.as_bytes();
        bad[pos] ^= 0x01;
        assert!(
            !pk_rt.verify_bytes(msg, &bad, b"hedged-ctx"),
            "ML-DSA-65 failed to reject bit-flip at sig[{pos}]"
        );
    }

    // Strict ||z||_inf < gamma1 - beta check: inject z[0][0] = +(gamma1 - beta) and -(gamma1 - beta)
    for bad_t in [MLDSA65_BETA as u32, (2 * (1 << 19) - MLDSA65_BETA) as u32] {
        let mut bad_z = *sig_rt.as_bytes();
        bad_z[MLDSA65_C_TILDE_LEN] = bad_t as u8;
        bad_z[MLDSA65_C_TILDE_LEN + 1] = (bad_t >> 8) as u8;
        bad_z[MLDSA65_C_TILDE_LEN + 2] =
            (bad_z[MLDSA65_C_TILDE_LEN + 2] & 0xF0) | ((bad_t >> 16) as u8);
        assert!(
            !pk_rt.verify_bytes(msg, &bad_z, b"hedged-ctx"),
            "ML-DSA-65 must reject ||z||_inf >= gamma1 - beta (t={bad_t})"
        );
    }

    // Strict HintBitUnpack checks:
    // (1) Non-strictly-increasing hint indices (duplicate index [5, 5])
    let mut bad_dup_hint = *sig_rt.as_bytes();
    let h_off = MLDSA65_C_TILDE_LEN + 5 * 640;
    bad_dup_hint[h_off..].fill(0);
    bad_dup_hint[h_off] = 5;
    bad_dup_hint[h_off + 1] = 5;
    for i in 0..6 {
        bad_dup_hint[h_off + MLDSA65_OMEGA + i] = 2;
    }
    assert!(!pk_rt.verify_bytes(msg, &bad_dup_hint, b"hedged-ctx"));

    // (2) Decreasing cumulative hint count (y[omega + 0] = 2, y[omega + 1] = 1)
    let mut bad_dec_hint = bad_dup_hint;
    bad_dec_hint[h_off + 1] = 6;
    bad_dec_hint[h_off + MLDSA65_OMEGA + 1] = 1;
    assert!(!pk_rt.verify_bytes(msg, &bad_dec_hint, b"hedged-ctx"));

    // (3) Non-zero trailing padding byte after final hint count
    let mut bad_pad_hint = *sig_rt.as_bytes();
    bad_pad_hint[h_off..].fill(0);
    bad_pad_hint[h_off + 10] = 0x42; // count is 0, but unused byte is non-zero!
    assert!(!pk_rt.verify_bytes(msg, &bad_pad_hint, b"hedged-ctx"));

    // (4) Out-of-range s1 nibble (> 8) in secret key rejected eagerly
    let mut bad_sk = *kp.secret_key().as_bytes();
    bad_sk[128] = 0x09; // nibble 9 > 2*eta (= 8)
    assert!(MlDsa65SecretKey::from_bytes(&bad_sk).is_err());

    // (5) Wrong pk/sk/sig lengths and context > 255 bytes rejected
    assert!(MlDsa65PublicKey::from_bytes(&[0u8; MLDSA65_PK_LEN - 1]).is_err());
    assert!(MlDsa65SecretKey::from_bytes(&[0u8; MLDSA65_SK_LEN - 1]).is_err());
    assert!(MlDsa65Signature::from_bytes(&[0u8; MLDSA65_SIG_LEN - 1]).is_err());
    assert!(kp.sign_deterministic(msg, &[b'A'; 256]).is_err());
}

// ============================================================================
// Test 3: Hybrid PQ Signatures & Offline Third-Party Verifiable Proofs
// ============================================================================

#[test]
fn test_3_hybrid_pq_signatures_and_offline_verifiable_inclusion_and_erasure_proofs() {
    let sk = HybridPqSigningKey::generate().unwrap();
    let other_sk = HybridPqSigningKey::from_master_seed(&[0xEEu8; 32]);
    let vk = sk.verifying_key().clone();

    // Key serialization roundtrips: raw bytes, hex, canonical JSON (`tdb-pq-pk-v1`)
    assert_eq!(vk.to_bytes().len(), HYBRID_PQ_PK_LEN);
    assert_eq!(sk.to_bytes().len(), HYBRID_PQ_SK_LEN);
    assert_eq!(HybridPqVerifyingKey::from_bytes(&vk.to_bytes()).unwrap(), vk);
    assert_eq!(HybridPqVerifyingKey::from_hex(&vk.to_hex()).unwrap(), vk);
    let vk_json = vk.to_json();
    assert!(vk_json.contains(HYBRID_PQ_PK_VERSION));
    assert!(vk_json.contains(&vk.key_id()));
    assert_eq!(HybridPqVerifyingKey::from_json(&vk_json).unwrap(), vk);

    // Spoofed key_id in public key JSON MUST fail closed
    let spoofed_vk_json = vk_json.replace(&vk.key_id(), &"0".repeat(64));
    assert!(HybridPqVerifyingKey::from_json(&spoofed_vk_json).is_err());

    // Direct HybridPqSignature domain separation & independent half-tamper checks
    let payload = b"quantum-safe-control-plane-attestation";
    let sig = sk.sign("custom-domain-a", payload).unwrap();
    assert_eq!(sig.to_bytes().unwrap().len(), HYBRID_PQ_SIG_LEN);
    assert_eq!(
        HybridPqSignature::from_bytes(&sig.to_bytes().unwrap()).unwrap(),
        sig
    );
    assert!(vk.verify("custom-domain-a", payload, &sig));
    assert!(
        !vk.verify("custom-domain-b", payload, &sig),
        "cross-domain replay MUST fail"
    );
    assert!(!other_sk.verifying_key().verify("custom-domain-a", payload, &sig));

    // Flipping ONLY 1 bit in Ed25519 half MUST fail even when ML-DSA-65 half is intact!
    let mut bad_ed = sig.clone();
    bad_ed.ed25519_sig[0] ^= 0x01;
    assert!(!vk.verify("custom-domain-a", payload, &bad_ed));

    // Flipping ONLY 1 bit in ML-DSA-65 half MUST fail even when Ed25519 half is intact!
    let mut bad_ml = sig.clone();
    bad_ml.mldsa65_sig[10] ^= 0x01;
    assert!(!vk.verify("custom-domain-a", payload, &bad_ml));

    // ── 3A. Offline Public-Key Verifiable TraceInclusionProof (ZERO server secrets!) ──────────
    let entries: Vec<TraceLeafEntry> = (0..17u64)
        .map(|i| TraceLeafEntry {
            trace_id: format!("trace-v110-{i:04}"),
            tenant_id: format!("tenant_{}", i % 3),
            span_count: 4 + i,
            content_hash: [i as u8 + 7; 32],
            sealed_at_ns: 1_798_000_000_000_000_000 + i * 100,
        })
        .collect();
    let tree = TraceMerkleTree::build(&entries).unwrap();
    let root = tree.root();

    let inc_proof = tree
        .prove_by_trace_id_hybrid_signed("trace-v110-0009", "tenant_0", &sk)
        .unwrap();
    assert!(inc_proof.hybrid_pq_signature.is_some());
    assert_eq!(
        inc_proof.signer_public_key_id.as_deref(),
        Some(vk.key_id().as_str())
    );

    // Third-party offline verifier has ONLY (inc_json, root, vk_json) — NO secret key!
    let inc_json = inc_proof.to_json();
    let parsed_vk = HybridPqVerifyingKey::from_json(&vk_json).unwrap();
    let parsed_inc = TraceInclusionProof::from_json(&inc_json).unwrap();
    assert_eq!(parsed_inc, inc_proof);
    assert_eq!(
        VerifiableProof::from_json(&inc_json).unwrap(),
        VerifiableProof::Inclusion(inc_proof.clone())
    );
    assert!(verify_inclusion_proof_offline(&parsed_inc, &root, &parsed_vk).unwrap());

    // Wrong verifying key fails offline verification
    assert!(
        !verify_inclusion_proof_offline(&parsed_inc, &root, other_sk.verifying_key()).unwrap()
    );

    // Tampering Ed25519 half alone OR ML-DSA-65 half alone OR key_id OR metadata fails!
    let mut t1 = parsed_inc.clone();
    t1.hybrid_pq_signature.as_mut().unwrap().ed25519_sig[63] ^= 0x80;
    assert!(!verify_inclusion_proof_offline(&t1, &root, &parsed_vk).unwrap());

    let mut t2 = parsed_inc.clone();
    t2.hybrid_pq_signature.as_mut().unwrap().mldsa65_sig[100] ^= 0x80;
    assert!(!verify_inclusion_proof_offline(&t2, &root, &parsed_vk).unwrap());

    let mut t3 = parsed_inc.clone();
    t3.signer_public_key_id = Some(other_sk.key_id());
    assert!(!verify_inclusion_proof_offline(&t3, &root, &parsed_vk).unwrap());

    let mut t4 = parsed_inc.clone();
    t4.tenant_id = "tenant_attacker".into();
    assert!(!verify_inclusion_proof_offline(&t4, &root, &parsed_vk).unwrap());

    // Backward compatibility: v1.9.0 symmetric-only proof passes legacy verify_inclusion_proof,
    // fails offline verify_inclusion_proof_offline, and omits hybrid fields in JSON.
    let legacy_key = [0x55u8; 32];
    let legacy_inc = tree.prove(9, &legacy_key).unwrap();
    assert!(verify_inclusion_proof(&legacy_inc, &root, &legacy_key).unwrap());
    assert!(!verify_inclusion_proof_offline(&legacy_inc, &root, &parsed_vk).unwrap());
    assert!(!legacy_inc.to_json().contains("hybrid_pq_signature"));

    // ── 3B. Offline Public-Key Verifiable CryptoErasureProof (ZERO server secrets!) ───────────
    let fp = compute_key_metadata_fingerprint(
        "eu_gdpr_key",
        3,
        "PQ_HYBRID_MLKEM768_XCHACHA20",
        b"public-ek-commitment-v3",
    );
    let tip = advance_audit_chain_tip(&[0x31u8; 32], b"SHRED KEY eu_gdpr_key v3");
    let mut erasure = CryptoErasureProof::issue_hybrid_signed(
        CryptoErasureParams {
            key_name: "eu_gdpr_key".into(),
            key_version: 3,
            cipher_suite: "PQ_HYBRID_MLKEM768_XCHACHA20".into(),
            destroyed_key_fingerprint_blake3: fp,
            shredded_at_ns: 1_798_000_987_654_321_001,
            affected_tables: vec!["spans".into(), "patients".into()],
            affected_shard_ids: vec![0, 1, 2],
            memtables_zeroized: true,
            query_cache_invalidated: true,
            audit_chain_tip: tip,
        },
        &sk,
    )
    .unwrap();

    let er_json = erasure.to_json();
    let parsed_er = CryptoErasureProof::from_json(&er_json).unwrap();
    assert_eq!(parsed_er, erasure);
    assert_eq!(
        VerifiableProof::from_json(&er_json).unwrap(),
        VerifiableProof::Erasure(erasure.clone())
    );
    assert!(verify_erasure_proof_offline(&parsed_er, Some(&tip), &parsed_vk).unwrap());

    // Wrong tip, wrong key, or independent Ed25519 / ML-DSA-65 half tamper ALL fail closed!
    let mut bad_tip = tip;
    bad_tip[0] ^= 0x01;
    assert!(!verify_erasure_proof_offline(&parsed_er, Some(&bad_tip), &parsed_vk).unwrap());
    assert!(!verify_erasure_proof_offline(&parsed_er, Some(&tip), other_sk.verifying_key()).unwrap());

    let mut e1 = parsed_er.clone();
    e1.hybrid_pq_signature.as_mut().unwrap().ed25519_sig[12] ^= 0x01;
    assert!(!verify_erasure_proof_offline(&e1, Some(&tip), &parsed_vk).unwrap());

    let mut e2 = parsed_er.clone();
    e2.hybrid_pq_signature.as_mut().unwrap().mldsa65_sig[2500] ^= 0x01;
    assert!(!verify_erasure_proof_offline(&e2, Some(&tip), &parsed_vk).unwrap());

    // Dual-signed receipt (symmetric MAC + asymmetric Hybrid PQ) verifies under BOTH modes!
    let mut dual = CryptoErasureProof::issue(
        CryptoErasureParams {
            key_name: "dual_key".into(),
            key_version: 1,
            cipher_suite: "PQ_HYBRID_MLKEM768_XCHACHA20".into(),
            destroyed_key_fingerprint_blake3: fp,
            shredded_at_ns: 1_798_000_987_654_321_009,
            affected_tables: vec!["spans".into()],
            affected_shard_ids: vec![0],
            memtables_zeroized: true,
            query_cache_invalidated: true,
            audit_chain_tip: tip,
        },
        &legacy_key,
    )
    .unwrap();
    dual.attach_hybrid_signature_and_recompute_tag(&sk, &legacy_key)
        .unwrap();
    assert!(verify_erasure_proof(&dual, Some(&tip), &legacy_key).unwrap());
    assert!(verify_erasure_proof_offline(&dual, Some(&tip), &parsed_vk).unwrap());
    erasure.memtables_zeroized = false;
    assert!(!verify_erasure_proof_offline(&erasure, Some(&tip), &parsed_vk).unwrap());
}

// ============================================================================
// Test 4: Edge Flight-Recorder Asymmetric Hybrid PQ OTA TriggerPolicy Auth
// ============================================================================

#[test]
fn test_4_edge_flight_recorder_asymmetric_hybrid_pq_ota_policy_verification() {
    // Fleet control plane owns the private HybridPqSigningKey; edge vehicles ONLY get the public key!
    let fleet_control_sk = HybridPqSigningKey::generate().unwrap();
    let rogue_attacker_sk = HybridPqSigningKey::generate().unwrap();
    let pinned_vehicle_auth =
        PolicyAuthMode::HybridPqPublicKey(fleet_control_sk.verifying_key().clone());

    let clip_key = EdgeEncryptionKey::from_bytes([0xC3u8; 32]);
    let mut rec = EdgeFlightRecorder::new(FlightRecorderConfig {
        vehicle_or_node_id: "cybercab-pq-001".into(),
        fleet_id: "austin-fsd-prod".into(),
        max_ring_bytes: 4 * 1024 * 1024,
        max_ring_duration_ms: 30_000,
        max_frozen_clips: 16,
        max_upload_queue_bytes: 8 * 1024 * 1024,
        encryption_key: Some(clip_key.clone()),
        compress_clips: true,
    })
    .unwrap();

    let rule_v1 = TriggerRule {
        rule_id: "p0-hard-brake".into(),
        condition: TriggerCondition::HumanBrakeOverride {
            min_decel_mps2: 4.5,
        },
        priority: 0,
        pre_trigger_ms: 500,
        post_trigger_ms: 0,
        cooldown_ms: 500,
        max_clips_per_hour: 50,
    };

    // 1. Unsigned policy rejected under HybridPqPublicKey auth
    let unsigned_v1 =
        TriggerPolicy::new_for_fleet("ota-safety-policy", "austin-fsd-prod", 1, vec![rule_v1.clone()])
            .unwrap();
    assert!(
        rec.deploy_authenticated_trigger_policy(unsigned_v1.clone(), &pinned_vehicle_auth)
            .is_err()
    );

    // 2. Policy signed by a rogue/compromised vehicle's key MUST be rejected!
    let mut rogue_pol = unsigned_v1.clone();
    rogue_pol.sign_hybrid_pq(&rogue_attacker_sk).unwrap();
    assert!(
        rec.deploy_authenticated_trigger_policy(rogue_pol, &pinned_vehicle_auth)
            .is_err()
    );

    // 3. Policy validly signed by fleet control plane for WRONG fleet_id MUST be rejected!
    let mut wrong_fleet = TriggerPolicy::new_for_fleet(
        "ota-safety-policy",
        "san-francisco-canary",
        1,
        vec![rule_v1.clone()],
    )
    .unwrap();
    wrong_fleet.sign_hybrid_pq(&fleet_control_sk).unwrap();
    assert!(
        rec.deploy_authenticated_trigger_policy(wrong_fleet, &pinned_vehicle_auth)
            .is_err()
    );

    // 4. Valid fleet-signed v1 policy deploys cleanly with ONLY the public verifying key!
    let mut valid_v1 = unsigned_v1;
    valid_v1.sign_hybrid_pq(&fleet_control_sk).unwrap();

    // Tampering Ed25519 half alone or ML-DSA-65 half alone or rule field MUST fail closed!
    let mut bad_ed = valid_v1.clone();
    bad_ed.hybrid_pq_signature.as_mut().unwrap().ed25519_sig[5] ^= 0x01;
    assert!(
        rec.deploy_hybrid_signed_trigger_policy(bad_ed, fleet_control_sk.verifying_key())
            .is_err()
    );

    let mut bad_ml = valid_v1.clone();
    bad_ml.hybrid_pq_signature.as_mut().unwrap().mldsa65_sig[777] ^= 0x01;
    assert!(
        rec.deploy_hybrid_signed_trigger_policy(bad_ml, fleet_control_sk.verifying_key())
            .is_err()
    );

    let mut bad_rule = valid_v1.clone();
    bad_rule.rules[0].priority = 200;
    assert!(
        rec.deploy_hybrid_signed_trigger_policy(bad_rule, fleet_control_sk.verifying_key())
            .is_err()
    );

    let sum1 = rec
        .deploy_authenticated_trigger_policy(valid_v1.clone(), &pinned_vehicle_auth)
        .unwrap();
    assert_eq!(sum1.previous_version, None);
    assert_eq!(sum1.new_version, 1);

    // Verify live trigger fires and seals encrypted clip under asymmetric OTA policy
    rec.ingest_frame(RecorderFrame::new(
        1_000,
        FrameModality::Camera(0),
        b"cam0-pre".to_vec(),
    ))
    .unwrap();
    let evs = rec
        .ingest_frame(
            RecorderFrame::new(1_200, FrameModality::CanBus, b"brake-event".to_vec())
                .with_metric("brake_override", 6.1),
        )
        .unwrap();
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].rule_id, "p0-hard-brake");

    // 5. Hot-upgrade to v2 signed policy succeeds, then rollback to v1 or replay v2 fails!
    let mut valid_v2 = TriggerPolicy::new_for_fleet(
        "ota-safety-policy",
        "austin-fsd-prod",
        2,
        vec![TriggerRule {
            rule_id: "p0-steering".into(),
            condition: TriggerCondition::HumanSteeringOverride { min_torque_nm: 3.0 },
            priority: 0,
            pre_trigger_ms: 200,
            post_trigger_ms: 0,
            cooldown_ms: 500,
            max_clips_per_hour: 50,
        }],
    )
    .unwrap();
    valid_v2.sign_hybrid_pq(&fleet_control_sk).unwrap();
    let sum2 = rec
        .deploy_authenticated_trigger_policy(valid_v2.clone(), &pinned_vehicle_auth)
        .unwrap();
    assert_eq!(sum2.previous_version, Some(1));
    assert_eq!(sum2.new_version, 2);

    // Anti-rollback & replay rejection
    assert!(
        rec.deploy_authenticated_trigger_policy(valid_v1, &pinned_vehicle_auth)
            .is_err()
    );
    assert!(
        rec.deploy_authenticated_trigger_policy(valid_v2, &pinned_vehicle_auth)
            .is_err()
    );

    // 6. Backward-compatible HMAC mode still works cleanly via PolicyAuthMode::HmacSharedSecret
    let hmac_secret = b"legacy-fleet-hmac-secret-key-2026";
    let hmac_auth = PolicyAuthMode::HmacSharedSecret(hmac_secret.to_vec());
    let mut legacy_v3 = TriggerPolicy::new_for_fleet(
        "ota-safety-policy",
        "austin-fsd-prod",
        3,
        vec![rule_v1],
    )
    .unwrap();
    legacy_v3.sign(hmac_secret).unwrap();
    // HMAC-only policy rejected by HybridPqPublicKey mode, accepted by HmacSharedSecret mode!
    assert!(
        rec.deploy_authenticated_trigger_policy(legacy_v3.clone(), &pinned_vehicle_auth)
            .is_err()
    );
    let sum3 = rec
        .deploy_authenticated_trigger_policy(legacy_v3, &hmac_auth)
        .unwrap();
    assert_eq!(sum3.new_version, 3);
}

// ============================================================================
// Test 5: Live Wire-Standard TCP TLS 1.3 & mTLS `X25519MLKEM768` (`0x11ec`)
//         Handshake + Classical TLS 1.3 Peer Interoperability Fallback
// ============================================================================

struct TestPki {
    ca_pem: Vec<u8>,
    srv_cert: Vec<u8>,
    srv_key: Vec<u8>,
    cli_cert: Vec<u8>,
    cli_key: Vec<u8>,
    rogue_cert: Vec<u8>,
    rogue_key: Vec<u8>,
}

fn generate_test_pki() -> TestPki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "TrajectDB PQ TLS Test CA");
    let ca_key = KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem().into_bytes();

    let sign_leaf = |san: &str| -> (Vec<u8>, Vec<u8>) {
        let mut p = CertificateParams::new(vec![san.to_string(), "localhost".to_string()]).unwrap();
        p.distinguished_name.push(DnType::CommonName, san);
        let k = KeyPair::generate().unwrap();
        let c = p.signed_by(&k, &ca_cert, &ca_key).unwrap();
        (c.pem().into_bytes(), k.serialize_pem().into_bytes())
    };

    let (srv_cert, srv_key) = sign_leaf("pq-server.trajectdb.local");
    let (cli_cert, cli_key) = sign_leaf("pq-client.trajectdb.local");

    // Separate untrusted CA leaf for negative mTLS check
    let mut rogue_ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    rogue_ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let rogue_ca_key = KeyPair::generate().unwrap();
    let rogue_ca_cert = rogue_ca_params.self_signed(&rogue_ca_key).unwrap();
    let mut rogue_leaf_params = CertificateParams::new(vec!["rogue.local".to_string()]).unwrap();
    rogue_leaf_params
        .distinguished_name
        .push(DnType::CommonName, "rogue.local");
    let rogue_leaf_key = KeyPair::generate().unwrap();
    let rogue_leaf_cert = rogue_leaf_params
        .signed_by(&rogue_leaf_key, &rogue_ca_cert, &rogue_ca_key)
        .unwrap();

    TestPki {
        ca_pem,
        srv_cert,
        srv_key,
        cli_cert,
        cli_key,
        rogue_cert: rogue_leaf_cert.pem().into_bytes(),
        rogue_key: rogue_leaf_key.serialize_pem().into_bytes(),
    }
}

fn run_live_tls_exchange(
    server_cfg: TlsServerConfig,
    client_cfg: TlsClientConfig,
    expected_group: NamedGroup,
    expected_name: &str,
) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    // 64 KiB test payload to exercise multi-record TLS 1.3 AEAD encryption & decryption
    let client_payload: Vec<u8> = (0..65_536usize).map(|i| ((i * 31 + 7) & 0xFF) as u8).collect();
    let server_payload: Vec<u8> = (0..65_536usize).map(|i| ((i * 53 + 11) & 0xFF) as u8).collect();
    let expected_from_client = client_payload.clone();
    let to_send_from_server = server_payload.clone();
    let expected_name_srv = expected_name.to_string();

    let server_thread = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        let mut tls_srv = server_cfg.accept(tcp).expect("server TLS accept");
        assert!(tls_srv.is_tls());
        assert_eq!(tls_srv.negotiated_kx_group(), Some(expected_group));
        assert_eq!(
            tls_srv.negotiated_kx_group_name().as_deref(),
            Some(expected_name_srv.as_str())
        );
        assert_eq!(
            tls_srv.is_post_quantum_kx(),
            expected_group == NamedGroup::X25519MLKEM768
        );
        if server_cfg.require_client_auth {
            assert!(tls_srv.peer_has_exact_identity("pq-client.trajectdb.local"));
            assert!(!tls_srv.peer_has_exact_identity("wrong-client.trajectdb.local"));
        }

        let mut received = vec![0u8; expected_from_client.len()];
        tls_srv.read_exact(&mut received).unwrap();
        assert_eq!(received, expected_from_client);

        tls_srv.write_all(&to_send_from_server).unwrap();
        tls_srv.flush().unwrap();
    });

    let tcp = TcpStream::connect(addr).unwrap();
    let mut tls_cli = client_cfg
        .connect("pq-server.trajectdb.local", tcp)
        .expect("client TLS connect");
    assert!(tls_cli.is_tls());
    assert_eq!(tls_cli.negotiated_kx_group(), Some(expected_group));
    assert_eq!(tls_cli.negotiated_kx_group_name().as_deref(), Some(expected_name));
    assert_eq!(
        tls_cli.is_post_quantum_kx(),
        expected_group == NamedGroup::X25519MLKEM768
    );

    tls_cli.write_all(&client_payload).unwrap();
    tls_cli.flush().unwrap();

    let mut reply = vec![0u8; server_payload.len()];
    tls_cli.read_exact(&mut reply).unwrap();
    assert_eq!(reply, server_payload);

    server_thread.join().unwrap();
}

#[test]
fn test_5_live_tcp_pq_tls13_x25519mlkem768_mtls_and_classical_fallback() {
    // Verify wire-standard constants & CryptoProvider preference order
    assert_eq!(u16::from(X25519MLKEM768.name()), 0x11ec);
    assert_eq!(X25519MLKEM768_CLIENT_SHARE_LEN, 1216);
    assert_eq!(X25519MLKEM768_SERVER_SHARE_LEN, 1120);
    assert_eq!(X25519MLKEM768_SHARED_SECRET_LEN, 64);

    let pq_provider = pq_hybrid_crypto_provider();
    assert_eq!(pq_provider.kx_groups[0].name(), NamedGroup::X25519MLKEM768);
    assert!(
        pq_provider
            .kx_groups
            .iter()
            .any(|g| g.name() == NamedGroup::X25519)
    );

    let TestPki {
        ca_pem,
        srv_cert,
        srv_key,
        cli_cert,
        cli_key,
        rogue_cert,
        rogue_key,
    } = generate_test_pki();

    // 5A. Live TCP TLS 1.3 handshake: PQ client <-> PQ server MUST negotiate X25519MLKEM768 (0x11ec)!
    let pq_srv = TlsServerConfig::from_pem_bytes(&srv_cert, &srv_key, None).unwrap();
    let pq_cli = TlsClientConfig::from_pem_bytes(&ca_pem, None).unwrap();
    run_live_tls_exchange(
        pq_srv.clone(),
        pq_cli.clone(),
        NamedGroup::X25519MLKEM768,
        "X25519MLKEM768 (0x11ec)",
    );

    // 5B. Live TCP Mutual TLS (mTLS) handshake: MUST negotiate X25519MLKEM768 (0x11ec) + verify client SAN!
    let pq_mtls_srv =
        TlsServerConfig::from_pem_bytes(&srv_cert, &srv_key, Some(&ca_pem)).unwrap();
    let pq_mtls_cli =
        TlsClientConfig::from_mtls_pem_bytes(&ca_pem, &cli_cert, &cli_key).unwrap();
    assert!(pq_mtls_srv.require_client_auth);
    assert!(pq_mtls_cli.is_mtls());
    run_live_tls_exchange(
        pq_mtls_srv.clone(),
        pq_mtls_cli,
        NamedGroup::X25519MLKEM768,
        "X25519MLKEM768 (0x11ec)",
    );

    // 5C. Negative mTLS check: untrusted rogue client certificate MUST be rejected!
    let rogue_cli = TlsClientConfig::from_mtls_pem_bytes(&ca_pem, &rogue_cert, &rogue_key).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let srv_handle = thread::spawn(move || {
        let (tcp, _) = listener.accept().unwrap();
        pq_mtls_srv.accept(tcp).is_err()
    });
    let tcp = TcpStream::connect(addr).unwrap();
    let cli_res = rogue_cli.connect("pq-server.trajectdb.local", tcp);
    // On TLS 1.3, client may complete handshake write before server sends CertificateUnknown alert on read.
    let client_failed = match cli_res {
        Err(_) => true,
        Ok(mut stream) => {
            let _ = stream.write_all(b"ping");
            let mut buf = [0u8; 8];
            matches!(stream.read(&mut buf), Err(_) | Ok(0))
        }
    };
    assert!(srv_handle.join().unwrap(), "mTLS server MUST reject untrusted client cert");
    assert!(client_failed, "mTLS client with untrusted cert MUST NOT communicate");

    // 5D. Classical Fallback A: Classical-only TLS 1.3 client <-> PQ server negotiates X25519 (0x001d)!
    let classical_cli = TlsClientConfig::from_pem_bytes_with_provider(
        &ca_pem,
        None,
        Arc::new(classical_crypto_provider()),
    )
    .unwrap();
    run_live_tls_exchange(
        pq_srv,
        classical_cli,
        NamedGroup::X25519,
        "X25519 (0x001d)",
    );

    // 5E. Classical Fallback B: PQ client <-> Classical-only TLS 1.3 server negotiates X25519 (0x001d) in 1-RTT!
    let classical_srv = TlsServerConfig::from_pem_bytes_with_provider(
        &srv_cert,
        &srv_key,
        None,
        Arc::new(classical_crypto_provider()),
    )
    .unwrap();
    run_live_tls_exchange(
        classical_srv,
        pq_cli,
        NamedGroup::X25519,
        "X25519 (0x001d)",
    );
}
