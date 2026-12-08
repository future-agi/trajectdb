//! Track 3 (v1.9.0) End-to-End Test Suite:
//! Post-Quantum Hybrid Cryptography (`NIST FIPS 203 ML-KEM-768` + `RFC 7748 X25519`),
//! `TAE3` Suite 6 (`PQ_HYBRID_MLKEM768_XCHACHA20`), and Verifiable Cryptographic Proofs
//! (`TraceInclusionProof` & `CryptoErasureProof`).

use std::sync::Arc;
use std::thread;

use trajectdb::codec::base64::{hex_decode, hex_encode};
use trajectdb::crypto::aead::{
    CipherSuite, KdfSuite, KeyRing, PqHybridKeyPair, TAE_MAX_ENVELOPE_OVERHEAD, decrypt_aead,
    decrypt_aead_pq_hybrid_with_keypair, derive_key_from_secret, encrypt_aead_pq_hybrid_with_keypair,
    encrypt_aead_with_suite, envelope_cipher_suite, envelope_kdf_suite, envelope_key_id,
    generate_random_key, is_aead_envelope,
};
use trajectdb::crypto::mlkem768::{
    MLKEM768_CT_LEN, MLKEM768_DK_LEN, MLKEM768_EK_LEN, MLKEM768_SS_LEN, MlKem768Ciphertext,
    MlKem768DecapsulationKey, MlKem768EncapsulationKey, MlKem768KeyPair, Shake128Xof, Shake256Xof,
    mlkem768_decaps_internal, mlkem768_encaps_internal, mlkem768_keygen_internal, sha3_256,
    sha3_512, shake128, shake256,
};
use trajectdb::crypto::proofs::{
    CryptoErasureParams, CryptoErasureProof, TraceInclusionProof, TraceLeafEntry, TraceMerkleTree,
    VerifiableProof, advance_audit_chain_tip, compute_key_metadata_fingerprint,
    compute_trace_leaf_hash, hash_merkle_node, verify_erasure_proof, verify_inclusion_proof,
    verify_inclusion_proof_merkle_only,
};
use trajectdb::crypto::x25519::{
    X25519_BASEPOINT, X25519PublicKey, X25519SecretKey, x25519_basepoint, x25519_raw,
};

fn hex32(s: &str) -> [u8; 32] {
    hex_decode(s).unwrap().try_into().unwrap()
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

// ============================================================================
// Test 1: NIST FIPS 202 SHA3-256 / SHA3-512 / SHAKE128 / SHAKE256 Official KATs
// ============================================================================

#[test]
fn test_1_fips202_keccak_sha3_and_shake_official_kat_vectors() {
    // Official NIST FIPS 202 KAT vectors for empty and "abc"
    assert_eq!(
        hex_encode(&sha3_256(b"")),
        "a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a"
    );
    assert_eq!(
        hex_encode(&sha3_256(b"abc")),
        "3a985da74fe225b2045c172d6bd390bd855f086e3e9d525b46bfe24511431532"
    );
    // NIST FIPS 202 448-bit test message
    let msg448 = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq";
    assert_eq!(
        hex_encode(&sha3_256(msg448)),
        "41c0dba2a9d6240849100376a8235e2c82e1b9998a999e21db32dd97496d3376"
    );

    assert_eq!(
        hex_encode(&sha3_512(b"")),
        "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"
    );
    assert_eq!(
        hex_encode(&sha3_512(b"abc")),
        "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0"
    );
    assert_eq!(
        hex_encode(&sha3_512(msg448)),
        "04a371e84ecfb5b8b77cb48610fca8182dd457ce6f326a0fd3d7ec2f1e91636dee691fbe0c985302ba1b0d8dc78c086346b533b49c030d99a27daf1139d6e75e"
    );

    let mut s128 = [0u8; 32];
    shake128(b"", &mut s128);
    assert_eq!(
        hex_encode(&s128),
        "7f9c2ba4e88f827d616045507605853ed73b8093f6efbc88eb1a6eacfa66ef26"
    );
    shake128(b"abc", &mut s128);
    assert_eq!(
        hex_encode(&s128),
        "5881092dd818bf5cf8a3ddb793fbcba74097d5c526a6d35f97b83351940f2cc8"
    );

    let mut s256 = [0u8; 64];
    shake256(b"", &mut s256);
    assert_eq!(
        hex_encode(&s256),
        "46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762fd75dc4ddd8c0f200cb05019d67b592f6fc821c49479ab48640292eacb3b7c4be"
    );
    shake256(b"abc", &mut s256);
    assert_eq!(
        hex_encode(&s256),
        "483366601360a8771c6863080cc4114d8db44530f8f1e1ee4f94ea37e78b5739d5a15bef186a5386c75744c0527e1faa9f8726e462a12a4feb06bd8801e751e4"
    );

    // Multi-block streaming absorb + arbitrary-chunk squeeze must match one-shot bit-for-bit
    let big_input: Vec<u8> = (0..1024usize).map(|i| ((i * 73 + 19) & 0xFF) as u8).collect();
    let mut oneshot_128 = vec![0u8; 512];
    shake128(&big_input, &mut oneshot_128);
    let mut xof128 = Shake128Xof::new();
    for chunk in big_input.chunks(17) {
        xof128.absorb(chunk);
    }
    let mut streamed_128 = vec![0u8; 512];
    for chunk in streamed_128.chunks_mut(29) {
        xof128.squeeze(chunk);
    }
    assert_eq!(oneshot_128, streamed_128);

    let mut oneshot_256 = vec![0u8; 512];
    shake256(&big_input, &mut oneshot_256);
    let mut xof256 = Shake256Xof::new();
    for chunk in big_input.chunks(31) {
        xof256.absorb(chunk);
    }
    let mut streamed_256 = vec![0u8; 512];
    for chunk in streamed_256.chunks_mut(43) {
        xof256.squeeze(chunk);
    }
    assert_eq!(oneshot_256, streamed_256);
}

// ============================================================================
// Test 2: RFC 7748 X25519 Official Test Vectors & Low-Order Point Rejection
// ============================================================================

#[test]
fn test_2_rfc7748_x25519_all_official_vectors_and_low_order_rejection() {
    // RFC 7748 Section 5.2 Vector 1
    let k1 = hex32("a546e36bf0527c9d3b16154b82465edd62144c0ac1fc5a18506a2244ba449ac4");
    let u1 = hex32("e6db6867583030db3594c1a424b15f7c726624ec26b3353b10a903a6d0ab1c4c");
    assert_eq!(
        hex_encode(&x25519_raw(&k1, &u1)),
        "c3da55379de9c6908e94ea4df28d084f32eccf03491c71f754b4075577a28552"
    );

    // RFC 7748 Section 5.2 Vector 2 (also tests bit-255 masking: high byte 0x93 has bit 7 = 1!)
    let k2 = hex32("4b66e9d4d1b4673c5ad22691957d6af5c11b6421e0ea01d42ca4169e7918ba0d");
    let u2 = hex32("e5210f12786811d3f4b7959d0538ae2c31dbe7106fc03c3efc4cd549c715a493");
    let mut u2_cleared_msb = u2;
    u2_cleared_msb[31] &= 0x7F;
    assert_eq!(
        hex_encode(&x25519_raw(&k2, &u2)),
        "95cbde9476e8907d7aade45cb4b873f88b595a68799fa152e6f8f7647aac7957"
    );
    assert_eq!(x25519_raw(&k2, &u2), x25519_raw(&k2, &u2_cleared_msb));

    // RFC 7748 Section 5.2 Iterated 1x & 1000x
    let mut k = X25519_BASEPOINT;
    let mut u = X25519_BASEPOINT;
    for iter in 1..=1000 {
        let next = x25519_raw(&k, &u);
        u = k;
        k = next;
        if iter == 1 {
            assert_eq!(
                hex_encode(&k),
                "422c8e7a6227d7bca1350b3e2bb7279f7897b87bb6854b783c60e80311ae3079"
            );
        }
        if iter == 1000 {
            assert_eq!(
                hex_encode(&k),
                "684cf59ba83309552800ef566f2f4d3c1c3887c49360e3875f2eb94d99532c51"
            );
        }
    }

    // RFC 7748 Section 6.1 Alice-Bob DH
    let alice_sk = X25519SecretKey::from_bytes(hex32(
        "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a",
    ));
    let bob_sk = X25519SecretKey::from_bytes(hex32(
        "5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb",
    ));
    let alice_pk = alice_sk.public_key();
    let bob_pk = bob_sk.public_key();
    assert_eq!(
        hex_encode(alice_pk.as_bytes()),
        "8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a"
    );
    assert_eq!(
        hex_encode(bob_pk.as_bytes()),
        "de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f"
    );
    let ss_a = alice_sk.diffie_hellman(&bob_pk).unwrap();
    let ss_b = bob_sk.diffie_hellman(&alice_pk).unwrap();
    assert_eq!(
        hex_encode(ss_a.as_bytes()),
        "4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742"
    );
    assert_eq!(ss_a.as_bytes(), ss_b.as_bytes());
    assert_eq!(
        x25519_basepoint(&hex32(
            "77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a"
        )),
        *alice_pk.as_bytes()
    );

    // Random OS-CSPRNG keypairs agree on shared secret
    for _ in 0..8 {
        let a = X25519SecretKey::generate().unwrap();
        let b = X25519SecretKey::generate().unwrap();
        let sa = a.diffie_hellman(&b.public_key()).unwrap();
        let sb = b.diffie_hellman(&a.public_key()).unwrap();
        assert_eq!(sa.as_bytes(), sb.as_bytes());
    }

    // Low-order Curve25519 points MUST be rejected (RFC 7748 §6.1 contributory check)
    let low_order = [
        [0u8; 32],
        hex32("0100000000000000000000000000000000000000000000000000000000000000"),
        hex32("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),
        hex32("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),
        hex32("ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex32("edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
        hex32("eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"),
    ];
    for bad in low_order {
        assert!(
            alice_sk.diffie_hellman(&X25519PublicKey(bad)).is_err(),
            "failed to reject low-order X25519 point {}",
            hex_encode(&bad)
        );
    }
    assert!(X25519PublicKey::from_bytes(&[0u8; 31]).is_err());
    assert!(X25519PublicKey::from_bytes(&[0u8; 33]).is_err());
}

// ============================================================================
// Test 3: NIST FIPS 203 ML-KEM-768 Official C2SP/CCTV KAT & Roundtrips
// ============================================================================

#[test]
fn test_3_fips203_mlkem768_deterministic_kat_and_c2sp_cctv_accumulated() {
    // Official NIST FIPS 203 Final / C2SP CCTV 100-iteration accumulated vector
    // (bit-for-bit identical to Go 1.24 FIPS-140-3 certified crypto/mlkem TestAccumulated -short)
    let mut rng = Shake128Xof::new();
    let mut acc = Shake128Xof::new();
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    let mut m = [0u8; 32];
    let mut ct1 = [0u8; MLKEM768_CT_LEN];

    for _ in 0..100 {
        rng.squeeze(&mut d);
        rng.squeeze(&mut z);
        let (ek, dk) = mlkem768_keygen_internal(&d, &z);
        assert_eq!(ek.as_bytes().len(), MLKEM768_EK_LEN);
        assert_eq!(dk.as_bytes().len(), MLKEM768_DK_LEN);
        assert_eq!(dk.encapsulation_key().as_bytes(), ek.as_bytes());
        acc.absorb(ek.as_bytes());

        rng.squeeze(&mut m);
        let (k, ct) = mlkem768_encaps_internal(&ek, &m);
        assert_eq!(ct.as_bytes().len(), MLKEM768_CT_LEN);
        assert_eq!(k.as_bytes().len(), MLKEM768_SS_LEN);
        acc.absorb(ct.as_bytes());
        acc.absorb(k.as_bytes());

        let kk = mlkem768_decaps_internal(&dk, &ct);
        assert_eq!(kk.as_bytes(), k.as_bytes());

        rng.squeeze(&mut ct1);
        let k1 = mlkem768_decaps_internal(&dk, &MlKem768Ciphertext(ct1));
        acc.absorb(k1.as_bytes());
    }

    let mut digest = [0u8; 32];
    acc.squeeze(&mut digest);
    assert_eq!(
        hex_encode(&digest),
        "1114b1b6699ed191734fa339376afa7e285c9e6acf6ff0177d346696ce564415"
    );

    // Random CSPRNG KeyGen / Encaps / Decaps roundtrips + serialization roundtrips
    for _ in 0..8 {
        let kp = MlKem768KeyPair::generate().unwrap();
        let ek_round = MlKem768EncapsulationKey::from_bytes(kp.encapsulation_key().as_bytes())
            .expect("valid ek");
        let dk_round = MlKem768DecapsulationKey::from_bytes(kp.decapsulation_key().as_bytes())
            .expect("valid dk");

        let (ss_enc, ct) = ek_round.encapsulate().unwrap();
        let ss_dec = dk_round.decapsulate(&ct);
        let ss_fast = kp.decapsulate_fast(&ct);
        assert_eq!(ss_enc.as_bytes(), ss_dec.as_bytes());
        assert_eq!(ss_enc.as_bytes(), ss_fast.as_bytes());
    }
}

// ============================================================================
// Test 4: FIPS 203 ML-KEM-768 Modulus Check (>= 3329) & Implicit Rejection
// ============================================================================

#[test]
fn test_4_fips203_mlkem768_modulus_check_and_implicit_rejection() {
    let d = [0x11u8; 32];
    let z = [0x22u8; 32];
    let m = [0x33u8; 32];
    let kp = MlKem768KeyPair::from_seed(&d, &z);
    let ek_bytes = *kp.encapsulation_key().as_bytes();
    let dk_bytes = *kp.decapsulation_key().as_bytes();

    // 4A. Strict FIPS 203 Section 7.2 modulus check: reject ANY coefficient >= 3329 (0x0D01)
    for bad_coeff in [3329u16, 3330u16, 4095u16] {
        // Test at start (poly 0 coeff 0), middle (poly 1 coeff 127 at 3-byte boundary 3*63=189), and end (poly 2 coeff 255)
        for &(byte_off, is_odd_coeff) in &[
            (0usize, false),
            (0usize, true),
            (384 + 189, false),
            (384 + 189, true),
            (1152 - 3, false),
            (1152 - 3, true),
        ] {
            let mut bad_ek = ek_bytes;
            if !is_odd_coeff {
                bad_ek[byte_off] = (bad_coeff & 0xFF) as u8;
                bad_ek[byte_off + 1] = (bad_ek[byte_off + 1] & 0xF0) | ((bad_coeff >> 8) as u8);
            } else {
                bad_ek[byte_off + 1] =
                    (bad_ek[byte_off + 1] & 0x0F) | (((bad_coeff & 0x0F) as u8) << 4);
                bad_ek[byte_off + 2] = (bad_coeff >> 4) as u8;
            }
            assert!(
                MlKem768EncapsulationKey::from_bytes(&bad_ek).is_err(),
                "ML-KEM-768 ek MUST reject coeff={bad_coeff} at off={byte_off} odd={is_odd_coeff}"
            );
        }
    }
    assert!(MlKem768EncapsulationKey::from_bytes(&ek_bytes[..1183]).is_err());

    // 4B. Strict FIPS 203 Section 7.3 dk validation: reject corrupted H(ek) or wrong length
    let mut bad_dk_h = dk_bytes;
    bad_dk_h[2336] ^= 0x01;
    assert!(MlKem768DecapsulationKey::from_bytes(&bad_dk_h).is_err());
    assert!(MlKem768DecapsulationKey::from_bytes(&dk_bytes[..2399]).is_err());

    // 4C. Constant-time FO implicit rejection: flipping ANY bit in ciphertext returns exact J(z || c')!
    let (ss_valid, ct) = kp.encapsulate_internal_fast(&m);
    assert_eq!(kp.decapsulate_fast(&ct).as_bytes(), ss_valid.as_bytes());

    for flip_pos in [0usize, 1, 319, 320, 640, 959, 960, 1024, 1087] {
        let mut tampered_ct = *ct.as_bytes();
        tampered_ct[flip_pos] ^= 0x01;
        let ss_rej = kp.decapsulate_fast(&MlKem768Ciphertext(tampered_ct));
        assert_ne!(
            ss_rej.as_bytes(),
            ss_valid.as_bytes(),
            "1-bit flip at ct[{flip_pos}] MUST NOT yield valid shared secret"
        );
        // Verify exact FIPS 203 implicit rejection formula: K_bar = SHAKE256(z || tampered_ct, 32)
        let mut expected_kbar = [0u8; 32];
        let mut xof = Shake256Xof::new();
        xof.absorb(&z);
        xof.absorb(&tampered_ct);
        xof.squeeze(&mut expected_kbar);
        assert_eq!(
            ss_rej.as_bytes(),
            &expected_kbar,
            "implicit rejection at ct[{flip_pos}] must equal exact J(z || ct')"
        );
    }
}

// ============================================================================
// Test 5: TAE3 Suite 6 (`PQ_HYBRID_MLKEM768_XCHACHA20`) Roundtrip & Tamper Suite
// ============================================================================

#[test]
fn test_5_tae3_suite6_pq_hybrid_roundtrip_uniqueness_and_tamper_resistance() {
    // 5A. CipherSuite parser aliases, IDs, KDF binding & envelope overhead bound
    for alias in [
        "PQ_HYBRID_MLKEM768_XCHACHA20",
        "pq_hybrid_mlkem768_xchacha20",
        "PQ_HYBRID",
        "ML_KEM_768",
        "ML-KEM-768",
        "MLKEM768",
        "POST_QUANTUM",
        "PQ",
        "HYBRID_PQ",
    ] {
        let s = CipherSuite::parse(alias).expect(alias);
        assert_eq!(s, CipherSuite::PqHybridMlKem768XChaCha20);
        assert_eq!(s.cipher_id(), 6);
        assert_eq!(s.nonce_len(), 24);
        assert_eq!(s.default_kdf(), KdfSuite::PqHybridShake256Blake3);
        assert_eq!(s.default_kdf().kdf_id(), 5);
        assert_eq!(CipherSuite::from_cipher_id(6), Some(s));
        assert_eq!(CipherSuite::parse(s.as_str()).unwrap(), s);
    }

    let master_key = generate_random_key().unwrap();
    let wrong_key = generate_random_key().unwrap();
    let aad = b"tenant=quantum_lab:table=trajectories:seg=9001";
    let pt = b"POST_QUANTUM_HYBRID_SECRET_PAYLOAD_MLKEM768_X25519_XCHACHA20";

    let sealed1 = encrypt_aead_with_suite(
        42,
        CipherSuite::PqHybridMlKem768XChaCha20,
        &master_key,
        aad,
        pt,
    )
    .unwrap();
    let sealed2 = encrypt_aead_with_suite(
        42,
        CipherSuite::PqHybridMlKem768XChaCha20,
        &master_key,
        aad,
        pt,
    )
    .unwrap();

    // Envelope header metadata & overhead invariant
    assert_eq!(&sealed1[0..4], b"TAE3");
    assert!(is_aead_envelope(&sealed1));
    assert_eq!(envelope_key_id(&sealed1), Some(42));
    assert_eq!(
        envelope_cipher_suite(&sealed1),
        Some(CipherSuite::PqHybridMlKem768XChaCha20)
    );
    assert_eq!(
        envelope_kdf_suite(&sealed1),
        Some(KdfSuite::PqHybridShake256Blake3)
    );
    let overhead = sealed1.len() - pt.len();
    assert_eq!(overhead, 13 + 24 + 1088 + 32 + 16);
    assert!(overhead <= TAE_MAX_ENVELOPE_OVERHEAD);
    assert!(!contains_subslice(&sealed1, pt));

    // Fresh per-envelope nonces, ML-KEM ciphertexts, and X25519 ephemeral public keys
    assert_ne!(&sealed1[13..37], &sealed2[13..37], "nonces must be unique");
    assert_ne!(
        &sealed1[37..37 + 1088],
        &sealed2[37..37 + 1088],
        "ML-KEM ciphertexts must be unique"
    );
    assert_ne!(
        &sealed1[37 + 1088..37 + 1120],
        &sealed2[37 + 1088..37 + 1120],
        "X25519 ephemeral pubkeys must be unique"
    );

    // Interop between standalone `encrypt_aead_with_suite`/`decrypt_aead` and `PqHybridKeyPair` fast path
    let kp = PqHybridKeyPair::from_master_key(&master_key);
    assert_eq!(decrypt_aead(&master_key, aad, &sealed1).unwrap(), pt);
    assert_eq!(
        decrypt_aead_pq_hybrid_with_keypair(&kp, aad, &sealed1).unwrap(),
        pt
    );
    let sealed_fast = encrypt_aead_pq_hybrid_with_keypair(42, &kp, aad, pt).unwrap();
    assert_eq!(decrypt_aead(&master_key, aad, &sealed_fast).unwrap(), pt);

    // Empty payload & 64 KiB payload boundaries
    let empty_env = encrypt_aead_pq_hybrid_with_keypair(42, &kp, aad, b"").unwrap();
    assert_eq!(
        decrypt_aead_pq_hybrid_with_keypair(&kp, aad, &empty_env).unwrap(),
        b""
    );
    assert!(decrypt_aead_pq_hybrid_with_keypair(&kp, aad, &empty_env[..empty_env.len() - 1]).is_err());

    let big_pt: Vec<u8> = (0..65_536usize).map(|i| ((i * 29) ^ (i >> 5)) as u8).collect();
    let big_env = encrypt_aead_pq_hybrid_with_keypair(42, &kp, aad, &big_pt).unwrap();
    assert_eq!(
        decrypt_aead_pq_hybrid_with_keypair(&kp, aad, &big_env).unwrap(),
        big_pt
    );

    // Wrong key & wrong AAD fail closed
    assert!(decrypt_aead(&wrong_key, aad, &sealed1).is_err());
    assert!(decrypt_aead(&master_key, b"wrong-aad", &sealed1).is_err());

    // Cipher-downgrade & KDF-downgrade rejection
    for target_cipher in 1u8..=5u8 {
        let mut down = sealed1.clone();
        down[4] = target_cipher;
        assert!(
            decrypt_aead(&master_key, aad, &down).is_err(),
            "must reject cipher downgrade to id={target_cipher}"
        );
    }
    for target_kdf in 1u8..=4u8 {
        let mut down = sealed1.clone();
        down[5] = target_kdf;
        assert!(
            decrypt_aead(&master_key, aad, &down).is_err(),
            "must reject KDF downgrade to id={target_kdf}"
        );
    }

    // 1-bit flips across header (0..37), ML-KEM ct samples, ALL 32 bytes of X25519 epk,
    // ciphertext, and ALL 16 bytes of Poly1305 tag!
    let mut probe_indices: Vec<usize> = (0..37).collect();
    probe_indices.extend([37, 38, 250, 600, 996, 1124]); // ML-KEM ct region
    probe_indices.extend(37 + 1088..37 + 1120); // ALL 32 bytes of X25519 epk
    probe_indices.extend(37 + 1120..sealed1.len()); // ALL payload ct + Poly1305 tag bytes

    for idx in probe_indices {
        let mut tampered = sealed1.clone();
        tampered[idx] ^= 0x01;
        assert!(
            decrypt_aead_pq_hybrid_with_keypair(&kp, aad, &tampered).is_err(),
            "TAE3 Suite 6 FAILED to reject 1-bit flip at byte {idx}/{}",
            sealed1.len()
        );
    }

    // Replacing X25519 epk with all-zero low-order point MUST fail closed
    let mut low_order_env = sealed1.clone();
    low_order_env[37 + 1088..37 + 1120].fill(0u8);
    assert!(decrypt_aead_pq_hybrid_with_keypair(&kp, aad, &low_order_env).is_err());
}

// ============================================================================
// Test 6: KeyRing Coexistence, Rotation, Named PQ Keys, Vault & Shredding
// ============================================================================

#[test]
fn test_6_keyring_pq_hybrid_coexistence_rotation_shredding_and_vault() {
    let k1 = generate_random_key().unwrap();
    let k2 = generate_random_key().unwrap();
    let kr = KeyRing::new(1, k1);

    let all_six = [
        CipherSuite::Aes256Gcm,
        CipherSuite::XChaCha20Poly1305,
        CipherSuite::CascadeAes256GcmXChaCha20,
        CipherSuite::SivXChaCha20Blake3,
        CipherSuite::AppleDataProtectionHybrid,
        CipherSuite::PqHybridMlKem768XChaCha20,
    ];

    let mut envelopes = Vec::new();
    for (i, &suite) in all_six.iter().enumerate() {
        kr.set_cipher_suite(suite).unwrap();
        if i == 4 {
            kr.rotate(2, k2).unwrap();
        }
        let pt = format!("suite-{i}-{}", suite.as_str());
        let env = kr.encrypt(b"all-six-coexist", pt.as_bytes()).unwrap();
        assert_eq!(envelope_cipher_suite(&env), Some(suite));
        envelopes.push((suite, pt, env));
    }

    // Every historical & post-quantum envelope decrypts transparently on the same KeyRing
    for (suite, pt, env) in &envelopes {
        let dec = kr.decrypt(b"all-six-coexist", env).unwrap();
        assert_eq!(dec, pt.as_bytes(), "decrypt failed for {suite:?}");
    }

    // Rewrap old AES-256-GCM (kid=1) envelope up to Post-Quantum Suite 6 (kid=2) and retire kid=1!
    let upgraded = kr.rewrap_envelope(b"all-six-coexist", &envelopes[0].2).unwrap();
    assert_eq!(
        envelope_cipher_suite(&upgraded),
        Some(CipherSuite::PqHybridMlKem768XChaCha20)
    );
    assert_eq!(envelope_key_id(&upgraded), Some(2));
    assert!(kr.retire_key(1).unwrap());
    assert!(kr.decrypt(b"all-six-coexist", &envelopes[0].2).is_err());
    assert_eq!(
        kr.decrypt(b"all-six-coexist", &upgraded).unwrap(),
        envelopes[0].1.as_bytes()
    );

    // Named KMS key pinned to PQ_HYBRID_MLKEM768_XCHACHA20 + rotation + vault persistence + shred
    let named_k1 = generate_random_key().unwrap();
    let named_k2 = generate_random_key().unwrap();
    assert_eq!(
        kr.register_named_key_with_cipher(
            "pq_eu_pii",
            named_k1,
            CipherSuite::PqHybridMlKem768XChaCha20
        )
        .unwrap(),
        1
    );
    let ct_v1 = kr
        .encrypt_named("pq_eu_pii", b"col:ssn", b"999-00-1234")
        .unwrap();
    assert_eq!(
        envelope_cipher_suite(&ct_v1),
        Some(CipherSuite::PqHybridMlKem768XChaCha20)
    );
    assert_eq!(envelope_key_id(&ct_v1), Some(1));

    assert_eq!(kr.rotate_named_key("pq_eu_pii", named_k2).unwrap(), 2);
    let ct_v2 = kr
        .encrypt_named("pq_eu_pii", b"col:ssn", b"888-11-5678")
        .unwrap();
    assert_eq!(envelope_key_id(&ct_v2), Some(2));
    assert_eq!(
        kr.decrypt_named("pq_eu_pii", b"col:ssn", &ct_v1).unwrap(),
        b"999-00-1234"
    );
    assert_eq!(
        kr.decrypt_named("pq_eu_pii", b"col:ssn", &ct_v2).unwrap(),
        b"888-11-5678"
    );

    // Export sealed vault (encrypted under master Suite 6!) and import into fresh KeyRing
    let vault_blob = kr.export_named_keys_sealed().unwrap();
    assert_eq!(
        envelope_cipher_suite(&vault_blob),
        Some(CipherSuite::PqHybridMlKem768XChaCha20)
    );
    let spec = format!(
        r#"{{"active_kid": 2, "cipher_suite": "PQ_HYBRID_MLKEM768_XCHACHA20", "keys": {{"2": "{}"}}}}"#,
        hex_encode(&k2)
    );
    let kr_reopened = KeyRing::parse_spec(&spec).unwrap();
    assert_eq!(
        kr_reopened.cipher_suite(),
        CipherSuite::PqHybridMlKem768XChaCha20
    );
    assert_eq!(kr_reopened.import_named_keys_sealed(&vault_blob).unwrap(), 1);
    assert_eq!(
        kr_reopened.named_key_cipher("pq_eu_pii").unwrap(),
        CipherSuite::PqHybridMlKem768XChaCha20
    );
    assert_eq!(
        kr_reopened
            .decrypt_named("pq_eu_pii", b"col:ssn", &ct_v1)
            .unwrap(),
        b"999-00-1234"
    );
    assert_eq!(
        kr_reopened
            .decrypt_named("pq_eu_pii", b"col:ssn", &ct_v2)
            .unwrap(),
        b"888-11-5678"
    );

    // Crypto-shred named PQ key -> immediate permanent unrecoverability
    assert!(kr_reopened.shred_named_key("pq_eu_pii").unwrap());
    assert!(!kr_reopened.has_named_key("pq_eu_pii").unwrap());
    assert!(kr_reopened.decrypt_named("pq_eu_pii", b"col:ssn", &ct_v1).is_err());
    assert!(kr_reopened.decrypt_named("pq_eu_pii", b"col:ssn", &ct_v2).is_err());

    // Lock and zeroize master KeyRing -> fails closed
    kr.lock_and_zeroize().unwrap();
    assert!(kr.encrypt(b"x", b"y").is_err());
    assert!(kr.decrypt(b"all-six-coexist", &upgraded).is_err());
}

// ============================================================================
// Test 7: TraceInclusionProof Build & Verify across 1..=10,000 Leaves + JSON
// ============================================================================

#[test]
fn test_7_trace_inclusion_proof_sizes_1_to_10000_and_json_roundtrip() {
    let verify_key = derive_key_from_secret("trajectdb-merkle-attestation-key-v190");

    for &n in &[1usize, 2, 3, 4, 5, 7, 16, 17, 100, 1_000, 10_000] {
        let entries: Vec<TraceLeafEntry> = (0..n as u64)
            .map(|i| {
                let mut ch = [0u8; 32];
                ch[..8].copy_from_slice(&i.to_le_bytes());
                ch[8..16].copy_from_slice(&(n as u64).to_le_bytes());
                TraceLeafEntry {
                    trace_id: format!("tr_{n}_{i:08x}"),
                    tenant_id: format!("tenant_{}", i % 5),
                    span_count: (i % 64) + 1,
                    content_hash: ch,
                    sealed_at_ns: 1_780_000_000_000_000_000 + i * 1_000,
                }
            })
            .collect();

        let tree = TraceMerkleTree::build(&entries).unwrap();
        assert_eq!(tree.len(), n);
        let root = tree.root();

        let indices: Vec<usize> = if n <= 17 {
            (0..n).collect()
        } else {
            vec![0, 1, 2, n / 3, n / 2, n - 2, n - 1]
        };

        for idx in indices {
            let proof = tree.prove(idx, &verify_key).unwrap();
            assert!(
                verify_inclusion_proof(&proof, &root, &verify_key).unwrap(),
                "proof failed for n={n}, idx={idx}"
            );
            assert!(verify_inclusion_proof_merkle_only(&proof, &root).unwrap());

            // Canonical JSON roundtrip (both direct & unified VerifiableProof parser)
            let json = proof.to_json();
            let parsed = TraceInclusionProof::from_json(&json).unwrap();
            assert_eq!(parsed, proof);
            assert!(verify_inclusion_proof(&parsed, &root, &verify_key).unwrap());

            let unified = VerifiableProof::from_json(&json).unwrap();
            assert_eq!(unified, VerifiableProof::Inclusion(proof));
        }

        // prove_by_trace_id lookup check
        let last = &entries[n - 1];
        let by_id = tree
            .prove_by_trace_id(&last.trace_id, &last.tenant_id, &verify_key)
            .unwrap();
        assert!(verify_inclusion_proof(&by_id, &root, &verify_key).unwrap());
    }
}

// ============================================================================
// Test 8: TraceInclusionProof Adversarial Forgery & Tamper Rejection
// ============================================================================

#[test]
fn test_8_trace_inclusion_proof_adversarial_forgery_rejection() {
    let verify_key = derive_key_from_secret("trajectdb-proof-verify-key");
    let wrong_key = derive_key_from_secret("trajectdb-wrong-verify-key");

    let entries: Vec<TraceLeafEntry> = (0..13u64)
        .map(|i| TraceLeafEntry {
            trace_id: format!("trace-adv-{i:04}"),
            tenant_id: format!("tenant_{}", i % 3),
            span_count: 5 + i,
            content_hash: [i as u8 + 1; 32],
            sealed_at_ns: 1_785_000_000_000_000_000 + i,
        })
        .collect();
    let tree = TraceMerkleTree::build(&entries).unwrap();
    let root = tree.root();
    let proof = tree.prove(5, &verify_key).unwrap();
    assert!(verify_inclusion_proof(&proof, &root, &verify_key).unwrap());

    // 1. Wrong attestation key
    assert!(!verify_inclusion_proof(&proof, &root, &wrong_key).unwrap());

    // 2. Wrong expected Merkle root
    let mut bad_root = root;
    bad_root[0] ^= 0x01;
    assert!(!verify_inclusion_proof(&proof, &bad_root, &verify_key).unwrap());

    // 3. Forged sibling hash
    let mut p = proof.clone();
    p.siblings[0].1[15] ^= 0x80;
    assert!(!verify_inclusion_proof(&p, &root, &verify_key).unwrap());

    // 4. Flipped sibling orientation (`is_right`)
    let mut p = proof.clone();
    p.siblings[0].0 = !p.siblings[0].0;
    assert!(!verify_inclusion_proof(&p, &root, &verify_key).unwrap());

    // 5. Truncated / extended sibling path
    let mut p = proof.clone();
    p.siblings.pop();
    assert!(!verify_inclusion_proof(&p, &root, &verify_key).unwrap());
    let mut p = proof.clone();
    p.siblings.push((true, [0xAAu8; 32]));
    assert!(!verify_inclusion_proof(&p, &root, &verify_key).unwrap());

    // 6. Tampered tenant_id (cross-tenant forgery!)
    let mut p = proof.clone();
    p.tenant_id = "tenant_attacker".into();
    assert!(!verify_inclusion_proof(&p, &root, &verify_key).unwrap());

    // 7. Tampered trace_id / span_count / content_hash / sealed_at_ns / leaf_hash / mac
    let mut p = proof.clone();
    p.trace_id = "trace-adv-9999".into();
    assert!(!verify_inclusion_proof(&p, &root, &verify_key).unwrap());

    let mut p = proof.clone();
    p.span_count += 1;
    assert!(!verify_inclusion_proof(&p, &root, &verify_key).unwrap());

    let mut p = proof.clone();
    p.content_hash[0] ^= 0xFF;
    assert!(!verify_inclusion_proof(&p, &root, &verify_key).unwrap());

    let mut p = proof.clone();
    p.sealed_at_ns += 1;
    assert!(!verify_inclusion_proof(&p, &root, &verify_key).unwrap());

    let mut p = proof.clone();
    p.leaf_hash[0] ^= 0x01;
    assert!(!verify_inclusion_proof(&p, &root, &verify_key).unwrap());

    let mut p = proof.clone();
    p.attestation_mac[31] ^= 0x01;
    assert!(!verify_inclusion_proof(&p, &root, &verify_key).unwrap());

    // 8. Leaf vs internal-node domain separation (RFC 6962 second-preimage defense)
    let leaf = compute_trace_leaf_hash("x", "y", 1, &[0u8; 32], 0);
    let node = hash_merkle_node(&[0u8; 32], &[0u8; 32]);
    assert_ne!(leaf, node);
}

// ============================================================================
// Test 9: CryptoErasureProof GDPR Receipt Generation, Audit Chain & Tampering
// ============================================================================

#[test]
fn test_9_crypto_erasure_proof_gdpr_lifecycle_and_tamper_rejection() {
    let master_key = generate_random_key().unwrap();
    let kr = KeyRing::new(1, master_key).with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20);
    let tenant_key = generate_random_key().unwrap();
    kr.register_named_key_with_cipher(
        "gdpr_tenant_eu_42",
        tenant_key,
        CipherSuite::PqHybridMlKem768XChaCha20,
    )
    .unwrap();

    // 1. Encrypt regulated PII under PQ-hybrid named key
    let sealed_pii = kr
        .encrypt_named("gdpr_tenant_eu_42", b"table=patients:col=ssn", b"EU-PII-SECRET-42")
        .unwrap();
    assert_eq!(
        kr.decrypt_named("gdpr_tenant_eu_42", b"table=patients:col=ssn", &sealed_pii)
            .unwrap(),
        b"EU-PII-SECRET-42"
    );

    // 2. Capture public-only metadata fingerprint BEFORE shredding (NEVER hashes raw secret key!)
    let key_fp = kr.named_key_public_fingerprint("gdpr_tenant_eu_42").unwrap();
    assert_ne!(key_fp, [0u8; 32]);
    let raw_key_hash = trajectdb::crypto::blake3::hash(&tenant_key);
    assert_ne!(key_fp, raw_key_hash);

    // 3. Shred key & confirm permanent unrecoverability
    assert!(kr.shred_named_key("gdpr_tenant_eu_42").unwrap());
    assert!(
        kr.decrypt_named("gdpr_tenant_eu_42", b"table=patients:col=ssn", &sealed_pii)
            .is_err()
    );

    // 4. Advance BLAKE3 SIEM audit chain and issue signed GDPR CryptoErasureProof
    let genesis_tip = [0u8; 32];
    let tip1 = advance_audit_chain_tip(&genesis_tip, b"CREATE ENCRYPTION KEY gdpr_tenant_eu_42");
    let tip2 = advance_audit_chain_tip(&tip1, b"SHRED ENCRYPTION KEY gdpr_tenant_eu_42 v1");
    let receipt_key = derive_key_from_secret("cluster-erasure-receipt-signing-key");
    let wrong_receipt_key = derive_key_from_secret("attacker-forged-key");

    let receipt = CryptoErasureProof::issue(
        CryptoErasureParams {
            key_name: "gdpr_tenant_eu_42".into(),
            key_version: 1,
            cipher_suite: CipherSuite::PqHybridMlKem768XChaCha20.as_str().into(),
            destroyed_key_fingerprint_blake3: key_fp,
            shredded_at_ns: 1_785_123_456_789_000_000,
            affected_tables: vec!["spans".into(), "patients".into(), "patients".into()],
            affected_shard_ids: vec![3, 1, 2, 0, 2],
            memtables_zeroized: true,
            query_cache_invalidated: true,
            audit_chain_tip: tip2,
        },
        &receipt_key,
    )
    .unwrap();

    // Canonicalization sorted & deduplicated tables and shards
    assert_eq!(receipt.affected_tables, vec!["patients", "spans"]);
    assert_eq!(receipt.affected_shard_ids, vec![0, 1, 2, 3]);

    // Verify receipt + JSON roundtrip + unified VerifiableProof dispatch
    assert!(verify_erasure_proof(&receipt, Some(&tip2), &receipt_key).unwrap());
    assert!(verify_erasure_proof(&receipt, None, &receipt_key).unwrap());

    let json = receipt.to_json();
    let parsed = CryptoErasureProof::from_json(&json).unwrap();
    assert_eq!(parsed, receipt);
    assert!(verify_erasure_proof(&parsed, Some(&tip2), &receipt_key).unwrap());
    assert_eq!(
        VerifiableProof::from_json(&json).unwrap(),
        VerifiableProof::Erasure(receipt.clone())
    );

    // 5. Audit-chain binding & tamper rejection
    assert!(!verify_erasure_proof(&receipt, Some(&tip1), &receipt_key).unwrap());
    assert!(!verify_erasure_proof(&receipt, Some(&tip2), &wrong_receipt_key).unwrap());

    let mut t = receipt.clone();
    t.key_name = "other_tenant".into();
    assert!(!verify_erasure_proof(&t, Some(&tip2), &receipt_key).unwrap());

    let mut t = receipt.clone();
    t.key_version = 2;
    assert!(!verify_erasure_proof(&t, Some(&tip2), &receipt_key).unwrap());

    let mut t = receipt.clone();
    t.affected_tables.push("billing".into());
    assert!(!verify_erasure_proof(&t, Some(&tip2), &receipt_key).unwrap());

    let mut t = receipt.clone();
    t.affected_shard_ids.pop();
    assert!(!verify_erasure_proof(&t, Some(&tip2), &receipt_key).unwrap());

    let mut t = receipt.clone();
    t.shredded_at_ns += 1;
    assert!(!verify_erasure_proof(&t, Some(&tip2), &receipt_key).unwrap());

    let mut t = receipt.clone();
    t.destroyed_key_fingerprint_blake3[0] ^= 0x01;
    assert!(!verify_erasure_proof(&t, Some(&tip2), &receipt_key).unwrap());

    let mut t = receipt.clone();
    t.pq_or_hmac_receipt_tag[0] ^= 0x01;
    assert!(!verify_erasure_proof(&t, Some(&tip2), &receipt_key).unwrap());

    // 6. Incomplete erasure receipts MUST NOT validate even when legitimately signed!
    let incomplete_mem = CryptoErasureProof::issue(
        CryptoErasureParams {
            key_name: "gdpr_incomplete".into(),
            key_version: 1,
            cipher_suite: "AES256_GCM".into(),
            destroyed_key_fingerprint_blake3: compute_key_metadata_fingerprint(
                "gdpr_incomplete",
                1,
                "AES256_GCM",
                b"meta",
            ),
            shredded_at_ns: 1_785_123_456_789_000_000,
            affected_tables: vec!["patients".into()],
            affected_shard_ids: vec![0],
            memtables_zeroized: false,
            query_cache_invalidated: true,
            audit_chain_tip: tip2,
        },
        &receipt_key,
    )
    .unwrap();
    assert!(!verify_erasure_proof(&incomplete_mem, Some(&tip2), &receipt_key).unwrap());

    let incomplete_cache = CryptoErasureProof::issue(
        CryptoErasureParams {
            key_name: "gdpr_incomplete_cache".into(),
            key_version: 1,
            cipher_suite: "AES256_GCM".into(),
            destroyed_key_fingerprint_blake3: compute_key_metadata_fingerprint(
                "gdpr_incomplete_cache",
                1,
                "AES256_GCM",
                b"meta",
            ),
            shredded_at_ns: 1_785_123_456_789_000_000,
            affected_tables: vec!["patients".into()],
            affected_shard_ids: vec![0],
            memtables_zeroized: true,
            query_cache_invalidated: false,
            audit_chain_tip: tip2,
        },
        &receipt_key,
    )
    .unwrap();
    assert!(!verify_erasure_proof(&incomplete_cache, Some(&tip2), &receipt_key).unwrap());
}

// ============================================================================
// Test 10: Concurrent Multi-Threaded TAE3 Suite 6 KeyRing Stress Test
// ============================================================================

#[test]
fn test_10_concurrent_multithreaded_pq_hybrid_keyring_stress() {
    let kr = Arc::new(
        KeyRing::new(1, generate_random_key().unwrap())
            .with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20),
    );
    kr.register_named_key_with_cipher(
        "shared_pq_col",
        generate_random_key().unwrap(),
        CipherSuite::PqHybridMlKem768XChaCha20,
    )
    .unwrap();

    let mut handles = Vec::new();
    for tid in 0..8usize {
        let kr_c = Arc::clone(&kr);
        handles.push(thread::spawn(move || {
            for iter in 0..25usize {
                let aad = format!("thread={tid}:iter={iter}");
                let pt = format!("pq-concurrent-payload-{tid}-{iter}-{}", "X".repeat(256));
                let sealed = kr_c.encrypt(aad.as_bytes(), pt.as_bytes()).unwrap();
                assert_eq!(
                    envelope_cipher_suite(&sealed),
                    Some(CipherSuite::PqHybridMlKem768XChaCha20)
                );
                let dec = kr_c.decrypt(aad.as_bytes(), &sealed).unwrap();
                assert_eq!(dec, pt.as_bytes());

                let named_ct = kr_c
                    .encrypt_named("shared_pq_col", aad.as_bytes(), pt.as_bytes())
                    .unwrap();
                let named_dec = kr_c
                    .decrypt_named("shared_pq_col", aad.as_bytes(), &named_ct)
                    .unwrap();
                assert_eq!(named_dec, pt.as_bytes());
            }
        }));
    }

    for h in handles {
        h.join().expect("worker thread panicked");
    }
}
