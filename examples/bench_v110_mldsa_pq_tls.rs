//! Reproducible Release Benchmark for TrajectDB v1.10.0 Track 1:
//! Pure-Rust NIST FIPS 204 `ML-DSA-65`, RFC 8032 `Ed25519`, Hybrid PQ Offline Verifiable Proofs
//! (`PROVE TRACE` & `PROVE ERASURE` with ZERO server secrets), and Live Wire-Standard IETF
//! `X25519MLKEM768` (`0x11ec`) Post-Quantum TLS 1.3 / mTLS vs Classical `X25519`.
//!
//! Workloads & Cryptographic Verification Gates:
//! 1. NIST FIPS 204 `ML-DSA-65` deterministic KAT (OpenSSL 4.1.0 SHA3-256 cross-check) +
//!    KeyGen / Sign (deterministic & hedged) / Verify latency (`us`) & throughput (1T & MT).
//! 2. RFC 8032 §7.1 `Ed25519` official KAT + malleability rejection + KeyGen / Sign / Verify
//!    latency (`us`) & throughput (1T & MT).
//! 3. Hybrid `ML-DSA-65 + Ed25519` offline `PROVE TRACE` (100,000-trace Merkle tree) &
//!    `PROVE ERASURE` (GDPR crypto-shredding receipt) issue/verify P50/P99 latency with
//!    ZERO server secrets + tamper rejection on each independent signature half.
//! 4. Live loopback TCP TLS 1.3 & mTLS handshakes negotiating real IETF `X25519MLKEM768 (0x11ec)`
//!    vs classical `X25519 (0x001d)` (P50/P95/P99 ms, handshakes/sec, 100% echo parity).
//!
//! Usage:
//!   cargo run --locked --release --example bench_v110_mldsa_pq_tls

use std::hint::black_box;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rustls::NamedGroup;

use trajectdb::codec::base64::{hex_decode, hex_encode};
use trajectdb::crypto::ed25519::{
    Ed25519SigningKey, ed25519_public_key_from_seed, ed25519_sign, ed25519_verify,
};
use trajectdb::crypto::mldsa65::{
    MLDSA65_PK_LEN, MLDSA65_SIG_LEN, MLDSA65_SK_LEN, MlDsa65KeyPair, mldsa65_keygen_internal,
};
use trajectdb::crypto::mlkem768::sha3_256;
use trajectdb::crypto::proofs::{
    CryptoErasureParams, CryptoErasureProof, HYBRID_PQ_PK_LEN, HYBRID_PQ_SIG_LEN,
    HybridPqSigningKey, HybridPqVerifyingKey, TraceInclusionProof, TraceLeafEntry, TraceMerkleTree,
    advance_audit_chain_tip, compute_key_metadata_fingerprint, verify_erasure_proof_offline,
    verify_inclusion_proof_offline,
};
use trajectdb::crypto::tls::{
    TlsClientConfig, TlsServerConfig, X25519MLKEM768, classical_crypto_provider,
};

fn percentile(sorted: &[f64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = (((sorted.len() - 1) as f64) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

fn summarize_latencies(mut samples: Vec<f64>) -> (f64, f64, f64, f64) {
    samples.sort_by(|a, b| a.total_cmp(b));
    let mean = samples.iter().sum::<f64>() / (samples.len().max(1) as f64);
    let p50 = percentile(&samples, 0.50);
    let p95 = percentile(&samples, 0.95);
    let p99 = percentile(&samples, 0.99);
    (mean, p50, p95, p99)
}

fn verify_mldsa65_kat() {
    let t0 = Instant::now();
    let seq_xi: [u8; 32] = core::array::from_fn(|i| i as u8);
    let (pk, sk) = mldsa65_keygen_internal(&seq_xi);
    assert_eq!(pk.as_bytes().len(), MLDSA65_PK_LEN);
    assert_eq!(sk.as_bytes().len(), MLDSA65_SK_LEN);
    assert_eq!(
        hex_encode(&sha3_256(pk.as_bytes())),
        "1800725067e388d837d911fe4f66101cc1961b1bb755030dc574272cfb00013f"
    );
    assert_eq!(
        hex_encode(&sha3_256(sk.as_bytes())),
        "4ecfbd119980b1090a7feda39c225539ffa3ef3ff673b239b60189bfd4541170"
    );

    let msg = b"TrajectDB FIPS 204 ML-DSA-65 KAT";
    let sig_det = sk.sign_deterministic(msg, b"").unwrap();
    assert_eq!(sig_det.as_bytes().len(), MLDSA65_SIG_LEN);
    assert_eq!(
        hex_encode(&sha3_256(sig_det.as_bytes())),
        "4d9581078e07c5a1c475486eb8a37fc87efe6706fbf866e32adc77caca2e26eb"
    );
    assert!(pk.verify(msg, &sig_det, b""));

    let ctx = b"tdb-hybrid-sig-v1";
    let sig_ctx = sk.sign_deterministic(msg, ctx).unwrap();
    assert_eq!(
        hex_encode(&sha3_256(sig_ctx.as_bytes())),
        "ff4660cc2639fa359f10bdc9076b996ca7332b991bd7e4f7040cb507b9d9ae1e"
    );
    assert!(pk.verify(msg, &sig_ctx, ctx));
    assert!(!pk.verify(msg, &sig_ctx, b""));

    // Bit-flip rejection spot check across c_tilde, z, and h
    for pos in [0usize, 48, 1600, 3248, 3308] {
        let mut bad = *sig_ctx.as_bytes();
        bad[pos] ^= 0x01;
        assert!(!pk.verify_bytes(msg, &bad, ctx));
    }

    let ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "  FIPS 204 ML-DSA-65 KAT (OpenSSL 4.1.0 SHA3-256 parity + tamper checks): VERIFIED in {ms:.2} ms\n"
    );
}

fn bench_mldsa65(threads: usize) {
    println!("==========================================================================================");
    println!("1. Pure-Rust NIST FIPS 204 ML-DSA-65 Latency & Throughput ({threads} threads)");
    println!("==========================================================================================");
    verify_mldsa65_kat();

    let kp = Arc::new(MlDsa65KeyPair::generate().expect("ML-DSA-65 keygen"));
    let msg = b"trajectdb:v1.10.0:merkle-root:0123456789abcdef0123456789abcdef";
    let ctx = b"tdb-proof-v1";
    let sample_sig = Arc::new(kp.sign_deterministic(msg, ctx).expect("ML-DSA-65 sign"));
    assert!(kp.verify(msg, &sample_sig, ctx));

    let kg_iters_1t = 400usize;
    let kg_iters_mt = 200usize;
    let sign_iters_1t = 300usize;
    let sign_iters_mt = 150usize;
    let ver_iters_1t = 600usize;
    let ver_iters_mt = 300usize;

    println!(
        "{:<36} {:>12} {:>14} {:>16}",
        "Operation", "1T Latency", "1T ops/sec", "MT ops/sec"
    );
    println!("{}", "-".repeat(82));

    // A. KeyGen
    let t0 = Instant::now();
    for _ in 0..kg_iters_1t {
        black_box(MlDsa65KeyPair::generate().unwrap());
    }
    let kg_s = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            thread::spawn(move || {
                for _ in 0..kg_iters_mt {
                    black_box(MlDsa65KeyPair::generate().unwrap());
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let kg_mt = (threads * kg_iters_mt) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<36} {:>9.2} us {:>14.0} {:>16.0}",
        "ML-DSA-65 KeyGen",
        (kg_s * 1e6) / kg_iters_1t as f64,
        kg_iters_1t as f64 / kg_s,
        kg_mt
    );

    // B. Sign (deterministic)
    let t0 = Instant::now();
    for _ in 0..sign_iters_1t {
        let sig = kp.sign_deterministic(black_box(msg), ctx).unwrap();
        black_box(sig);
    }
    let sd_s = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let kp_c = Arc::clone(&kp);
            thread::spawn(move || {
                for _ in 0..sign_iters_mt {
                    let sig = kp_c.sign_deterministic(black_box(msg), ctx).unwrap();
                    black_box(sig);
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let sd_mt = (threads * sign_iters_mt) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<36} {:>9.2} us {:>14.0} {:>16.0}",
        "ML-DSA-65 Sign (deterministic)",
        (sd_s * 1e6) / sign_iters_1t as f64,
        sign_iters_1t as f64 / sd_s,
        sd_mt
    );

    // C. Sign (hedged randomized)
    let t0 = Instant::now();
    for _ in 0..sign_iters_1t {
        let sig = kp.sign_hedged(black_box(msg), ctx).unwrap();
        black_box(sig);
    }
    let sh_s = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let kp_c = Arc::clone(&kp);
            thread::spawn(move || {
                for _ in 0..sign_iters_mt {
                    let sig = kp_c.sign_hedged(black_box(msg), ctx).unwrap();
                    black_box(sig);
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let sh_mt = (threads * sign_iters_mt) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<36} {:>9.2} us {:>14.0} {:>16.0}",
        "ML-DSA-65 Sign (hedged)",
        (sh_s * 1e6) / sign_iters_1t as f64,
        sign_iters_1t as f64 / sh_s,
        sh_mt
    );

    // D. Verify
    let pk = Arc::new(kp.public_key().clone());
    let t0 = Instant::now();
    for _ in 0..ver_iters_1t {
        assert!(pk.verify(black_box(msg), black_box(&sample_sig), ctx));
    }
    let ver_s = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let pk_c = Arc::clone(&pk);
            let sig_c = Arc::clone(&sample_sig);
            thread::spawn(move || {
                for _ in 0..ver_iters_mt {
                    assert!(pk_c.verify(black_box(msg), black_box(&sig_c), ctx));
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let ver_mt = (threads * ver_iters_mt) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<36} {:>9.2} us {:>14.0} {:>16.0}",
        "ML-DSA-65 Verify",
        (ver_s * 1e6) / ver_iters_1t as f64,
        ver_iters_1t as f64 / ver_s,
        ver_mt
    );
    println!(
        "  Key/Sig sizes: pk={MLDSA65_PK_LEN} B, sk={MLDSA65_SK_LEN} B, sig={MLDSA65_SIG_LEN} B\n"
    );
}

fn verify_ed25519_kat() {
    let seed1: [u8; 32] =
        hex_decode("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
            .unwrap()
            .try_into()
            .unwrap();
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
    let mut bad = sig1;
    bad[63] ^= 0x01;
    assert!(!ed25519_verify(&pk1, b"", &bad));
    println!("  RFC 8032 §7.1 Ed25519 Vector 1 + strict verification check: VERIFIED\n");
}

fn bench_ed25519(threads: usize) {
    println!("==========================================================================================");
    println!("2. Pure-Rust RFC 8032 Ed25519 Latency & Throughput ({threads} threads)");
    println!("==========================================================================================");
    verify_ed25519_kat();

    let sk = Arc::new(Ed25519SigningKey::generate().expect("Ed25519 keygen"));
    let vk = Arc::new(sk.verifying_key());
    let msg = b"trajectdb:v1.10.0:merkle-root:0123456789abcdef0123456789abcdef";
    let sample_sig = Arc::new(sk.sign(msg));
    assert!(vk.verify(msg, &sample_sig));

    let iters_1t = 3_000usize;
    let iters_mt = 2_000usize;

    println!(
        "{:<36} {:>12} {:>14} {:>16}",
        "Operation", "1T Latency", "1T ops/sec", "MT ops/sec"
    );
    println!("{}", "-".repeat(82));

    // A. KeyGen
    let t0 = Instant::now();
    for _ in 0..iters_1t {
        let k = Ed25519SigningKey::generate().unwrap();
        black_box(k.verifying_key());
    }
    let kg_s = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            thread::spawn(move || {
                for _ in 0..iters_mt {
                    let k = Ed25519SigningKey::generate().unwrap();
                    black_box(k.verifying_key());
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let kg_mt = (threads * iters_mt) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<36} {:>9.2} us {:>14.0} {:>16.0}",
        "Ed25519 KeyGen",
        (kg_s * 1e6) / iters_1t as f64,
        iters_1t as f64 / kg_s,
        kg_mt
    );

    // B. Sign
    let t0 = Instant::now();
    for _ in 0..iters_1t {
        black_box(sk.sign(black_box(msg)));
    }
    let s_s = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let sk_c = Arc::clone(&sk);
            thread::spawn(move || {
                for _ in 0..iters_mt {
                    black_box(sk_c.sign(black_box(msg)));
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let s_mt = (threads * iters_mt) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<36} {:>9.2} us {:>14.0} {:>16.0}",
        "Ed25519 Sign",
        (s_s * 1e6) / iters_1t as f64,
        iters_1t as f64 / s_s,
        s_mt
    );

    // C. Verify
    let t0 = Instant::now();
    for _ in 0..iters_1t {
        assert!(vk.verify(black_box(msg), black_box(&sample_sig)));
    }
    let v_s = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let vk_c = Arc::clone(&vk);
            let sig_c = Arc::clone(&sample_sig);
            thread::spawn(move || {
                for _ in 0..iters_mt {
                    assert!(vk_c.verify(black_box(msg), black_box(&sig_c)));
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let v_mt = (threads * iters_mt) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<36} {:>9.2} us {:>14.0} {:>16.0}\n",
        "Ed25519 Verify",
        (v_s * 1e6) / iters_1t as f64,
        iters_1t as f64 / v_s,
        v_mt
    );
}

fn bench_hybrid_offline_proofs() {
    println!("==========================================================================================");
    println!("3. Hybrid ML-DSA-65 + Ed25519 Offline PROVE TRACE & PROVE ERASURE (ZERO Server Secrets)");
    println!("==========================================================================================");

    let sk = HybridPqSigningKey::generate().expect("HybridPqSigningKey::generate");
    let vk_json = sk.verifying_key().to_json();
    let offline_vk = HybridPqVerifyingKey::from_json(&vk_json).expect("parse public key JSON");

    // Build real 100,000-trace Merkle tree
    let n = 100_000usize;
    let entries: Vec<TraceLeafEntry> = (0..n as u64)
        .map(|i| {
            let mut ch = [0u8; 32];
            ch[..8].copy_from_slice(&i.to_le_bytes());
            TraceLeafEntry {
                trace_id: format!("tr_{i:016x}"),
                tenant_id: "frontier_lab".into(),
                span_count: 16,
                content_hash: ch,
                sealed_at_ns: 1_798_000_000_000_000_000 + i,
            }
        })
        .collect();

    let t_build = Instant::now();
    let tree = TraceMerkleTree::build(&entries).expect("build 100k TraceMerkleTree");
    let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;
    let root = tree.root();

    let iters = 200usize;

    // 3A. PROVE TRACE (issue hybrid signed proof)
    let mut trace_issue_us = Vec::with_capacity(iters);
    let mut sample_inc_proof = None;
    for i in 0..iters {
        let leaf_idx = (i * 499) % n;
        let t0 = Instant::now();
        let proof = tree.prove_hybrid_signed(leaf_idx, &sk).unwrap();
        trace_issue_us.push(t0.elapsed().as_secs_f64() * 1e6);
        sample_inc_proof = Some(proof);
    }
    let sample_inc = sample_inc_proof.unwrap();
    let inc_json = sample_inc.to_json();
    let parsed_inc = TraceInclusionProof::from_json(&inc_json).unwrap();
    assert_eq!(parsed_inc, sample_inc);

    // Offline verification (0 server secrets!)
    let mut trace_verify_us = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let ok = verify_inclusion_proof_offline(black_box(&parsed_inc), &root, &offline_vk).unwrap();
        trace_verify_us.push(t0.elapsed().as_secs_f64() * 1e6);
        assert!(ok, "valid hybrid inclusion proof must verify offline");
    }

    // Tamper checks on BOTH halves independently
    let mut bad_ed_inc = parsed_inc.clone();
    bad_ed_inc.hybrid_pq_signature.as_mut().unwrap().ed25519_sig[0] ^= 0x01;
    assert!(!verify_inclusion_proof_offline(&bad_ed_inc, &root, &offline_vk).unwrap());
    let mut bad_ml_inc = parsed_inc.clone();
    bad_ml_inc.hybrid_pq_signature.as_mut().unwrap().mldsa65_sig[100] ^= 0x01;
    assert!(!verify_inclusion_proof_offline(&bad_ml_inc, &root, &offline_vk).unwrap());

    // 3B. PROVE ERASURE (GDPR crypto-shredding receipt)
    let fp = compute_key_metadata_fingerprint(
        "eu_gdpr_pii",
        7,
        "PQ_HYBRID_MLKEM768_XCHACHA20",
        b"public-ek-commitment-v7",
    );
    let tip = advance_audit_chain_tip(&[0x42u8; 32], b"SHRED KEY eu_gdpr_pii v7");

    let mut er_issue_us = Vec::with_capacity(iters);
    let mut sample_er_proof = None;
    for i in 0..iters {
        let params = CryptoErasureParams {
            key_name: "eu_gdpr_pii".into(),
            key_version: 7,
            cipher_suite: "PQ_HYBRID_MLKEM768_XCHACHA20".into(),
            destroyed_key_fingerprint_blake3: fp,
            shredded_at_ns: 1_798_000_987_654_000_000 + i as u64,
            affected_tables: vec!["spans".into(), "patients".into()],
            affected_shard_ids: vec![0, 1, 2, 3],
            memtables_zeroized: true,
            query_cache_invalidated: true,
            audit_chain_tip: tip,
        };
        let t0 = Instant::now();
        let receipt = CryptoErasureProof::issue_hybrid_signed(params, &sk).unwrap();
        er_issue_us.push(t0.elapsed().as_secs_f64() * 1e6);
        sample_er_proof = Some(receipt);
    }
    let sample_er = sample_er_proof.unwrap();
    let er_json = sample_er.to_json();
    let parsed_er = CryptoErasureProof::from_json(&er_json).unwrap();
    assert_eq!(parsed_er, sample_er);

    let mut er_verify_us = Vec::with_capacity(iters);
    for _ in 0..iters {
        let t0 = Instant::now();
        let ok =
            verify_erasure_proof_offline(black_box(&parsed_er), Some(&tip), &offline_vk).unwrap();
        er_verify_us.push(t0.elapsed().as_secs_f64() * 1e6);
        assert!(ok, "valid hybrid erasure receipt must verify offline");
    }

    // Tamper checks on erasure receipt
    let mut bad_ed_er = parsed_er.clone();
    bad_ed_er.hybrid_pq_signature.as_mut().unwrap().ed25519_sig[15] ^= 0x80;
    assert!(!verify_erasure_proof_offline(&bad_ed_er, Some(&tip), &offline_vk).unwrap());
    let mut bad_ml_er = parsed_er.clone();
    bad_ml_er.hybrid_pq_signature.as_mut().unwrap().mldsa65_sig[1500] ^= 0x80;
    assert!(!verify_erasure_proof_offline(&bad_ml_er, Some(&tip), &offline_vk).unwrap());

    println!(
        "  TraceMerkleTree::build (100,000 leaves): {build_ms:.2} ms ({:.0} leaves/sec)",
        n as f64 / (build_ms / 1000.0)
    );
    println!(
        "  Hybrid Public Key: {HYBRID_PQ_PK_LEN} B raw ({} B JSON), Hybrid Sig: {HYBRID_PQ_SIG_LEN} B raw",
        vk_json.len()
    );
    println!(
        "  Serialized JSON proofs: PROVE TRACE={} B, PROVE ERASURE={} B (0 server secrets needed!)\n",
        inc_json.len(),
        er_json.len()
    );

    println!(
        "{:<42} {:>10} {:>10} {:>10} {:>12}",
        "Operation (ML-DSA-65 + Ed25519)", "Mean us", "P50 us", "P99 us", "ops/sec"
    );
    println!("{}", "-".repeat(88));
    for (name, samples) in [
        ("PROVE TRACE issue (100k tree, hybrid)", trace_issue_us),
        ("VERIFY TRACE offline (0 secrets)", trace_verify_us),
        ("PROVE ERASURE issue (GDPR, hybrid)", er_issue_us),
        ("VERIFY ERASURE offline (0 secrets)", er_verify_us),
    ] {
        let (mean, p50, _p95, p99) = summarize_latencies(samples);
        println!(
            "{:<42} {:>10.1} {:>10.1} {:>10.1} {:>12.0}",
            name,
            mean,
            p50,
            p99,
            1e6 / mean
        );
    }
    println!("  Independent Ed25519 & ML-DSA-65 half-tamper checks: ALL REJECTED (fail-closed)\n");
}

struct BenchPki {
    ca_pem: Vec<u8>,
    srv_cert: Vec<u8>,
    srv_key: Vec<u8>,
    cli_cert: Vec<u8>,
    cli_key: Vec<u8>,
}

fn generate_bench_pki() -> BenchPki {
    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
        .distinguished_name
        .push(DnType::CommonName, "TrajectDB v1.10.0 PQ TLS Bench CA");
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

    let (srv_cert, srv_key) = sign_leaf("pq-bench-server.trajectdb.local");
    let (cli_cert, cli_key) = sign_leaf("pq-bench-client.trajectdb.local");

    BenchPki {
        ca_pem,
        srv_cert,
        srv_key,
        cli_cert,
        cli_key,
    }
}

fn bench_live_tls_mode(
    server_cfg: TlsServerConfig,
    client_cfg: TlsClientConfig,
    expected_group: NamedGroup,
    iters: usize,
) -> (f64, f64, f64, f64, f64) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().unwrap();
    let expect_mtls = server_cfg.require_client_auth;

    let payload = [0xA5u8; 1024];
    let srv_handle = thread::spawn(move || {
        for _ in 0..iters {
            let (tcp, _) = listener.accept().unwrap();
            let _ = tcp.set_nodelay(true);
            let mut tls = server_cfg.accept(tcp).expect("server TLS accept");
            assert_eq!(tls.negotiated_kx_group(), Some(expected_group));
            assert_eq!(
                tls.is_post_quantum_kx(),
                expected_group == NamedGroup::X25519MLKEM768
            );
            if expect_mtls {
                assert!(tls.peer_has_exact_identity("pq-bench-client.trajectdb.local"));
            }
            let mut buf = [0u8; 1024];
            tls.read_exact(&mut buf).unwrap();
            tls.write_all(&buf).unwrap();
            tls.flush().unwrap();
        }
    });

    let mut latencies_ms = Vec::with_capacity(iters);
    let t_wall = Instant::now();
    for _ in 0..iters {
        let t0 = Instant::now();
        let tcp = TcpStream::connect(addr).unwrap();
        let _ = tcp.set_nodelay(true);
        let mut tls = client_cfg
            .connect("pq-bench-server.trajectdb.local", tcp)
            .expect("client TLS connect");
        assert_eq!(tls.negotiated_kx_group(), Some(expected_group));
        assert_eq!(
            tls.is_post_quantum_kx(),
            expected_group == NamedGroup::X25519MLKEM768
        );
        tls.write_all(&payload).unwrap();
        tls.flush().unwrap();
        let mut echo = [0u8; 1024];
        tls.read_exact(&mut echo).unwrap();
        assert_eq!(echo, payload);
        latencies_ms.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    let wall_s = t_wall.elapsed().as_secs_f64();
    srv_handle.join().unwrap();

    let (mean, p50, p95, p99) = summarize_latencies(latencies_ms);
    let hs_per_sec = iters as f64 / wall_s;
    (mean, p50, p95, p99, hs_per_sec)
}

fn bench_pq_tls13() {
    println!("==========================================================================================");
    println!("4. Live Loopback TCP TLS 1.3 Handshake: IETF X25519MLKEM768 (0x11ec) vs Classical X25519");
    println!("==========================================================================================");
    assert_eq!(u16::from(X25519MLKEM768.name()), 0x11ec);

    let pki = generate_bench_pki();
    let pq_srv = TlsServerConfig::from_pem_bytes(&pki.srv_cert, &pki.srv_key, None).unwrap();
    let pq_cli = TlsClientConfig::from_pem_bytes(&pki.ca_pem, None).unwrap();

    let pq_mtls_srv =
        TlsServerConfig::from_pem_bytes(&pki.srv_cert, &pki.srv_key, Some(&pki.ca_pem)).unwrap();
    let pq_mtls_cli =
        TlsClientConfig::from_mtls_pem_bytes(&pki.ca_pem, &pki.cli_cert, &pki.cli_key).unwrap();

    let cls_srv = TlsServerConfig::from_pem_bytes_with_provider(
        &pki.srv_cert,
        &pki.srv_key,
        None,
        Arc::new(classical_crypto_provider()),
    )
    .unwrap();
    let cls_cli = TlsClientConfig::from_pem_bytes_with_provider(
        &pki.ca_pem,
        None,
        Arc::new(classical_crypto_provider()),
    )
    .unwrap();

    // Warmup 10 handshakes each
    let _ = bench_live_tls_mode(pq_srv.clone(), pq_cli.clone(), NamedGroup::X25519MLKEM768, 10);
    let _ = bench_live_tls_mode(cls_srv.clone(), cls_cli.clone(), NamedGroup::X25519, 10);

    let iters = 150usize;
    let pq_res = bench_live_tls_mode(pq_srv, pq_cli, NamedGroup::X25519MLKEM768, iters);
    let mtls_res = bench_live_tls_mode(pq_mtls_srv, pq_mtls_cli, NamedGroup::X25519MLKEM768, iters);
    let cls_res = bench_live_tls_mode(cls_srv, cls_cli, NamedGroup::X25519, iters);

    println!(
        "{:<36} {:>9} {:>9} {:>9} {:>9} {:>12}",
        "TLS 1.3 Mode (1 KiB echo)", "Mean ms", "P50 ms", "P95 ms", "P99 ms", "HS / sec"
    );
    println!("{}", "-".repeat(88));
    for (label, (mean, p50, p95, p99, rate)) in [
        ("TLS 1.3 X25519MLKEM768 (0x11ec)", pq_res),
        ("mTLS 1.3 X25519MLKEM768 (0x11ec)", mtls_res),
        ("TLS 1.3 X25519 (0x001d classical)", cls_res),
    ] {
        println!(
            "{:<36} {:>9.3} {:>9.3} {:>9.3} {:>9.3} {:>12.0}",
            label, mean, p50, p95, p99, rate
        );
    }
    println!(
        "  PQ X25519MLKEM768 vs Classical X25519 P50 delta: {:+.3} ms (100% of {iters} handshakes verified)\n",
        pq_res.1 - cls_res.1
    );
}

fn main() {
    let threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    println!("\nTrajectDB v1.10.0 Track 1 — ML-DSA-65, Ed25519, Offline Hybrid Proofs & PQ TLS 1.3 Benchmark");
    println!("Detected CPU threads: {threads}\n");

    bench_mldsa65(threads);
    bench_ed25519(threads);
    bench_hybrid_offline_proofs();
    bench_pq_tls13();
}
