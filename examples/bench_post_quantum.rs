//! Reproducible Post-Quantum Cryptography & Verifiable Proofs Benchmark (v1.9.0 Track 3):
//!
//! 1. NIST FIPS 203 `ML-KEM-768` KeyGen / Encaps / Decaps latency (`us`) & ops/sec (1T & MT),
//!    plus live verification of the full 10,000-iteration C2SP/CCTV FIPS 203 accumulated hash.
//! 2. RFC 7748 `X25519` KeyGen & DH latency (`us`) & ops/sec (1T & MT).
//! 3. `TAE3` Suite 6 (`PQ_HYBRID_MLKEM768_XCHACHA20`) throughput (`MB/s` 1T & `GB/s` MT)
//!    on `64 KiB` and `1 MiB` blocks compared against `XChaCha20Poly1305` (Suite 2).
//! 4. Verifiable Cryptographic Proofs (`TraceInclusionProof` over `100,000` traces &
//!    `CryptoErasureProof` receipt issue/verify) latency & throughput.
//!
//! Usage:
//!   cargo run --locked --release --example bench_post_quantum

use std::hint::black_box;
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use trajectdb::codec::base64::hex_encode;
use trajectdb::crypto::aead::{
    CipherSuite, KeyRing, PqHybridKeyPair, derive_key_from_secret,
    encrypt_aead_pq_hybrid_with_keypair, decrypt_aead_pq_hybrid_with_keypair,
    encrypt_aead_with_suite, decrypt_aead,
};
use trajectdb::crypto::mlkem768::{
    MLKEM768_CT_LEN, MlKem768Ciphertext, MlKem768KeyPair, Shake128Xof,
};
use trajectdb::crypto::proofs::{
    CryptoErasureParams, CryptoErasureProof, TraceLeafEntry, TraceMerkleTree,
    advance_audit_chain_tip, compute_key_metadata_fingerprint, verify_erasure_proof,
    verify_inclusion_proof,
};
use trajectdb::crypto::x25519::X25519SecretKey;

fn verify_c2sp_cctv_10000() {
    let t0 = Instant::now();
    let mut rng = Shake128Xof::new();
    let mut acc = Shake128Xof::new();
    let mut d = [0u8; 32];
    let mut z = [0u8; 32];
    let mut m = [0u8; 32];
    let mut ct1 = [0u8; MLKEM768_CT_LEN];

    for _ in 0..10_000 {
        rng.squeeze(&mut d);
        rng.squeeze(&mut z);
        let kp = MlKem768KeyPair::from_seed(&d, &z);
        acc.absorb(kp.encapsulation_key().as_bytes());

        rng.squeeze(&mut m);
        let (k, ct) = kp.encapsulate_internal_fast(&m);
        acc.absorb(ct.as_bytes());
        acc.absorb(k.as_bytes());

        let kk = kp.decapsulate_fast(&ct);
        assert_eq!(kk.as_bytes(), k.as_bytes());

        rng.squeeze(&mut ct1);
        let k1 = kp.decapsulate_fast(&MlKem768Ciphertext(ct1));
        acc.absorb(k1.as_bytes());
    }

    let mut digest = [0u8; 32];
    acc.squeeze(&mut digest);
    let got = hex_encode(&digest);
    assert_eq!(
        got, "8a518cc63da366322a8e7a818c7a0d63483cb3528d34a4cf42f35d5ad73f22fc",
        "C2SP/CCTV 10,000-test FIPS 203 ML-KEM-768 accumulated hash mismatch!"
    );
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "  C2SP/CCTV 10,000-vector FIPS 203 ML-KEM-768 KAT: VERIFIED ({got}) in {elapsed_ms:.1} ms\n"
    );
}

fn bench_mlkem768(threads: usize) {
    println!("==========================================================================================");
    println!("1. Pure-Rust NIST FIPS 203 ML-KEM-768 Primitive Latency & Throughput ({threads} threads)");
    println!("==========================================================================================");
    verify_c2sp_cctv_10000();

    let iters = 5_000usize;
    let kp = Arc::new(MlKem768KeyPair::generate().expect("keygen"));
    let ek = kp.encapsulation_key().clone();
    let (_, sample_ct) = ek.encapsulate().expect("encaps");

    println!(
        "{:<34} {:>12} {:>15} {:>18}",
        "Operation", "1T Latency", "1T ops/sec", "MT ops/sec"
    );
    println!("{}", "-".repeat(82));

    // A. KeyGen (uncached full FIPS 203 KeyGen)
    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(MlKem768KeyPair::generate().unwrap());
    }
    let kg_s = t0.elapsed().as_secs_f64();
    let kg_us = (kg_s * 1e6) / iters as f64;
    let kg_1t = iters as f64 / kg_s;

    let mt_iters = iters;
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            thread::spawn(move || {
                for _ in 0..mt_iters {
                    black_box(MlKem768KeyPair::generate().unwrap());
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let kg_mt = (threads * mt_iters) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<34} {:>9.2} us {:>15.0} {:>18.0}",
        "ML-KEM-768 KeyGen (raw)", kg_us, kg_1t, kg_mt
    );

    // B. Encaps (standard uncached ek.encapsulate)
    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(ek.encapsulate().unwrap());
    }
    let enc_s = t0.elapsed().as_secs_f64();
    let enc_us = (enc_s * 1e6) / iters as f64;
    let enc_1t = iters as f64 / enc_s;

    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let ek_c = ek.clone();
            thread::spawn(move || {
                for _ in 0..mt_iters {
                    black_box(ek_c.encapsulate().unwrap());
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let enc_mt = (threads * mt_iters) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<34} {:>9.2} us {:>15.0} {:>18.0}",
        "ML-KEM-768 Encaps (raw ek)", enc_us, enc_1t, enc_mt
    );

    // C. Decaps (standard uncached dk.decapsulate)
    let dk = kp.decapsulation_key();
    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(dk.decapsulate(black_box(&sample_ct)));
    }
    let dec_s = t0.elapsed().as_secs_f64();
    let dec_us = (dec_s * 1e6) / iters as f64;
    let dec_1t = iters as f64 / dec_s;

    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let kp_c = Arc::clone(&kp);
            let ct_c = sample_ct.clone();
            thread::spawn(move || {
                let dkc = kp_c.decapsulation_key();
                for _ in 0..mt_iters {
                    black_box(dkc.decapsulate(black_box(&ct_c)));
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let dec_mt = (threads * mt_iters) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<34} {:>9.2} us {:>15.0} {:>18.0}",
        "ML-KEM-768 Decaps (raw dk)", dec_us, dec_1t, dec_mt
    );

    // D. Fast pre-expanded Encaps / Decaps (used inside KeyRing Suite 6 cache)
    let fast_iters = 10_000usize;
    let t0 = Instant::now();
    for _ in 0..fast_iters {
        black_box(kp.encapsulate_fast().unwrap());
    }
    let fenc_s = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let kp_c = Arc::clone(&kp);
            thread::spawn(move || {
                for _ in 0..fast_iters {
                    black_box(kp_c.encapsulate_fast().unwrap());
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let fenc_mt = (threads * fast_iters) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<34} {:>9.2} us {:>15.0} {:>18.0}",
        "ML-KEM-768 Encaps (cached A_hat)",
        (fenc_s * 1e6) / fast_iters as f64,
        fast_iters as f64 / fenc_s,
        fenc_mt
    );

    let t0 = Instant::now();
    for _ in 0..fast_iters {
        black_box(kp.decapsulate_fast(black_box(&sample_ct)));
    }
    let fdec_s = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let kp_c = Arc::clone(&kp);
            let ct_c = sample_ct.clone();
            thread::spawn(move || {
                for _ in 0..fast_iters {
                    black_box(kp_c.decapsulate_fast(black_box(&ct_c)));
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let fdec_mt = (threads * fast_iters) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<34} {:>9.2} us {:>15.0} {:>18.0}\n",
        "ML-KEM-768 Decaps (cached A_hat)",
        (fdec_s * 1e6) / fast_iters as f64,
        fast_iters as f64 / fdec_s,
        fdec_mt
    );
}

fn bench_x25519(threads: usize) {
    println!("==========================================================================================");
    println!("2. Pure-Rust RFC 7748 X25519 Montgomery Ladder Latency & Throughput ({threads} threads)");
    println!("==========================================================================================");
    let iters = 5_000usize;
    let alice = Arc::new(X25519SecretKey::generate().unwrap());
    let bob = X25519SecretKey::generate().unwrap();
    let bob_pk = bob.public_key();

    println!(
        "{:<34} {:>12} {:>15} {:>18}",
        "Operation", "1T Latency", "1T ops/sec", "MT ops/sec"
    );
    println!("{}", "-".repeat(82));

    let t0 = Instant::now();
    for _ in 0..iters {
        let sk = X25519SecretKey::generate().unwrap();
        black_box(sk.public_key());
    }
    let kg_s = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            thread::spawn(move || {
                for _ in 0..iters {
                    let sk = X25519SecretKey::generate().unwrap();
                    black_box(sk.public_key());
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let kg_mt = (threads * iters) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<34} {:>9.2} us {:>15.0} {:>18.0}",
        "X25519 KeyGen (basepoint mul)",
        (kg_s * 1e6) / iters as f64,
        iters as f64 / kg_s,
        kg_mt
    );

    let t0 = Instant::now();
    for _ in 0..iters {
        black_box(alice.diffie_hellman(black_box(&bob_pk)).unwrap());
    }
    let dh_s = t0.elapsed().as_secs_f64();
    let t0 = Instant::now();
    let hs: Vec<_> = (0..threads)
        .map(|_| {
            let a = Arc::clone(&alice);
            thread::spawn(move || {
                for _ in 0..iters {
                    black_box(a.diffie_hellman(black_box(&bob_pk)).unwrap());
                }
            })
        })
        .collect();
    for h in hs {
        h.join().unwrap();
    }
    let dh_mt = (threads * iters) as f64 / t0.elapsed().as_secs_f64();
    println!(
        "{:<34} {:>9.2} us {:>15.0} {:>18.0}\n",
        "X25519 Diffie-Hellman (ladder)",
        (dh_s * 1e6) / iters as f64,
        iters as f64 / dh_s,
        dh_mt
    );
}

fn bench_tae3_suite6(threads: usize) {
    println!("==========================================================================================");
    println!("3. TAE3 Suite 6 PQ_HYBRID_MLKEM768_XCHACHA20 Block Throughput ({threads} threads)");
    println!("==========================================================================================");
    let master = derive_key_from_secret("trajectdb-bench-pq-hybrid-master-v190");
    let kp = Arc::new(PqHybridKeyPair::from_master_key(&master));
    let kr = KeyRing::new(1, master).with_cipher_suite(CipherSuite::PqHybridMlKem768XChaCha20);
    // Warm KeyRing pq_cache once
    let _ = kr.encrypt(b"warm", b"warm").unwrap();
    let aad = b"ctseg:v2:pq_bench:1:6:master:tile:0";

    println!(
        "{:<30} {:>8} {:>12} {:>12} {:>12} {:>12}",
        "Suite / Path", "Block", "1T Enc MB/s", "1T Dec MB/s", "MT Enc GB/s", "MT Dec GB/s"
    );
    println!("{}", "-".repeat(90));

    for &(label, block_size, total_bytes) in &[
        ("64 KiB", 64 * 1024usize, 64 * 1024 * 1024usize),
        ("1 MiB", 1024 * 1024usize, 256 * 1024 * 1024usize),
    ] {
        let iters = (total_bytes / block_size).max(1);
        let mut plain = vec![0u8; block_size];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(37)) ^ (i >> 6)) as u8;
        }
        let plain = Arc::new(plain);

        // 3A. Suite 6 via cached KeyRing / PqHybridKeyPair (fresh per-block ML-KEM-768 + X25519!)
        let mut sample_ct = Vec::new();
        let t0 = Instant::now();
        for _ in 0..iters {
            sample_ct =
                encrypt_aead_pq_hybrid_with_keypair(1, &kp, aad, black_box(&plain)).unwrap();
        }
        let enc_1t_mbs = (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();

        let sample_ct = Arc::new(sample_ct);
        let t0 = Instant::now();
        for _ in 0..iters {
            let pt = decrypt_aead_pq_hybrid_with_keypair(&kp, aad, black_box(&sample_ct)).unwrap();
            black_box(pt);
        }
        let dec_1t_mbs = (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();

        let mt_iters = (iters / 2).max(16);
        let mt_bytes = (threads * mt_iters * block_size) as f64;
        let t0 = Instant::now();
        let hs: Vec<_> = (0..threads)
            .map(|_| {
                let kr_c = kr.clone();
                let pl = Arc::clone(&plain);
                thread::spawn(move || {
                    for _ in 0..mt_iters {
                        let ct = kr_c.encrypt(aad, black_box(&pl)).unwrap();
                        black_box(ct);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let enc_mt_gbs = (mt_bytes / (1024.0 * 1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();

        let t0 = Instant::now();
        let hs: Vec<_> = (0..threads)
            .map(|_| {
                let kr_c = kr.clone();
                let ct = Arc::clone(&sample_ct);
                thread::spawn(move || {
                    for _ in 0..mt_iters {
                        let pt = kr_c.decrypt(aad, black_box(&ct)).unwrap();
                        black_box(pt);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let dec_mt_gbs = (mt_bytes / (1024.0 * 1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();

        println!(
            "{:<30} {:>8} {:>12.1} {:>12.1} {:>12.2} {:>12.2}",
            "PQ_HYBRID_MLKEM768_XCHACHA20", label, enc_1t_mbs, dec_1t_mbs, enc_mt_gbs, dec_mt_gbs
        );

        // 3B. Baseline TAE3 Suite 2 (XChaCha20Poly1305) for comparison
        let mut base_ct = Vec::new();
        let t0 = Instant::now();
        for _ in 0..iters {
            base_ct = encrypt_aead_with_suite(
                1,
                CipherSuite::XChaCha20Poly1305,
                &master,
                aad,
                black_box(&plain),
            )
            .unwrap();
        }
        let benc_1t = (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();
        let base_ct = Arc::new(base_ct);
        let t0 = Instant::now();
        for _ in 0..iters {
            let pt = decrypt_aead(&master, aad, black_box(&base_ct)).unwrap();
            black_box(pt);
        }
        let bdec_1t = (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();

        let t0 = Instant::now();
        let hs: Vec<_> = (0..threads)
            .map(|_| {
                let pl = Arc::clone(&plain);
                thread::spawn(move || {
                    for _ in 0..mt_iters {
                        let ct = encrypt_aead_with_suite(
                            1,
                            CipherSuite::XChaCha20Poly1305,
                            &master,
                            aad,
                            black_box(&pl),
                        )
                        .unwrap();
                        black_box(ct);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let benc_mt = (mt_bytes / (1024.0 * 1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();

        let t0 = Instant::now();
        let hs: Vec<_> = (0..threads)
            .map(|_| {
                let ct = Arc::clone(&base_ct);
                thread::spawn(move || {
                    for _ in 0..mt_iters {
                        let pt = decrypt_aead(&master, aad, black_box(&ct)).unwrap();
                        black_box(pt);
                    }
                })
            })
            .collect();
        for h in hs {
            h.join().unwrap();
        }
        let bdec_mt = (mt_bytes / (1024.0 * 1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();

        println!(
            "{:<30} {:>8} {:>12.1} {:>12.1} {:>12.2} {:>12.2}",
            "XCHACHA20_POLY1305 (baseline)", label, benc_1t, bdec_1t, benc_mt, bdec_mt
        );
    }
    println!(
        "  Envelope overhead: Suite 6 = 1,173 B (37B TAE3 hdr + 1,088B ML-KEM-768 ct + 32B X25519 epk + 16B Poly1305 tag)\n"
    );
}

fn bench_proofs_100k() {
    println!("==========================================================================================");
    println!("4. Verifiable Merkle Inclusion Proofs (100,000 Traces) & Crypto-Erasure Receipts");
    println!("==========================================================================================");
    let n = 100_000usize;
    let verify_key = derive_key_from_secret("trajectdb-bench-proofs-key");

    let entries: Vec<TraceLeafEntry> = (0..n as u64)
        .map(|i| {
            let mut ch = [0u8; 32];
            ch[..8].copy_from_slice(&i.to_le_bytes());
            TraceLeafEntry {
                trace_id: format!("tr_{i:016x}"),
                tenant_id: "frontier_lab".into(),
                span_count: 16,
                content_hash: ch,
                sealed_at_ns: 1_785_000_000_000_000_000 + i,
            }
        })
        .collect();

    let t0 = Instant::now();
    let tree = TraceMerkleTree::build(&entries).unwrap();
    let build_ms = t0.elapsed().as_secs_f64() * 1000.0;
    let root = tree.root();

    let prove_iters = 50_000usize;
    let t0 = Instant::now();
    let mut last_proof = None;
    for i in 0..prove_iters {
        let p = tree.prove((i * 1997) % n, &verify_key).unwrap();
        last_proof = Some(black_box(p));
    }
    let prove_s = t0.elapsed().as_secs_f64();
    let prove_us = (prove_s * 1e6) / prove_iters as f64;
    let prove_ops = prove_iters as f64 / prove_s;

    let sample_proof = last_proof.unwrap();
    let verify_iters = 50_000usize;
    let t0 = Instant::now();
    for _ in 0..verify_iters {
        let ok = verify_inclusion_proof(black_box(&sample_proof), &root, &verify_key).unwrap();
        assert!(ok);
    }
    let verify_s = t0.elapsed().as_secs_f64();
    let verify_us = (verify_s * 1e6) / verify_iters as f64;
    let verify_ops = verify_iters as f64 / verify_s;

    let fp = compute_key_metadata_fingerprint(
        "eu_pii",
        3,
        "PQ_HYBRID_MLKEM768_XCHACHA20",
        b"public-ek-x25519-fp",
    );
    let tip = advance_audit_chain_tip(&[0x55u8; 32], b"SHRED eu_pii v3");
    let er_iters = 50_000usize;
    let t0 = Instant::now();
    let mut last_er = None;
    for _ in 0..er_iters {
        let r = CryptoErasureProof::issue(
            CryptoErasureParams {
                key_name: "eu_pii".into(),
                key_version: 3,
                cipher_suite: "PQ_HYBRID_MLKEM768_XCHACHA20".into(),
                destroyed_key_fingerprint_blake3: fp,
                shredded_at_ns: 1_785_000_000_000_000_000,
                affected_tables: vec!["spans".into(), "patients".into()],
                affected_shard_ids: vec![0, 1, 2, 3],
                memtables_zeroized: true,
                query_cache_invalidated: true,
                audit_chain_tip: tip,
            },
            &verify_key,
        )
        .unwrap();
        last_er = Some(black_box(r));
    }
    let er_issue_us = (t0.elapsed().as_secs_f64() * 1e6) / er_iters as f64;

    let sample_er = last_er.unwrap();
    let t0 = Instant::now();
    for _ in 0..er_iters {
        assert!(verify_erasure_proof(black_box(&sample_er), Some(&tip), &verify_key).unwrap());
    }
    let er_verify_us = (t0.elapsed().as_secs_f64() * 1e6) / er_iters as f64;

    println!(
        "  TraceMerkleTree::build (100,000 leaves):  {build_ms:.2} ms ({:.0} leaves/sec)",
        n as f64 / (build_ms / 1000.0)
    );
    println!(
        "  PROVE TRACE (17 siblings, 100k tree):     {prove_us:.2} us/proof ({prove_ops:.0} proofs/sec)"
    );
    println!(
        "  VERIFY PROOF (inclusion + hybrid MAC):    {verify_us:.2} us/verify ({verify_ops:.0} verifies/sec)"
    );
    println!(
        "  PROVE ERASURE (GDPR receipt issue):       {er_issue_us:.2} us/receipt"
    );
    println!(
        "  VERIFY PROOF (GDPR receipt + audit tip):  {er_verify_us:.2} us/verify\n"
    );
}

fn main() {
    let threads = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    println!("\nTrajectDB v1.9.0 Track 3 — Post-Quantum Hybrid Crypto & Verifiable Proofs Benchmark");
    println!("Detected CPU threads: {threads}\n");

    bench_mlkem768(threads);
    bench_x25519(threads);
    bench_tae3_suite6(threads);
    bench_proofs_100k();
}
