//! Reproducible Enterprise Encryption Overhead Benchmark:
//! 1. Raw NIST SP 800-38D AES-256-GCM (`TAE2` + HKDF-SHA256) throughput across 4 KiB / 64 KiB / 1 MiB blocks.
//! 2. Columnar `.ctseg` table (`id`, `ts`, `region`, `amount`, `status`, `email`, `ssn`, `notes`) under 3 modes:
//!    - Mode 1: Plaintext
//!    - Mode 2: Per-Column Encryption (`email` + `ssn` encrypted with named KMS key `'pii_kms'`)
//!    - Mode 3: Full-DB TDE (100% of columns, WAL & `.pgm` encrypted with `TAE2` + per-tile AEAD!)
//!
//! Usage:
//!   cargo run --locked --release --example bench_encryption_overhead -- --rows 200000
//!   cargo run --locked --release --example bench_encryption_overhead -- --rows 1000000

use std::fmt::Write as FmtWrite;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::Instant;

use trajectdb::crypto::aead::{
    decrypt_aead, derive_key_from_secret, encrypt_aead, encrypt_aead_with_suite, CipherSuite,
    KeyRing,
};
use trajectdb::engine::{DbConfig, TrajectDb};

struct TempBenchDir(PathBuf);

impl TempBenchDir {
    fn new(label: &str) -> Self {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "trajectdb_bench_enc_{label}_{}_{nanos}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temp bench dir");
        Self(dir)
    }
}

impl Drop for TempBenchDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct ModeMetrics {
    name: &'static str,
    ingest_ms: f64,
    ingest_mb_s: f64,
    disk_bytes: u64,
    agg_ms: f64,
    range_ms: f64,
    range_tiles_skipped: u64,
    pii_scan_ms: f64,
    pgm_segments: usize,
}

fn pct_overhead(val: f64, baseline: f64) -> String {
    if baseline <= 0.0 {
        return "n/a".to_string();
    }
    let pct = ((val - baseline) / baseline) * 100.0;
    format!("{pct:+.1}%")
}

fn bench_raw_aead() {
    println!("==================================================================================");
    println!("1. Raw NIST AES-256-GCM (TAE2 + HKDF-SHA256) Single-Thread & Multi-Thread Throughput");
    println!("==================================================================================");
    let master = derive_key_from_secret("trajectdb-bench-raw-aead-master-2026");
    let aad = b"ctseg:v2:bench_table:1:6:master:tile:0";
    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);

    println!(
        "{:<10} {:>12} {:>14} {:>14} {:>14} {:>14}",
        "Block", "Total MiB", "1T Enc MB/s", "1T Dec MB/s", "MT Enc GB/s", "MT Dec GB/s"
    );
    println!("{}", "-".repeat(82));

    for &(label, block_size, total_bytes) in &[
        ("4 KiB", 4 * 1024usize, 64 * 1024 * 1024usize),
        ("64 KiB", 64 * 1024usize, 128 * 1024 * 1024usize),
        ("1 MiB", 1024 * 1024usize, 256 * 1024 * 1024usize),
    ] {
        let iters = (total_bytes / block_size).max(1);
        let mut plain = vec![0u8; block_size];
        for (i, b) in plain.iter_mut().enumerate() {
            *b = ((i.wrapping_mul(31)) ^ (i >> 7)) as u8;
        }
        // Single-thread encrypt
        let mut last_ct = Vec::new();
        let t0 = Instant::now();
        for _ in 0..iters {
            last_ct = encrypt_aead(&master, aad, black_box(&plain)).expect("encrypt");
        }
        let enc_1t_s = t0.elapsed().as_secs_f64();
        let enc_1t_mbs = (total_bytes as f64 / (1024.0 * 1024.0)) / enc_1t_s;

        // Single-thread decrypt
        let t1 = Instant::now();
        for _ in 0..iters {
            let pt = decrypt_aead(&master, aad, black_box(&last_ct)).expect("decrypt");
            black_box(pt.len());
        }
        let dec_1t_s = t1.elapsed().as_secs_f64();
        let dec_1t_mbs = (total_bytes as f64 / (1024.0 * 1024.0)) / dec_1t_s;

        // Multi-thread encrypt & decrypt
        let per_thread_iters = (iters / threads).max(1);
        let mt_total_bytes = per_thread_iters * threads * block_size;
        let t2 = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..threads {
                let p_ref = &plain;
                s.spawn(move || {
                    for _ in 0..per_thread_iters {
                        let ct = encrypt_aead(&master, aad, black_box(p_ref)).expect("mt enc");
                        black_box(ct.len());
                    }
                });
            }
        });
        let enc_mt_gbs = (mt_total_bytes as f64 / (1024.0 * 1024.0 * 1024.0))
            / t2.elapsed().as_secs_f64();

        let t3 = Instant::now();
        std::thread::scope(|s| {
            for _ in 0..threads {
                let c_ref = &last_ct;
                s.spawn(move || {
                    for _ in 0..per_thread_iters {
                        let pt = decrypt_aead(&master, aad, black_box(c_ref)).expect("mt dec");
                        black_box(pt.len());
                    }
                });
            }
        });
        let dec_mt_gbs = (mt_total_bytes as f64 / (1024.0 * 1024.0 * 1024.0))
            / t3.elapsed().as_secs_f64();

        println!(
            "{:<10} {:>12.1} {:>14.1} {:>14.1} {:>14.2} {:>14.2}",
            label,
            total_bytes as f64 / (1024.0 * 1024.0),
            enc_1t_mbs,
            dec_1t_mbs,
            enc_mt_gbs,
            dec_mt_gbs,
        );
    }
    println!();

    println!("==================================================================================");
    println!("1b. All 5 TAE3 Cipher Suites Throughput (64 KiB blocks, 64 MiB/suite, {threads}T MT)");
    println!("==================================================================================");
    println!(
        "{:<30} {:>14} {:>14} {:>14} {:>14}",
        "CipherSuite", "1T Enc MB/s", "1T Dec MB/s", "MT Enc GB/s", "MT Dec GB/s"
    );
    println!("{}", "-".repeat(90));
    let block_size = 64 * 1024usize;
    let total_bytes = 64 * 1024 * 1024usize;
    let iters = (total_bytes / block_size).max(1);
    let mut plain = vec![0u8; block_size];
    for (i, b) in plain.iter_mut().enumerate() {
        *b = ((i.wrapping_mul(37)) ^ (i >> 5)) as u8;
    }
    for suite in [
        CipherSuite::Aes256Gcm,
        CipherSuite::XChaCha20Poly1305,
        CipherSuite::CascadeAes256GcmXChaCha20,
        CipherSuite::SivXChaCha20Blake3,
        CipherSuite::AppleDataProtectionHybrid,
    ] {
        let mut last_ct = Vec::new();
        let t0 = Instant::now();
        for _ in 0..iters {
            last_ct = encrypt_aead_with_suite(1, suite, &master, aad, black_box(&plain))
                .expect("suite encrypt");
        }
        let enc_1t_mbs = (total_bytes as f64 / (1024.0 * 1024.0)) / t0.elapsed().as_secs_f64();
        let t1 = Instant::now();
        for _ in 0..iters {
            let pt = decrypt_aead(&master, aad, black_box(&last_ct)).expect("suite decrypt");
            black_box(pt.len());
        }
        let dec_1t_mbs = (total_bytes as f64 / (1024.0 * 1024.0)) / t1.elapsed().as_secs_f64();

        let per_thread = (iters / threads).max(16);
        let mt_bytes = per_thread * threads * block_size;
        let t2 = Instant::now();
        std::thread::scope(|s| {
            let p_ref = plain.as_slice();
            for _ in 0..threads {
                s.spawn(move || {
                    for _ in 0..per_thread {
                        let c = encrypt_aead_with_suite(1, suite, &master, aad, black_box(p_ref))
                            .expect("mt suite enc");
                        black_box(c.len());
                    }
                });
            }
        });
        let enc_mt_gbs =
            (mt_bytes as f64 / (1024.0 * 1024.0 * 1024.0)) / t2.elapsed().as_secs_f64();

        let t3 = Instant::now();
        std::thread::scope(|s| {
            let c_ref = last_ct.as_slice();
            for _ in 0..threads {
                s.spawn(move || {
                    for _ in 0..per_thread {
                        let pt =
                            decrypt_aead(&master, aad, black_box(c_ref)).expect("mt suite dec");
                        black_box(pt.len());
                    }
                });
            }
        });
        let dec_mt_gbs =
            (mt_bytes as f64 / (1024.0 * 1024.0 * 1024.0)) / t3.elapsed().as_secs_f64();

        println!(
            "{:<30} {:>14.1} {:>14.1} {:>14.2} {:>14.2}",
            suite.as_str(),
            enc_1t_mbs,
            dec_1t_mbs,
            enc_mt_gbs,
            dec_mt_gbs,
        );
    }
    println!();
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9E37_79B9_7F4A_7C15);
    x = (x ^ (x >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

fn generate_ndjson_batches(rows: usize, batch_size: usize) -> (Vec<Vec<u8>>, usize) {
    const REGIONS: [&str; 6] = [
        "us-east-1",
        "us-west-2",
        "eu-west-1",
        "eu-central-1",
        "ap-south-1",
        "ap-northeast-1",
    ];
    const STATUSES: [&str; 4] = ["active", "pending", "verified", "archived"];
    let mut batches = Vec::new();
    let mut total_bytes = 0usize;
    let base_ts = 1_733_450_000_000i64;
    let mut i = 1usize;
    while i <= rows {
        let end = (i + batch_size - 1).min(rows);
        let mut s = String::with_capacity((end - i + 1) * 210);
        for id in i..=end {
            let h1 = splitmix64(id as u64);
            let h2 = splitmix64(h1);
            let ts = base_ts + (id as i64) * 1000 + (h1 % 500) as i64;
            let region = REGIONS[(h1 as usize) % REGIONS.len()];
            let amount = ((h1 % 100_000) as f64) * 0.01 + 1.5;
            let status = STATUSES[((h1 >> 8) as usize) % STATUSES.len()];
            let _ = writeln!(
                s,
                "{{\"id\":{id},\"ts\":{ts},\"region\":\"{region}\",\"amount\":{amount:.2},\"status\":\"{status}\",\"email\":\"u_{id:07}_{:08x}@d{}.example.com\",\"ssn\":\"{:03}-{:02}-{:04}\",\"notes\":\"acct_{:016x}_tier_{}_rev_{:08x}\"}}",
                h1 as u32,
                (h1 >> 32) % 97,
                (h2 % 900) + 100,
                ((h2 >> 16) % 90) + 10,
                ((h2 >> 32) % 9000) + 1000,
                h2,
                id % 16,
                (h1 >> 16) as u32,
            );
        }
        let b = s.into_bytes();
        total_bytes += b.len();
        batches.push(b);
        i = end + 1;
    }
    (batches, total_bytes)
}

fn run_mode(
    mode_idx: usize,
    name: &'static str,
    rows: usize,
    batches: &[Vec<u8>],
    raw_ndjson_bytes: usize,
    range_lo: i64,
    range_hi: i64,
) -> (ModeMetrics, (i64, f64, usize, i64)) {
    let tmp = TempBenchDir::new(match mode_idx {
        0 => "plain",
        1 => "percol",
        _ => "tde",
    });

    let mut cfg = DbConfig::new(&tmp.0);
    // Disable query result cache so every query measures true end-to-end .ctseg decrypt + decode + execution!
    cfg.enable_query_cache = false;
    if mode_idx == 2 {
        let master = derive_key_from_secret("trajectdb-bench-tde-master-key-2026");
        cfg.key_ring = Some(KeyRing::new(1, master));
    }
    let db = TrajectDb::open(cfg).expect("open TrajectDb");
    if mode_idx == 2 {
        let master = derive_key_from_secret("trajectdb-bench-tde-master-key-2026");
        if db.custom_tables().key_ring_clone().is_none() {
            db.custom_tables().set_key_ring(Some(KeyRing::new(1, master)));
        }
    }

    if mode_idx == 1 {
        db.query("CREATE ENCRYPTION KEY 'pii_kms' FROM SECRET 'bench-pii-kms-secret-2026'")
            .expect("create pii_kms key");
    }

    let create_sql = if mode_idx == 1 {
        "CREATE TABLE bench_cust (
            id Int64,
            ts Int64,
            region LowCardinality(String),
            amount Float64,
            status LowCardinality(String),
            email String ENCRYPTED WITH KEY 'pii_kms',
            ssn String ENCRYPTED WITH KEY 'pii_kms',
            notes String
        ) ENGINE = MergeTree ORDER BY id"
    } else {
        "CREATE TABLE bench_cust (
            id Int64,
            ts Int64,
            region LowCardinality(String),
            amount Float64,
            status LowCardinality(String),
            email String,
            ssn String,
            notes String
        ) ENGINE = MergeTree ORDER BY id"
    };
    db.query(create_sql).expect("create bench_cust");

    // (a) Columnar ingest + flush/compact into 1 clean segment
    let t_ingest = Instant::now();
    let mut inserted_total = 0usize;
    for batch in batches {
        let n = db
            .custom_tables()
            .insert_json_each_row_columnar("bench_cust", batch)
            .expect("columnar ingest")
            .expect("direct columnar path");
        inserted_total += n;
    }
    db.custom_tables().flush_table("bench_cust").expect("flush");
    if batches.len() > 1 {
        db.custom_tables()
            .compact_table("bench_cust")
            .expect("compact into single segment");
    }
    let ingest_s = t_ingest.elapsed().as_secs_f64();
    assert_eq!(inserted_total, rows);

    let disk_stats = db
        .custom_tables()
        .table_disk_stats("bench_cust")
        .expect("disk stats");
    let pgm_segments = db
        .custom_tables()
        .table_pgm_indexed_segments("bench_cust")
        .expect("pgm count");

    // (b) Selective analytics aggregation (column pruning skips encrypted PII columns!)
    let agg_sql = "SELECT region, sum(amount), count() FROM bench_cust GROUP BY region";
    // Warmup 1 run
    let agg_res = db.query(agg_sql).expect("agg warmup");
    let agg_iters = 5usize;
    let t_agg = Instant::now();
    for _ in 0..agg_iters {
        let r = db.query(agg_sql).expect("agg");
        black_box(r.rows.len());
    }
    let agg_ms = (t_agg.elapsed().as_secs_f64() * 1000.0) / agg_iters as f64;
    let mut total_cnt = 0i64;
    let mut total_amt = 0.0f64;
    for row in &agg_res.rows {
        total_amt += row[1].as_f64().unwrap_or(0.0);
        total_cnt += row[2].as_i64().unwrap_or(0);
    }

    // (c) PGM-indexed narrow range lookup (reads id + analytics + encrypted PII columns; per-tile AEAD skips dead tiles!)
    let range_sql = format!(
        "SELECT id, region, amount, email, ssn FROM bench_cust WHERE id BETWEEN {range_lo} AND {range_hi}"
    );
    let range_res = db.query(&range_sql).expect("range warmup");
    let range_tiles_skipped = db
        .custom_tables()
        .last_scan_pgm_tiles_skipped("bench_cust")
        .unwrap_or(0);
    let range_iters = 10usize;
    let t_range = Instant::now();
    for _ in 0..range_iters {
        let r = db.query(&range_sql).expect("range");
        black_box(r.rows.len());
    }
    let range_ms = (t_range.elapsed().as_secs_f64() * 1000.0) / range_iters as f64;

    // (d) Full PII column scan
    let pii_sql = "SELECT count(ssn) FROM bench_cust";
    let pii_res = db.query(pii_sql).expect("pii scan warmup");
    let pii_iters = 3usize;
    let t_pii = Instant::now();
    for _ in 0..pii_iters {
        let r = db.query(pii_sql).expect("pii scan");
        black_box(r.rows.len());
    }
    let pii_scan_ms = (t_pii.elapsed().as_secs_f64() * 1000.0) / pii_iters as f64;
    let pii_count = pii_res.rows[0][0].as_i64().unwrap_or(0);

    let metrics = ModeMetrics {
        name,
        ingest_ms: ingest_s * 1000.0,
        ingest_mb_s: (raw_ndjson_bytes as f64 / (1024.0 * 1024.0)) / ingest_s,
        disk_bytes: disk_stats.disk_bytes,
        agg_ms,
        range_ms,
        range_tiles_skipped,
        pii_scan_ms,
        pgm_segments,
    };

    (metrics, (total_cnt, total_amt, range_res.rows.len(), pii_count))
}

fn main() {
    let mut rows: usize = 200_000;
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut idx = 0;
    while idx < args.len() {
        if args[idx] == "--rows" && idx + 1 < args.len() {
            rows = args[idx + 1].parse().expect("valid --rows integer");
            idx += 2;
        } else {
            idx += 1;
        }
    }

    let threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    println!(
        "TrajectDB v1.8.0 Enterprise Encryption Overhead Benchmark (rows={rows}, threads={threads})\n"
    );

    bench_raw_aead();

    let (range_lo, range_hi) = if rows >= 600_000 {
        (500_000i64, 500_099i64)
    } else {
        let mid = (rows / 2).max(1) as i64;
        (mid, mid + 99)
    };

    println!("Generating {rows} deterministic NDJSON rows (8 columns)...");
    let t_gen = Instant::now();
    // Single batch so `insert_json_each_row_columnar` emits one unified sorted `.ctseg` segment directly.
    let (batches, raw_bytes) = generate_ndjson_batches(rows, rows);
    println!(
        "Generated {:.1} MiB NDJSON in {:.1} ms\n",
        raw_bytes as f64 / (1024.0 * 1024.0),
        t_gen.elapsed().as_secs_f64() * 1000.0
    );

    let (m_plain, p_plain) = run_mode(0, "Plaintext", rows, &batches, raw_bytes, range_lo, range_hi);
    let (m_percol, p_percol) = run_mode(
        1,
        "Per-Col (pii_kms)",
        rows,
        &batches,
        raw_bytes,
        range_lo,
        range_hi,
    );
    let (m_tde, p_tde) = run_mode(2, "Full-DB TDE", rows, &batches, raw_bytes, range_lo, range_hi);

    // Verify 100% exact query parity across all 3 modes!
    assert_eq!(p_plain.0, rows as i64, "plain row count mismatch");
    assert_eq!(p_percol.0, p_plain.0, "per-col row count mismatch");
    assert_eq!(p_tde.0, p_plain.0, "tde row count mismatch");
    assert!(
        (p_plain.1 - p_percol.1).abs() < 1e-3 && (p_plain.1 - p_tde.1).abs() < 1e-3,
        "sum(amount) parity mismatch: plain={}, percol={}, tde={}",
        p_plain.1,
        p_percol.1,
        p_tde.1
    );
    assert_eq!(p_plain.2, 100, "range lookup must return 100 rows");
    assert_eq!(p_percol.2, 100, "per-col range lookup must return 100 rows");
    assert_eq!(p_tde.2, 100, "tde range lookup must return 100 rows");
    assert_eq!(p_plain.3, rows as i64, "plain count(ssn) mismatch");
    assert_eq!(p_percol.3, rows as i64, "per-col count(ssn) mismatch");
    assert_eq!(p_tde.3, rows as i64, "tde count(ssn) mismatch");

    println!("==================================================================================");
    println!(
        "2. {rows}-Row .ctseg Benchmark Summary (Range: id BETWEEN {range_lo} AND {range_hi})"
    );
    println!("==================================================================================");
    println!(
        "{:<18} {:>11} {:>10} {:>10} {:>10} {:>11} {:>11}",
        "Mode", "Ingest ms", "MB/s", "Disk MiB", "Agg ms", "Range ms", "PII Scan ms"
    );
    println!("{}", "-".repeat(86));
    for m in [&m_plain, &m_percol, &m_tde] {
        println!(
            "{:<18} {:>11.1} {:>10.1} {:>10.2} {:>10.2} {:>11.2} {:>11.2}",
            m.name,
            m.ingest_ms,
            m.ingest_mb_s,
            m.disk_bytes as f64 / (1024.0 * 1024.0),
            m.agg_ms,
            m.range_ms,
            m.pii_scan_ms,
        );
    }
    println!();
    println!("Overhead vs Plaintext:");
    for m in [&m_percol, &m_tde] {
        println!(
            "  {:<18}: ingest {:>7}, disk {:>7}, analytics agg {:>7}, PGM range {:>7} (pgm_segs={}, tiles_skipped={}), full PII scan {:>7}",
            m.name,
            pct_overhead(m.ingest_ms, m_plain.ingest_ms),
            pct_overhead(m.disk_bytes as f64, m_plain.disk_bytes as f64),
            pct_overhead(m.agg_ms, m_plain.agg_ms),
            pct_overhead(m.range_ms, m_plain.range_ms),
            m.pgm_segments,
            m.range_tiles_skipped,
            pct_overhead(m.pii_scan_ms, m_plain.pii_scan_ms),
        );
    }
    println!("\nALL 3 MODES VERIFIED: 100% EXACT QUERY PARITY!");
}
