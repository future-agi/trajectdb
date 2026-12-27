//! E2E v123 — Adaptive Storage Verification Suite:
//!   1. O(1) Shannon-Entropy Codec Bandit (`probe_entropy` + `compress_adaptive` zero-waste pruning)
//!   2. Targeted Kernel Column-Range Prefetch (`hint_column_range_willneed` safety across bounds)
//!   3. Online Adaptive Cardinality Feedback (`AdaptivePlanFeedback` EMA convergence & bounded LRU)

use std::fs::File;
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use trajectdb::codec::compress::{
    compress_adaptive, decompress_adaptive, frame_codec, probe_entropy, CompressionCodec,
    CompressionProfile,
};
use trajectdb::query::executor::global_plan_feedback;
use trajectdb::storage::kernel_io::hint_column_range_willneed;

static V123_CTR: AtomicU64 = AtomicU64::new(1);

fn temp_file(tag: &str) -> PathBuf {
    let id = V123_CTR.fetch_add(1, Ordering::Relaxed);
    let ns = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    std::env::temp_dir().join(format!(
        "trajectdb_v123_{tag}_{}_{id}_{ns}.bin",
        std::process::id()
    ))
}

#[test]
fn entropy_codec_bandit_prunes_random_and_crushes_structured_losslessly() {
    // 1. Constant block -> Shannon entropy ~ 0.0, run_ratio = 1.0 -> RLE/LZ4 crushes >50x!
    let constant = vec![0x42u8; 32_768];
    let ep_const = probe_entropy(&constant);
    assert!(ep_const.shannon_bits < 0.01);
    assert!((ep_const.run_ratio - 1.0).abs() < 1e-6);
    assert_eq!(ep_const.unique_bytes, 1);
    let c_const = compress_adaptive(&constant, CompressionProfile::Balanced);
    assert!(c_const.len() < 1_024, "expected >32x compression on constant block");
    assert_eq!(
        decompress_adaptive(&c_const, constant.len()).unwrap(),
        constant
    );

    // 2. Pseudo-random incompressible 32 KiB payload (LCG/xorshift64*) -> H > 7.75 bits/byte
    //    Bandit MUST short-circuit straight to Raw in < 2us without wasting Zstd CPU!
    let mut state: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut rand_buf = vec![0u8; 32_768];
    for b in &mut rand_buf {
        state ^= state >> 12;
        state ^= state << 25;
        state ^= state >> 27;
        *b = (state.wrapping_mul(0x2545_f491_4f6c_dd1d) >> 56) as u8;
    }
    let ep_rand = probe_entropy(&rand_buf);
    assert!(
        ep_rand.shannon_bits >= 7.65,
        "expected uniform random entropy >= 7.65, got {}",
        ep_rand.shannon_bits
    );
    let c_rand = compress_adaptive(&rand_buf, CompressionProfile::Balanced);
    assert_eq!(
        frame_codec(&c_rand),
        Some(CompressionCodec::Raw),
        "entropy bandit must emit Raw immediately on incompressible high-entropy block"
    );
    assert_eq!(
        decompress_adaptive(&c_rand, rand_buf.len()).unwrap(),
        rand_buf
    );

    // 3. Structured JSON telemetry block -> moderate entropy -> compressed cleanly & bit-exact!
    let mut json_buf = Vec::new();
    for i in 0..400u32 {
        json_buf.extend_from_slice(
            format!("{{\"trace_id\":\"t{i:04}\",\"model\":\"claude-sonnet-4\",\"status\":\"ok\",\"latency_ms\":{}}}\n", 12 + (i % 50)).as_bytes()
        );
    }
    let ep_json = probe_entropy(&json_buf);
    assert!(ep_json.shannon_bits > 2.5 && ep_json.shannon_bits < 6.0);
    let c_json = compress_adaptive(&json_buf, CompressionProfile::Balanced);
    assert!(c_json.len() * 5 < json_buf.len(), "expected >5x on structured JSON");
    assert_eq!(
        decompress_adaptive(&c_json, json_buf.len()).unwrap(),
        json_buf
    );
}

#[test]
fn kernel_column_range_willneed_handles_zero_valid_and_extreme_ranges() {
    let path = temp_file("col_range");
    {
        let mut f = File::create(&path).unwrap();
        f.write_all(&vec![0xABu8; 65_536]).unwrap();
    }
    let f = File::open(&path).unwrap();
    hint_column_range_willneed(&f, 0, 0);
    hint_column_range_willneed(&f, 4096, 16_384);
    hint_column_range_willneed(&f, 0, u64::MAX);
    drop(f);
    let _ = std::fs::remove_file(&path);
}

#[test]
fn adaptive_plan_feedback_converges_and_stays_memory_bounded() {
    let fb = global_plan_feedback();
    let tbl = "v123_skewed_orders";
    let pred = "status = 'RARE_FRAUD'";
    // Feed 10 observations of 0.1% true selectivity -> EMA must converge tightly to ~0.001!
    for _ in 0..10 {
        fb.record(tbl, pred, 100_000, 100);
    }
    let (ema, obs) = fb.lookup(tbl, pred).expect("learned selectivity present");
    assert!(obs >= 10);
    assert!(
        (ema - 0.001).abs() < 1e-4,
        "expected EMA near 0.001, got {ema}"
    );
    // Shift distribution to 20% selectivity -> EMA adapts upward smoothly!
    for _ in 0..12 {
        fb.record(tbl, pred, 100_000, 20_000);
    }
    let (ema2, _) = fb.lookup(tbl, pred).unwrap();
    assert!(ema2 > 0.18, "expected EMA adaptation toward 0.20, got {ema2}");

    // Stress cardinality bound (insert 5,000 unique signatures -> total entries MUST stay <= 4,096!)
    for i in 0..5_000u32 {
        fb.record("v123_bound_tbl", &format!("k = {i}"), 1_000, 50);
    }
    assert!(
        fb.snapshot().len() <= 16 * 256,
        "adaptive feedback must remain strictly memory-bounded"
    );
}

#[test]
fn live_sql_records_adaptive_feedback_and_prefetches_ctseg_columns() {
    let dir = std::env::temp_dir().join(format!(
        "trajectdb_v123_live_wiring_{}_{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::create_dir_all(&dir);
    let db = trajectdb::TrajectDb::open(trajectdb::DbConfig::new(&dir)).expect("open db");
    let tbl = "v123_live_feedback_tbl";
    db.query(&format!(
        "CREATE TABLE {tbl} (id Int64, bucket Int64, payload String) ENGINE = MergeTree ORDER BY (id)"
    ))
    .unwrap();
    // Insert 2,000 rows with multi-KB payload so flushed .ctseg columns exceed 4 KiB
    // and exercise CtsegReader::read_ranges_coalesced -> hint_column_range_willneed.
    let mut vals = Vec::with_capacity(2_000);
    for i in 0..2_000i64 {
        let bucket = i % 20; // 5% selectivity for bucket = 0
        vals.push(format!("({i}, {bucket}, 'payload_row_{i:06}_abcdefghijklmno')"));
    }
    db.query(&format!(
        "INSERT INTO {tbl} (id, bucket, payload) VALUES {}",
        vals.join(",")
    ))
    .unwrap();
    db.compact().unwrap();

    // Run a multi-column filtered SELECT (no LIMIT, no GROUP BY) twice so:
    //  1. CtsegReader::read_ranges_coalesced reads >=2 large columns (>4 KiB) with kernel prefetch
    //  2. execute_select automatically records empirical selectivity (~0.05) into global_plan_feedback()
    let q = format!("SELECT id, payload FROM {tbl} WHERE bucket = 0");
    let r1 = db.query(&q).unwrap();
    assert_eq!(r1.rows.len(), 100);
    let r2 = db.query(&q).unwrap();
    assert_eq!(r2.rows.len(), 100);

    let snap = global_plan_feedback().snapshot();
    let entry = snap
        .iter()
        .find(|(k, _, _)| k.starts_with(&format!("{tbl}|")))
        .expect("live SQL query must populate global_plan_feedback()");
    assert!(
        (entry.1 - 0.05).abs() < 0.01 && entry.2 >= 1,
        "expected empirical EMA near 0.05 with >=1 obs, got {:?}",
        entry
    );

    drop(db);
    let _ = std::fs::remove_dir_all(&dir);
}
