//! End-to-End Test Suite for TrajectDB v1.11.0 Track 2:
//! Distributed Cost-Based Broadcast/Shuffle Joins & Out-of-Core KMS-Encrypted NVMe Spill
//! (`ExternalSpillGroupBy`, `ExternalMergeSort`, `BroadcastJoinExecutor`,
//! `RepartitionedGraceShuffleJoin`, and `DistributedSpillAggregator`).

use std::collections::{HashMap, HashSet};
use std::fs;
use std::panic::{self, AssertUnwindSafe};
use std::path::{Path, PathBuf};

use trajectdb::cluster::shuffle::{
    choose_distributed_join_strategy, encode_rows_to_arrow_ipc,
    execute_repartitioned_grace_shuffle_join, BroadcastJoinExecutor, BroadcastSide,
    DistributedAggSpec, DistributedJoinExecutor, DistributedJoinPlannerConfig,
    DistributedJoinStrategy, DistributedSpillAggregator, DistributedSpillAggregatorConfig,
    RelationStats, ShuffleJoinKind, ShuffleShardServer, ShuffleShardTable,
};
use trajectdb::codec::json::JsonValue;
use trajectdb::crypto::aead::KeyRing;
use trajectdb::error::DbError;
use trajectdb::model::ids::now_unix_nanos;
use trajectdb::query::spill::{
    canonicalize_join_key, cmp_rows_by_sort_specs, AggInput, AggKind, ExternalMergeSort,
    ExternalSpillGroupBy, SortSpec,
};

fn make_temp_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "tdb_e2e_v111_t2_{tag}_{}_{}",
        std::process::id(),
        now_unix_nanos()
    ));
    fs::create_dir_all(&dir).expect("create temp test dir");
    dir
}

struct TempDirGuard(PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn count_files_recursive(dir: &Path) -> usize {
    if !dir.exists() {
        return 0;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut total = 0usize;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            total += count_files_recursive(&p);
        } else {
            total += 1;
        }
    }
    total
}

fn canonical_sort_rows(rows: &mut [Vec<JsonValue>]) {
    rows.sort_by(|a, b| {
        let sa: Vec<String> = a.iter().map(JsonValue::to_canonical_string).collect();
        let sb: Vec<String> = b.iter().map(JsonValue::to_canonical_string).collect();
        sa.cmp(&sb)
    });
}

fn naive_join_oracle(
    left_rows: &[Vec<JsonValue>],
    right_rows: &[Vec<JsonValue>],
    l_key_cols: &[usize],
    r_key_cols: &[usize],
    join_kind: ShuffleJoinKind,
    left_w: usize,
    right_w: usize,
) -> Vec<Vec<JsonValue>> {
    let mut out = Vec::new();
    let mut r_matched = vec![false; right_rows.len()];

    for l in left_rows {
        let lraw: Vec<JsonValue> = l_key_cols
            .iter()
            .map(|&i| l.get(i).cloned().unwrap_or(JsonValue::Null))
            .collect();
        let lk = canonicalize_join_key(&lraw);
        let mut matched = false;
        if let Some(ref lkc) = lk {
            for (ri, r) in right_rows.iter().enumerate() {
                let rraw: Vec<JsonValue> = r_key_cols
                    .iter()
                    .map(|&i| r.get(i).cloned().unwrap_or(JsonValue::Null))
                    .collect();
                if let Some(rkc) = canonicalize_join_key(&rraw)
                    && *lkc == rkc
                {
                    matched = true;
                    r_matched[ri] = true;
                    match join_kind {
                        ShuffleJoinKind::Semi => {
                            out.push(l.clone());
                            break;
                        }
                        ShuffleJoinKind::Anti => break,
                        _ => {
                            let mut combined = Vec::with_capacity(left_w + right_w);
                            combined.extend_from_slice(l);
                            combined.extend_from_slice(r);
                            out.push(combined);
                        }
                    }
                }
            }
        }
        if !matched {
            match join_kind {
                ShuffleJoinKind::Left | ShuffleJoinKind::Full => {
                    let mut combined = Vec::with_capacity(left_w + right_w);
                    combined.extend_from_slice(l);
                    combined.resize(left_w + right_w, JsonValue::Null);
                    out.push(combined);
                }
                ShuffleJoinKind::Anti => out.push(l.clone()),
                _ => {}
            }
        }
    }

    if matches!(join_kind, ShuffleJoinKind::Right | ShuffleJoinKind::Full) {
        for (ri, r) in right_rows.iter().enumerate() {
            if !r_matched[ri] {
                let mut combined = vec![JsonValue::Null; left_w];
                combined.extend_from_slice(r);
                out.push(combined);
            }
        }
    }
    out
}

// ============================================================================
// TEST 1: ExternalSpillGroupBy under tight 512 KiB RAM cap over 200,000 rows /
//         50,000 distinct groups (COUNT, SUM, MIN, MAX, AVG, COUNT_DISTINCT,
//         ANY_VALUE) + KMS TDE zero-plaintext + RAII cleanup (normal & panic)
// ============================================================================

#[test]
fn test_1_external_spill_group_by_200k_rows_50k_groups_512kib_kms_exact() {
    let base = make_temp_dir("gb_200k");
    let _guard = TempDirGuard(base.clone());
    let kr = KeyRing::new(1, [0x42u8; 32]);

    const TOTAL_ROWS: i64 = 200_000;
    const NUM_GROUPS: i64 = 50_000;
    const RAM_CAP: usize = 512 * 1024; // Tight 512 KiB budget!

    #[derive(Default)]
    struct GroundTruth {
        cnt_star: i64,
        sum_int: i64,
        min_int: Option<i64>,
        max_int: Option<i64>,
        avg_sum: i64,
        avg_cnt: i64,
        distinct: HashSet<String>,
        has_any: bool,
    }
    let mut truth: HashMap<String, GroundTruth> = HashMap::with_capacity(NUM_GROUPS as usize);

    let mut gb = ExternalSpillGroupBy::with_partitions(&base, RAM_CAP, 32)
        .with_key_ring(Some(kr.clone()));
    let spill_dir_path = gb.spill_dir_path().to_path_buf();

    for i in 0..TOTAL_ROWS {
        // Permute group assignment so every group spans multiple spill flushes!
        let gid = (i * 7919 + 17) % NUM_GROUPS;
        let gkey = format!("CONFIDENTIAL_TENANT_{gid:05}");
        let metric_val = ((i * 31) % 10_000) - 2_500;
        let is_null_metric = i % 11 == 0;
        let distinct_tok = if i % 13 == 0 {
            None
        } else {
            Some(format!("SECRET_SESSION_{:04}", (i * 29 + gid) % 23))
        };
        let any_tok = format!("PII_MARKER_{gid:05}_{}", i % 5);

        let entry = truth.entry(gkey.clone()).or_default();
        entry.cnt_star += 1;
        if !is_null_metric {
            entry.sum_int += metric_val;
            entry.min_int = Some(entry.min_int.map_or(metric_val, |m| m.min(metric_val)));
            entry.max_int = Some(entry.max_int.map_or(metric_val, |m| m.max(metric_val)));
            entry.avg_sum += metric_val;
            entry.avg_cnt += 1;
        }
        if let Some(ref dt) = distinct_tok {
            entry.distinct.insert(dt.clone());
        }
        entry.has_any = true;

        let metric_json = if is_null_metric {
            JsonValue::Null
        } else {
            JsonValue::Int(metric_val)
        };
        let distinct_json = distinct_tok
            .map(JsonValue::String)
            .unwrap_or(JsonValue::Null);

        gb.push(
            vec![JsonValue::String(gkey)],
            vec![
                AggInput::CountStar,
                AggInput::Sum(metric_json.clone()),
                AggInput::Min(metric_json.clone()),
                AggInput::Max(metric_json.clone()),
                AggInput::Avg(metric_json),
                AggInput::CountDistinct(distinct_json),
                AggInput::AnyValue(JsonValue::String(any_tok)),
            ],
        )
        .unwrap();
    }

    // Verify spill actually occurred & scan EVERY TSGB01 file on disk for ZERO plaintext leakage!
    assert!(
        gb.stats().spilled_runs > 0,
        "expected spilled_runs > 0 under 512 KiB cap for 50k groups"
    );
    assert!(spill_dir_path.exists(), "spill directory must exist while active");
    let mut checked_files = 0usize;
    for entry in fs::read_dir(&spill_dir_path).unwrap().flatten() {
        let p = entry.path();
        if p.is_file() {
            let raw = fs::read(&p).unwrap();
            assert!(
                raw.starts_with(b"TSGB01"),
                "expected TSGB01 magic header in {}",
                p.display()
            );
            for sentinel in [
                b"CONFIDENTIAL_TENANT_".as_slice(),
                b"SECRET_SESSION_".as_slice(),
                b"PII_MARKER_".as_slice(),
            ] {
                assert!(
                    !raw.windows(sentinel.len()).any(|w| w == sentinel),
                    "KMS TDE spill file {} must NEVER leak plaintext sentinel!",
                    p.display()
                );
            }
            checked_files += 1;
        }
    }
    assert!(checked_files > 0, "expected >= 1 spilled TSGB01 partition file");

    let (groups, stats) = gb.finish().unwrap();
    assert_eq!(stats.total_input_rows, TOTAL_ROWS as u64);
    assert_eq!(stats.output_groups, NUM_GROUPS as u64);
    assert!(stats.spilled_runs > 0);
    assert!(stats.spilled_bytes > 0);
    assert!(stats.peak_ram_bytes > 0);
    assert_eq!(groups.len(), NUM_GROUPS as usize);

    // Zero leaked temp files after drop!
    assert!(
        !spill_dir_path.exists(),
        "RAII Drop must unlink spill dir {}",
        spill_dir_path.display()
    );
    assert_eq!(
        count_files_recursive(&base.join(".spill")),
        0,
        "zero leftover temp spill files allowed"
    );

    // 100% bit-exact parity across ALL 50,000 groups!
    let mut seen = HashSet::with_capacity(NUM_GROUPS as usize);
    for (k, aggs) in groups {
        let gname = k[0].as_str().expect("string group key");
        assert!(seen.insert(gname.to_string()), "duplicate group emitted: {gname}");
        let gt = &truth[gname];

        assert_eq!(aggs[0], JsonValue::Int(gt.cnt_star), "COUNT mismatch for {gname}");
        if gt.avg_cnt == 0 {
            assert_eq!(aggs[1], JsonValue::Null, "SUM NULL mismatch for {gname}");
            assert_eq!(aggs[2], JsonValue::Null, "MIN NULL mismatch for {gname}");
            assert_eq!(aggs[3], JsonValue::Null, "MAX NULL mismatch for {gname}");
            assert_eq!(aggs[4], JsonValue::Null, "AVG NULL mismatch for {gname}");
        } else {
            assert_eq!(aggs[1], JsonValue::Int(gt.sum_int), "SUM mismatch for {gname}");
            assert_eq!(
                aggs[2],
                JsonValue::Int(gt.min_int.unwrap()),
                "MIN mismatch for {gname}"
            );
            assert_eq!(
                aggs[3],
                JsonValue::Int(gt.max_int.unwrap()),
                "MAX mismatch for {gname}"
            );
            let expected_avg = (gt.avg_sum as f64) / (gt.avg_cnt as f64);
            assert_eq!(
                aggs[4],
                JsonValue::Float(expected_avg),
                "AVG bit-exact mismatch for {gname}"
            );
        }
        assert_eq!(
            aggs[5],
            JsonValue::Int(gt.distinct.len() as i64),
            "COUNT(DISTINCT) mismatch for {gname}"
        );
        assert!(
            aggs[6]
                .as_str()
                .is_some_and(|s| s.starts_with("PII_MARKER_")),
            "ANY_VALUE mismatch for {gname}"
        );
    }
    assert_eq!(seen.len(), NUM_GROUPS as usize);

    // Panic-safety RAII cleanup verification!
    let panic_spill_path: std::cell::RefCell<Option<PathBuf>> = std::cell::RefCell::new(None);
    let res = panic::catch_unwind(AssertUnwindSafe(|| {
        let mut gb_panic = ExternalSpillGroupBy::new(&base, 32 * 1024).with_key_ring(Some(kr));
        *panic_spill_path.borrow_mut() = Some(gb_panic.spill_dir_path().to_path_buf());
        for i in 0..3_000i64 {
            gb_panic
                .push(
                    vec![JsonValue::String(format!("panic_key_{i}"))],
                    vec![AggInput::CountStar],
                )
                .unwrap();
        }
        assert!(gb_panic.spill_dir_path().exists());
        panic!("simulated query worker panic mid-spill");
    }));
    assert!(res.is_err());
    let p_dir = panic_spill_path.into_inner().unwrap();
    assert!(
        !p_dir.exists(),
        "RAII Drop must zeroize & remove spill dir even on panic unwind!"
    );
    assert_eq!(count_files_recursive(&base.join(".spill")), 0);
}

// ============================================================================
// TEST 2: ExternalMergeSort under tight 512 KiB RAM cap over 100,000 rows
//         (multi-key ASC/DESC + NULLS FIRST/LAST + LIMIT/OFFSET + KMS TDE)
// ============================================================================

#[test]
fn test_2_external_merge_sort_100k_rows_512kib_multikey_nulls_limit_offset_kms() {
    let base = make_temp_dir("ms_100k");
    let _guard = TempDirGuard(base.clone());
    let kr = KeyRing::new(1, [0x91u8; 32]);

    const TOTAL_ROWS: usize = 100_000;
    const RAM_CAP: usize = 512 * 1024; // Tight 512 KiB cap!

    // Multi-key spec:
    // - col 0: numeric priority DESC NULLS LAST
    // - col 1: string category ASC NULLS FIRST
    // - col 2: numeric score ASC NULLS LAST (mixed Int & Float!)
    // - col 3: tie-break id ASC
    let specs = vec![
        SortSpec::desc(0).with_nulls_first(false),
        SortSpec::asc(1).with_nulls_first(true),
        SortSpec::asc(2).with_nulls_first(false),
        SortSpec::asc(3).with_nulls_first(false),
    ];

    let mut dataset: Vec<Vec<JsonValue>> = Vec::with_capacity(TOTAL_ROWS);
    for i in 0..TOTAL_ROWS as i64 {
        let prio = if i % 19 == 0 {
            JsonValue::Null
        } else {
            JsonValue::Int(((i * 3571) % 250) - 50)
        };
        let cat = if i % 23 == 0 {
            JsonValue::Null
        } else {
            JsonValue::String(format!("CAT_SECRET_{:03}", (i * 131) % 40))
        };
        let score = if i % 29 == 0 {
            JsonValue::Null
        } else if i % 2 == 0 {
            JsonValue::Int((i * 17) % 100)
        } else {
            JsonValue::Float(((i * 17) % 100) as f64 + 0.25)
        };
        dataset.push(vec![
            prio,
            cat,
            score,
            JsonValue::Int(i),
            JsonValue::String(format!("SORT_PAYLOAD_SECRET_{i:06}")),
        ]);
    }

    let mut oracle = dataset.clone();
    oracle.sort_by(|a, b| cmp_rows_by_sort_specs(a, b, &specs));

    // 2A. Full unbounded external sort over 100,000 rows under 512 KiB + KMS TDE!
    let mut sorter = ExternalMergeSort::new(&base, specs.clone(), RAM_CAP)
        .with_key_ring(Some(kr.clone()));
    let spill_path = sorter.spill_dir_path().to_path_buf();
    for row in &dataset {
        sorter.push(row.clone()).unwrap();
    }
    assert!(
        sorter.stats().spilled_runs >= 2,
        "expected multiple TSMS01 runs under 512 KiB cap, got {}",
        sorter.stats().spilled_runs
    );

    // Verify TSMS01 magic & zero plaintext leakage on disk!
    let mut tsms_files = 0usize;
    for entry in fs::read_dir(&spill_path).unwrap().flatten() {
        let raw = fs::read(entry.path()).unwrap();
        assert!(raw.starts_with(b"TSMS01"), "expected TSMS01 magic");
        for sentinel in [b"CAT_SECRET_".as_slice(), b"SORT_PAYLOAD_SECRET_".as_slice()] {
            assert!(
                !raw.windows(sentinel.len()).any(|w| w == sentinel),
                "KMS TDE TSMS01 spill file must never contain plaintext!"
            );
        }
        tsms_files += 1;
    }
    assert!(tsms_files >= 2);

    let (sorted_all, st_all) = sorter.finish().unwrap();
    assert_eq!(st_all.total_input_rows, TOTAL_ROWS as u64);
    assert_eq!(st_all.output_rows, TOTAL_ROWS as u64);
    assert!(!st_all.used_top_k_heap);
    assert!(st_all.spilled_runs >= 2);
    assert!(st_all.spilled_bytes > 0);
    assert_eq!(sorted_all, oracle, "100k-row full external sort exact parity");
    assert!(!spill_path.exists());
    assert_eq!(count_files_recursive(&base.join(".spill")), 0);

    // 2B. Bounded O(N log K) Top-K heap (`LIMIT 100 OFFSET 50`) -> ZERO disk spill!
    let mut topk = ExternalMergeSort::new(&base, specs.clone(), RAM_CAP)
        .with_limit_offset(Some(100), 50)
        .with_key_ring(Some(kr.clone()));
    let topk_path = topk.spill_dir_path().to_path_buf();
    for row in &dataset {
        topk.push(row.clone()).unwrap();
    }
    let (rows_topk, st_topk) = topk.finish().unwrap();
    assert!(st_topk.used_top_k_heap, "small LIMIT+OFFSET must use O(N log K) heap");
    assert_eq!(st_topk.spilled_runs, 0);
    assert_eq!(st_topk.spilled_bytes, 0);
    assert!(!topk_path.exists());
    assert_eq!(
        rows_topk,
        oracle[50..150].to_vec(),
        "Top-K heap LIMIT 100 OFFSET 50 exact parity"
    );

    // 2C. Large `OFFSET 15_000 LIMIT 12_000` (K = 27_000 exceeds 512 KiB!) -> spills seamlessly!
    let mut big_lim = ExternalMergeSort::new(&base, specs.clone(), RAM_CAP)
        .with_limit_offset(Some(12_000), 15_000)
        .with_key_ring(Some(kr.clone()));
    for row in &dataset {
        big_lim.push(row.clone()).unwrap();
    }
    let (rows_big_lim, st_big_lim) = big_lim.finish().unwrap();
    assert!(!st_big_lim.used_top_k_heap);
    assert!(st_big_lim.spilled_runs > 0);
    assert_eq!(
        rows_big_lim,
        oracle[15_000..27_000].to_vec(),
        "spilled OFFSET 15000 LIMIT 12000 exact parity"
    );
    assert_eq!(count_files_recursive(&base.join(".spill")), 0);

    // 2D. Corrupt TSMS01 spill file CRC32C rejection + RAII cleanup!
    let mut tamper_sort = ExternalMergeSort::new(&base, specs, 32 * 1024).with_key_ring(Some(kr));
    let tamper_dir = tamper_sort.spill_dir_path().to_path_buf();
    for row in dataset.iter().take(2_500) {
        tamper_sort.push(row.clone()).unwrap();
    }
    let target = fs::read_dir(&tamper_dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "tsms"))
        .expect("expected .tsms spill file");
    let mut raw = fs::read(&target).unwrap();
    let last = raw.len() - 5;
    raw[last] ^= 0xFF;
    fs::write(&target, &raw).unwrap();
    assert!(
        matches!(tamper_sort.finish(), Err(DbError::Corruption(_))),
        "corrupt TSMS01 file must fail closed with Corruption"
    );
    assert!(!tamper_dir.exists(), "RAII Drop must delete spill dir on corruption");
}

// ============================================================================
// TEST 3: Cost-Based BroadcastJoin vs RepartitionedGraceShuffleJoin across 8
//         real loopback TCP/Arrow IPC shards (`INNER`, `LEFT`, `RIGHT`, `FULL`)
// ============================================================================

#[test]
fn test_3_cost_based_broadcast_vs_repartitioned_grace_join_8_tcp_shards() {
    let base = make_temp_dir("dist_join_8s");
    let _guard = TempDirGuard(base.clone());
    let kr = KeyRing::new(1, [0x5Du8; 32]);

    const NUM_SHARDS: usize = 8;

    // -----------------------------------------------------------------------
    // 3A. Large x Small over 8 real TCP shards: BroadcastJoin >80% network cut
    // -----------------------------------------------------------------------
    let span_cols = vec![
        "span_id".to_string(),
        "eval_cfg_id".to_string(),
        "tenant".to_string(),
        "payload".to_string(),
    ];
    let cfg_cols = vec![
        "cfg_id".to_string(),
        "policy_name".to_string(),
        "threshold".to_string(),
    ];

    // Small dimension table: 80 rows with Float64 `cfg_id` joining against Int64 `spans.eval_cfg_id`
    // (proving exact SQL Int64 == Float64 equivalence across Arrow IPC + Bloom pushdown + Grace Join,
    // alongside NULL keys and hot duplicate keys!)
    let mut small_dim_rows: Vec<Vec<JsonValue>> = Vec::new();
    for c in 0..80i64 {
        let key = if c < 4 {
            JsonValue::Null
        } else if c < 10 {
            JsonValue::Float(42.0) // hot duplicate key matching Int(42) on spans!
        } else if c == 10 {
            JsonValue::Float(50.0) // matches Int(50) on spans!
        } else {
            JsonValue::Float((c * 25) as f64)
        };
        small_dim_rows.push(vec![
            key,
            JsonValue::String(format!("eval_policy_{c:03}")),
            JsonValue::Float((c as f64) * 0.01),
        ]);
    }

    // Large spans table: 32,000 rows scattered across 8 shards (~5 MB total Arrow IPC)
    let mut all_spans: Vec<Vec<JsonValue>> = Vec::with_capacity(32_000);
    let mut shard_spans: Vec<Vec<Vec<JsonValue>>> = (0..NUM_SHARDS).map(|_| Vec::new()).collect();
    let mut shard_dims: Vec<Vec<Vec<JsonValue>>> = (0..NUM_SHARDS).map(|_| Vec::new()).collect();

    for (idx, row) in small_dim_rows.iter().enumerate() {
        shard_dims[idx % NUM_SHARDS].push(row.clone());
    }

    let pad = "x".repeat(96);
    for i in 0..32_000i64 {
        let key = if i % 200 == 0 {
            JsonValue::Null
        } else if i % 400 == 1 {
            JsonValue::Int(42)
        } else if i % 400 == 2 {
            JsonValue::Int(50)
        } else {
            // Only ~1.5% match small_dim_rows (c * 25 up to 1975 out of 0..50_000)!
            JsonValue::Int((i * 13) % 50_000)
        };
        let row = vec![
            JsonValue::Int(i),
            key,
            JsonValue::String(format!("t_{}", i % 16)),
            JsonValue::String(format!("span_blob_{i:06}_{pad}")),
        ];
        all_spans.push(row.clone());
        shard_spans[(i as usize) % NUM_SHARDS].push(row);
    }

    // Large x Large pair (`big_left`: 8,000 rows, `big_right`: 6,000 rows)
    // across the SAME 8 real TCP shards to test RepartitionedGraceShuffleJoin with KMS spill!
    let bl_cols = vec!["id".to_string(), "k".to_string(), "l_data".to_string()];
    let br_cols = vec!["rid".to_string(), "rk".to_string(), "r_data".to_string()];
    let mut all_big_left = Vec::with_capacity(8_000);
    let mut all_big_right = Vec::with_capacity(6_000);
    let mut shard_bl: Vec<Vec<Vec<JsonValue>>> = (0..NUM_SHARDS).map(|_| Vec::new()).collect();
    let mut shard_br: Vec<Vec<Vec<JsonValue>>> = (0..NUM_SHARDS).map(|_| Vec::new()).collect();

    for i in 0..8_000i64 {
        let k = if i % 97 == 0 {
            JsonValue::Null
        } else if i < 6_500 {
            JsonValue::Int(i % 2_000)
        } else {
            JsonValue::Int(100_000 + i)
        };
        let row = vec![
            JsonValue::Int(i),
            k,
            JsonValue::String(format!("left_secret_{i:05}_{}", "L".repeat(48))),
        ];
        all_big_left.push(row.clone());
        shard_bl[(i as usize) % NUM_SHARDS].push(row);
    }
    for j in 0..6_000i64 {
        let rk = if j % 89 == 0 {
            JsonValue::Null
        } else if j < 4_800 {
            JsonValue::Int(j % 2_000)
        } else {
            JsonValue::Int(200_000 + j)
        };
        let row = vec![
            JsonValue::Int(j),
            rk,
            JsonValue::String(format!("right_secret_{j:05}_{}", "R".repeat(48))),
        ];
        all_big_right.push(row.clone());
        shard_br[((j * 5 + 3) as usize) % NUM_SHARDS].push(row);
    }

    // Spawn 8 real loopback TCP/Arrow IPC shard workers!
    let mut servers = Vec::with_capacity(NUM_SHARDS);
    for s in 0..NUM_SHARDS {
        let mut tbls = HashMap::new();
        tbls.insert(
            "spans".into(),
            ShuffleShardTable {
                columns: span_cols.clone(),
                rows: shard_spans[s].clone(),
            },
        );
        tbls.insert(
            "eval_configs".into(),
            ShuffleShardTable {
                columns: cfg_cols.clone(),
                rows: shard_dims[s].clone(),
            },
        );
        tbls.insert(
            "big_left".into(),
            ShuffleShardTable {
                columns: bl_cols.clone(),
                rows: shard_bl[s].clone(),
            },
        );
        tbls.insert(
            "big_right".into(),
            ShuffleShardTable {
                columns: br_cols.clone(),
                rows: shard_br[s].clone(),
            },
        );
        servers.push(ShuffleShardServer::spawn(tbls).unwrap());
    }
    let addrs: Vec<String> = servers.iter().map(|s| s.addr().to_string()).collect();

    // Verify CBO selects BroadcastJoin on large x small INNER & LEFT, and cuts network by >80%!
    let cfg_broadcast = DistributedJoinPlannerConfig {
        broadcast_threshold_bytes: 512 * 1024,
        memory_limit_bytes: 16 * 1024 * 1024,
        num_partitions: 16,
        enable_bloom_pushdown: true,
        spill_dir: Some(base.clone()),
        spill_key_ring: Some(kr.clone()),
        ..DistributedJoinPlannerConfig::default()
    };
    let exec_bcast = DistributedJoinExecutor::new(addrs.clone(), cfg_broadcast);
    let key_pairs_ls = vec![("eval_cfg_id".to_string(), "cfg_id".to_string())];

    // 1. INNER JOIN: BroadcastJoin vs RepartitionedGraceShuffleJoin
    let (bc_cols, mut bc_inner, bc_metrics) = exec_bcast
        .execute_join("spans", "eval_configs", &key_pairs_ls, ShuffleJoinKind::Inner)
        .unwrap();
    let (rp_cols, mut rp_inner, rp_metrics) = exec_bcast
        .execute_join_with_strategy(
            "spans",
            "eval_configs",
            &key_pairs_ls,
            ShuffleJoinKind::Inner,
            DistributedJoinStrategy::RepartitionedGraceShuffleJoin {
                num_partitions: 16,
                will_spill: false,
            },
        )
        .unwrap();

    assert_eq!(bc_cols, rp_cols);
    assert_eq!(bc_metrics.shards_queried, NUM_SHARDS);
    assert!(matches!(
        bc_metrics.strategy,
        Some(DistributedJoinStrategy::BroadcastJoin {
            broadcast_side: BroadcastSide::Right,
            use_bloom_pushdown: true
        })
    ));
    assert!(
        bc_metrics.bloom_pruned_rows > 25_000,
        "expected Bloom pushdown to prune >25k non-matching spans, pruned {}",
        bc_metrics.bloom_pruned_rows
    );
    let net_reduction_pct = 100.0
        * (1.0
            - (bc_metrics.network_bytes_transferred as f64
                / rp_metrics.network_bytes_transferred as f64));
    assert!(
        net_reduction_pct > 80.0,
        "BroadcastJoin MUST cut network bytes by >80% on large x small join! got {:.2}% (broadcast={} B vs repart={} B)",
        net_reduction_pct,
        bc_metrics.network_bytes_transferred,
        rp_metrics.network_bytes_transferred
    );
    let mut oracle_inner = naive_join_oracle(
        &all_spans,
        &small_dim_rows,
        &[1],
        &[0],
        ShuffleJoinKind::Inner,
        span_cols.len(),
        cfg_cols.len(),
    );
    canonical_sort_rows(&mut bc_inner);
    canonical_sort_rows(&mut rp_inner);
    canonical_sort_rows(&mut oracle_inner);
    assert_eq!(bc_inner, oracle_inner, "8-shard Broadcast INNER parity");
    assert_eq!(rp_inner, oracle_inner, "8-shard Repartitioned INNER parity");

    // 2. Small Left INNER Large Right -> BroadcastJoin(Left) exact parity!
    let key_pairs_sl = vec![("cfg_id".to_string(), "eval_cfg_id".to_string())];
    let (_, mut bc_left_side, bc_left_metrics) = exec_bcast
        .execute_join("eval_configs", "spans", &key_pairs_sl, ShuffleJoinKind::Inner)
        .unwrap();
    assert!(matches!(
        bc_left_metrics.strategy,
        Some(DistributedJoinStrategy::BroadcastJoin {
            broadcast_side: BroadcastSide::Left,
            use_bloom_pushdown: true
        })
    ));
    let mut oracle_sl = naive_join_oracle(
        &small_dim_rows,
        &all_spans,
        &[0],
        &[1],
        ShuffleJoinKind::Inner,
        cfg_cols.len(),
        span_cols.len(),
    );
    canonical_sort_rows(&mut bc_left_side);
    canonical_sort_rows(&mut oracle_sl);
    assert_eq!(bc_left_side, oracle_sl, "8-shard Broadcast(Left) INNER parity");

    // 3. LEFT JOIN on large x small -> BroadcastJoin(Right) exact parity!
    let (_, mut bc_left, bc_l_metrics) = exec_bcast
        .execute_join("spans", "eval_configs", &key_pairs_ls, ShuffleJoinKind::Left)
        .unwrap();
    assert!(matches!(
        bc_l_metrics.strategy,
        Some(DistributedJoinStrategy::BroadcastJoin {
            broadcast_side: BroadcastSide::Right,
            ..
        })
    ));
    let mut oracle_left = naive_join_oracle(
        &all_spans,
        &small_dim_rows,
        &[1],
        &[0],
        ShuffleJoinKind::Left,
        span_cols.len(),
        cfg_cols.len(),
    );
    canonical_sort_rows(&mut bc_left);
    canonical_sort_rows(&mut oracle_left);
    assert_eq!(bc_left, oracle_left, "8-shard Broadcast LEFT JOIN exact parity");

    // -----------------------------------------------------------------------
    // 3B. Large x Large over 8 real TCP shards under TIGHT 128 KiB RAM cap + KMS:
    //     CBO chooses RepartitionedGraceShuffleJoin & spills cleanly for
    //     INNER, LEFT, RIGHT, and FULL outer joins!
    // -----------------------------------------------------------------------
    let cfg_grace = DistributedJoinPlannerConfig {
        broadcast_threshold_bytes: 64 * 1024,
        memory_limit_bytes: 128 * 1024,
        num_partitions: 16,
        enable_bloom_pushdown: true,
        spill_dir: Some(base.clone()),
        spill_key_ring: Some(kr.clone()),
        ..DistributedJoinPlannerConfig::default()
    };
    let exec_grace = DistributedJoinExecutor::new(addrs, cfg_grace);
    let key_pairs_ll = vec![("k".to_string(), "rk".to_string())];

    for kind in [
        ShuffleJoinKind::Inner,
        ShuffleJoinKind::Left,
        ShuffleJoinKind::Right,
        ShuffleJoinKind::Full,
    ] {
        let (_, mut actual, metrics) = exec_grace
            .execute_join("big_left", "big_right", &key_pairs_ll, kind)
            .unwrap();
        assert!(
            matches!(
                metrics.strategy,
                Some(DistributedJoinStrategy::RepartitionedGraceShuffleJoin {
                    will_spill: true,
                    ..
                })
            ),
            "expected RepartitionedGraceShuffleJoin with spill for {kind:?}, got {:?}",
            metrics.strategy
        );
        assert!(
            metrics.spill_runs > 0 && metrics.spilled_bytes > 0,
            "expected NVMe Grace spill metrics > 0 for {kind:?}"
        );
        assert_eq!(metrics.shards_queried, NUM_SHARDS);

        let mut expected = naive_join_oracle(
            &all_big_left,
            &all_big_right,
            &[1],
            &[1],
            kind,
            bl_cols.len(),
            br_cols.len(),
        );
        canonical_sort_rows(&mut actual);
        canonical_sort_rows(&mut expected);
        assert_eq!(
            actual, expected,
            "8-shard RepartitionedGraceShuffleJoin KMS spill parity mismatch for {kind:?}"
        );
    }

    // Direct in-process BroadcastJoinExecutor + execute_repartitioned_grace_shuffle_join checks
    let direct_exec = BroadcastJoinExecutor::from_rows(
        &cfg_cols,
        &small_dim_rows,
        BroadcastSide::Right,
        ShuffleJoinKind::Inner,
        key_pairs_ls,
        true,
    )
    .unwrap();
    let shard_pairs: Vec<(Vec<String>, Vec<Vec<JsonValue>>)> = shard_spans
        .iter()
        .map(|rows| (span_cols.clone(), rows.clone()))
        .collect();
    let (_, mut direct_rows, direct_m) = direct_exec.execute_parallel_shards(&shard_pairs).unwrap();
    canonical_sort_rows(&mut direct_rows);
    assert_eq!(direct_rows, oracle_inner);
    assert_eq!(direct_m.shards_queried, NUM_SHARDS);

    let left_ipcs: Vec<Vec<u8>> = shard_bl
        .iter()
        .map(|r| encode_rows_to_arrow_ipc(&bl_cols, r).unwrap())
        .collect();
    let right_ipcs: Vec<Vec<u8>> = shard_br
        .iter()
        .map(|r| encode_rows_to_arrow_ipc(&br_cols, r).unwrap())
        .collect();
    let direct_cfg = DistributedJoinPlannerConfig {
        memory_limit_bytes: 128 * 1024,
        num_partitions: 16,
        spill_dir: Some(base.clone()),
        spill_key_ring: Some(kr),
        ..DistributedJoinPlannerConfig::default()
    };
    let (_, _, dm) = execute_repartitioned_grace_shuffle_join(
        &left_ipcs,
        &right_ipcs,
        &key_pairs_ll,
        ShuffleJoinKind::Full,
        &direct_cfg,
    )
    .unwrap();
    assert!(dm.spilled_bytes > 0);
    assert_eq!(count_files_recursive(&base.join(".spill")), 0);

    let st_small = RelationStats::new(100, 10_000, 8);
    let st_big = RelationStats::new(5_000_000, 512 * 1024 * 1024, 8);
    assert!(matches!(
        choose_distributed_join_strategy(
            &st_big,
            &st_small,
            ShuffleJoinKind::Left,
            &DistributedJoinPlannerConfig::default()
        ),
        DistributedJoinStrategy::BroadcastJoin {
            broadcast_side: BroadcastSide::Right,
            ..
        }
    ));
}

// ============================================================================
// TEST 4: Distributed 8-shard DistributedSpillAggregator merging 100,000
//         distinct groups under 1 MiB Coordinator RAM cap + ORDER BY +
//         KMS TDE + CRC32C tamper rejection
// ============================================================================

#[test]
fn test_4_distributed_8_shard_spill_aggregator_100k_groups_1mib_and_tamper() {
    let base = make_temp_dir("dist_agg_100k");
    let _guard = TempDirGuard(base.clone());
    let kr = KeyRing::new(1, [0xC3u8; 32]);

    const NUM_SHARDS: usize = 8;
    const NUM_GROUPS: i64 = 100_000;
    const TOTAL_ROWS: i64 = 240_000;
    const COORD_RAM_BUDGET: usize = 1024 * 1024; // Strict 1 MiB Coordinator RAM budget!

    let cols = vec![
        "group_id".to_string(),
        "amount".to_string(),
        "tag".to_string(),
    ];

    struct Truth {
        cnt: i64,
        sum: i64,
        min: i64,
        max: i64,
        tags: HashSet<String>,
    }
    let mut truth: HashMap<String, Truth> = HashMap::with_capacity(NUM_GROUPS as usize);
    let mut shard_rows: Vec<Vec<Vec<JsonValue>>> = (0..NUM_SHARDS)
        .map(|_| Vec::with_capacity((TOTAL_ROWS as usize) / NUM_SHARDS + 1))
        .collect();

    for i in 0..TOTAL_ROWS {
        let gid = (i * 10_007 + 3) % NUM_GROUPS;
        let gname = format!("grp_{gid:06}");
        let amount = ((i * 23) % 1_000) + 1;
        let tag = format!("tag_{:02}", (i + gid) % 19);

        let e = truth.entry(gname.clone()).or_insert_with(|| Truth {
            cnt: 0,
            sum: 0,
            min: i64::MAX,
            max: i64::MIN,
            tags: HashSet::new(),
        });
        e.cnt += 1;
        e.sum += amount;
        e.min = e.min.min(amount);
        e.max = e.max.max(amount);
        e.tags.insert(tag.clone());

        shard_rows[(i as usize) % NUM_SHARDS].push(vec![
            JsonValue::String(gname),
            JsonValue::Int(amount),
            JsonValue::String(tag),
        ]);
    }

    // Spawn 8 real loopback TCP/Arrow IPC shard workers!
    let mut servers = Vec::with_capacity(NUM_SHARDS);
    for rows in shard_rows {
        let mut tbls = HashMap::new();
        tbls.insert(
            "events".into(),
            ShuffleShardTable {
                columns: cols.clone(),
                rows,
            },
        );
        servers.push(ShuffleShardServer::spawn(tbls).unwrap());
    }
    let addrs: Vec<String> = servers.iter().map(|s| s.addr().to_string()).collect();

    // 4A. Full 8-shard streaming merge of 100,000 distinct groups under 1 MiB cap + KMS TDE!
    let mut cfg_all = DistributedSpillAggregatorConfig::new(
        &base,
        COORD_RAM_BUDGET,
        vec![0],
        vec!["group_id".into()],
        vec![
            DistributedAggSpec::count_star("cnt"),
            DistributedAggSpec::raw("sum_amt", AggKind::Sum, 1),
            DistributedAggSpec::raw("min_amt", AggKind::Min, 1),
            DistributedAggSpec::raw("max_amt", AggKind::Max, 1),
            DistributedAggSpec::raw("avg_amt", AggKind::Avg, 1),
            DistributedAggSpec::raw("distinct_tags", AggKind::CountDistinct, 2),
        ],
    );
    cfg_all.num_partitions = 32;
    cfg_all.key_ring = Some(kr.clone());

    let mut agg = DistributedSpillAggregator::new(cfg_all);
    let ingested = agg.ingest_from_tcp_shards(&addrs, "events").unwrap();
    assert_eq!(ingested, TOTAL_ROWS as u64);

    let (out_cols, out_rows, metrics) = agg.finish().unwrap();
    assert_eq!(
        out_cols,
        vec![
            "group_id",
            "cnt",
            "sum_amt",
            "min_amt",
            "max_amt",
            "avg_amt",
            "distinct_tags"
        ]
    );
    assert_eq!(metrics.shards_queried, NUM_SHARDS);
    assert_eq!(metrics.input_rows, TOTAL_ROWS as u64);
    assert_eq!(metrics.output_rows, NUM_GROUPS as u64);
    assert!(
        metrics.spill_runs > 0 && metrics.spilled_bytes > 0,
        "expected Coordinator to spill under 1 MiB budget for 100k groups"
    );
    assert!(metrics.network_bytes_transferred > 0);
    assert_eq!(out_rows.len(), NUM_GROUPS as usize);

    for row in &out_rows {
        let g = row[0].as_str().unwrap();
        let t = &truth[g];
        assert_eq!(row[1], JsonValue::Int(t.cnt), "cnt mismatch for {g}");
        assert_eq!(row[2], JsonValue::Int(t.sum), "sum mismatch for {g}");
        assert_eq!(row[3], JsonValue::Int(t.min), "min mismatch for {g}");
        assert_eq!(row[4], JsonValue::Int(t.max), "max mismatch for {g}");
        assert_eq!(
            row[5],
            JsonValue::Float((t.sum as f64) / (t.cnt as f64)),
            "avg mismatch for {g}"
        );
        assert_eq!(
            row[6],
            JsonValue::Int(t.tags.len() as i64),
            "count_distinct mismatch for {g}"
        );
    }
    assert_eq!(count_files_recursive(&base.join(".spill")), 0);

    // 4B. Distributed GROUP BY + ORDER BY sum_amt DESC, group_id ASC LIMIT 25 OFFSET 10
    let mut cfg_ordered = DistributedSpillAggregatorConfig::new(
        &base,
        COORD_RAM_BUDGET,
        vec![0],
        vec!["group_id".into()],
        vec![
            DistributedAggSpec::count_star("cnt"),
            DistributedAggSpec::raw("sum_amt", AggKind::Sum, 1),
        ],
    );
    cfg_ordered.num_partitions = 32;
    cfg_ordered.key_ring = Some(kr.clone());
    cfg_ordered.order_by = vec![SortSpec::desc(2), SortSpec::asc(0)];
    cfg_ordered.offset = 10;
    cfg_ordered.limit = Some(25);

    let mut agg_ord = DistributedSpillAggregator::new(cfg_ordered);
    agg_ord.ingest_from_tcp_shards(&addrs, "events").unwrap();
    let (_, ord_rows, ord_metrics) = agg_ord.finish().unwrap();
    assert_eq!(ord_rows.len(), 25);
    assert_eq!(ord_metrics.output_rows, 25);

    let mut expected_ord: Vec<(String, i64, i64)> = truth
        .iter()
        .map(|(k, t)| (k.clone(), t.cnt, t.sum))
        .collect();
    expected_ord.sort_by(|a, b| b.2.cmp(&a.2).then_with(|| a.0.cmp(&b.0)));
    for (idx, row) in ord_rows.iter().enumerate() {
        let exp = &expected_ord[10 + idx];
        assert_eq!(row[0], JsonValue::String(exp.0.clone()));
        assert_eq!(row[1], JsonValue::Int(exp.1));
        assert_eq!(row[2], JsonValue::Int(exp.2));
    }

    // 4C. Tamper / corrupt Coordinator spill file CRC32C rejection + RAII cleanup!
    let mut cfg_tamper = DistributedSpillAggregatorConfig::new(
        &base,
        64 * 1024,
        vec![0],
        vec!["group_id".into()],
        vec![DistributedAggSpec::count_star("cnt")],
    );
    cfg_tamper.num_partitions = 8;
    cfg_tamper.key_ring = Some(kr);
    let mut agg_tamper = DistributedSpillAggregator::new(cfg_tamper);
    let spill_path = agg_tamper.spill_dir_path().to_path_buf();
    agg_tamper
        .ingest_shard_rows((0..5_000i64).map(|i| vec![JsonValue::String(format!("tk_{i:05}"))]))
        .unwrap();
    let target = fs::read_dir(&spill_path)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| p.extension().is_some_and(|e| e == "tsgb"))
        .expect("expected Coordinator .tsgb spill file");
    let mut bytes = fs::read(&target).unwrap();
    let pos = bytes.len() - 3;
    bytes[pos] ^= 0x77;
    fs::write(&target, &bytes).unwrap();

    let err = agg_tamper.finish();
    assert!(
        matches!(err, Err(DbError::Corruption(_))),
        "tampered Coordinator spill file must be rejected by CRC32C, got: {err:?}"
    );
    assert!(
        !spill_path.exists(),
        "RAII Drop must remove Coordinator spill dir after corruption error"
    );
    assert_eq!(count_files_recursive(&base.join(".spill")), 0);
}
