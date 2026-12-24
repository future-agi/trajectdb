use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;

use trajectdb::codec::json::JsonValue;
use trajectdb::engine::{DbConfig, TrajectDb};
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::{Span, SpanKind, SpanStatus};

#[path = "support/file_id.rs"]
mod file_id;
use file_id::file_id;

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!("{prefix}_{}", SpanId::new_random().to_hex()));
        let _ = fs::create_dir_all(&p);
        Self(p)
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_span(idx: u64, tenant: Option<&str>, model: &str, start_ns: u64, cost: f64) -> Span {
    let mut attrs = BTreeMap::new();
    if let Some(t) = tenant {
        attrs.insert("project_id".into(), JsonValue::String(t.into()));
    }
    let mut tb = [0u8; 16];
    tb[0..8].copy_from_slice(&(idx + 1).to_be_bytes());
    let mut sb = [0u8; 8];
    sb.copy_from_slice(&(idx + 1).to_be_bytes());
    Span {
        trace_id: TraceId(tb),
        span_id: SpanId(sb),
        name: "llm".into(),
        kind: SpanKind::Llm,
        status: SpanStatus::Ok,
        model: model.into(),
        start_ns,
        end_ns: start_ns + 10_000,
        cost_usd: cost,
        attributes: attrs,
        ..Default::default()
    }
}

#[test]
fn rolling_retention_evicts_old_buckets_and_overflow_rejects_reads() {
    let dir = TempDirGuard::new("tdb_tra279_retention");
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");

    // 1. MAX_GROUPS 100, 200 consecutive minutes -> keeps newest 100 minutes (100..199).
    db.query(
        "CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model \
         METRICS COUNT, SUM(cost_usd) MAX_GROUPS 100",
    )
    .expect("create per_min");

    let base_ns = 1_760_000_040_000_000_000u64; // aligned to 60s
    let min_ns = 60_000_000_000u64;
    let spans: Vec<Span> = (0..200u64)
        .map(|m| make_span(m, None, "gpt-x", base_ns + m * min_ns + 1_000, 1.0))
        .collect();
    db.ingest_spans(spans).expect("ingest 200 minutes");

    let qr = db
        .query("SELECT * FROM rollup('per_min')")
        .expect("query per_min");
    assert_eq!(qr.rows.len(), 100, "must retain 100 newest minutes");
    let newest_bucket = (base_ns + 199 * min_ns) as i64;
    let oldest_retained = (base_ns + 100 * min_ns) as i64;
    let buckets: Vec<i64> = qr
        .rows
        .iter()
        .filter_map(|r| r[0].as_i64())
        .collect();
    assert!(
        buckets.contains(&newest_bucket),
        "newest minute {newest_bucket} must be present in rollup('per_min')"
    );
    assert!(
        buckets.contains(&oldest_retained),
        "oldest retained minute {oldest_retained} must be present"
    );
    assert!(
        !buckets.contains(&(base_ns as i64)),
        "evicted oldest minute {base_ns} must be gone"
    );

    // 2. Single-bucket overflow (MAX_GROUPS 5, 10 distinct models in same minute) MUST reject reads.
    db.query(
        "CREATE ROLLUP VIEW overflow_v BUCKET 60s GROUP BY model \
         METRICS COUNT MAX_GROUPS 5",
    )
    .expect("create overflow_v");
    let same_min: Vec<Span> = (0..10u64)
        .map(|i| make_span(1_000 + i, None, &format!("m-{i}"), base_ns + 250 * min_ns + 5_000, 1.0))
        .collect();
    db.ingest_spans(same_min).expect("ingest overflow batch");
    let err = db
        .query("SELECT * FROM rollup('overflow_v')")
        .expect_err("overflowed rollup view must reject incomplete reads");
    assert!(
        err.to_string().contains("incomplete") || err.to_string().contains("MAX_GROUPS"),
        "expected incomplete/MAX_GROUPS error, got: {err}"
    );
}

#[test]
fn checkpoint_cadence_unrelated_tenant_and_crash_wal_replay() {
    let dir = TempDirGuard::new("tdb_tra279_ckpt");
    let timv_path = dir.0.join("streaming").join("incremental_mvs.timv");
    let base_ns = 1_760_000_040_000_000_000u64;

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        // Create tenant-scoped rollup view for `tenant-a` only.
        let def = trajectdb::streaming::incremental_mv::RollupViewDef {
            name: "ta_min".into(),
            tenant_id: "tenant-a".into(),
            time_bucket_ns: 60_000_000_000,
            group_by_fields: vec!["model".into()],
            where_filters: Vec::new(),
            metrics: vec![
                trajectdb::streaming::incremental_mv::RollupMetricSpec::count(),
                trajectdb::streaming::incremental_mv::RollupMetricSpec::sum("cost_usd"),
            ],
            max_groups_per_view: 100_000,
            created_ns: 1,
        };
        db.create_rollup_view(def).expect("create tenant-a view");
        let ino_before = file_id(&timv_path).expect("timv exists");

        // 3. Spans from `tenant-b` (no rollup view) MUST NOT rewrite `incremental_mvs.timv` at all.
        for i in 0..10u64 {
            db.ingest_spans(vec![make_span(
                i,
                Some("tenant-b"),
                "gpt-4o",
                base_ns + 1_000,
                1.0,
            )])
            .expect("ingest tenant-b");
        }
        let ino_after_tb = file_id(&timv_path).expect("timv exists");
        assert_eq!(
            ino_before, ino_after_tb,
            "unrelated tenant ingest must not rewrite incremental_mvs.timv"
        );

        // 2. 150 single-span ingests for `tenant-a` must NOT rewrite `.timv` 150 times (cadence=64).
        let mut rewrites = 0usize;
        let mut prev_ino = ino_after_tb;
        for i in 0..150u64 {
            db.ingest_spans(vec![make_span(
                100 + i,
                Some("tenant-a"),
                if i % 2 == 0 { "m1" } else { "m2" },
                base_ns + 1_000,
                2.0,
            )])
            .expect("ingest tenant-a");
            let cur_ino = file_id(&timv_path).expect("timv exists");
            if cur_ino != prev_ino {
                rewrites += 1;
                prev_ino = cur_ino;
            }
        }
        assert!(
            rewrites <= 5,
            "expected <= 5 checkpoint rewrites for 150 batches (cadence 64), got {rewrites}"
        );
        // Note: batches 129..150 (22 spans) are NOT yet checkpointed to `.timv` — only in main WAL!
    }

    // 5. Reopen without flush (simulating crash / kill -9): WAL replay must restore ALL 150 spans!
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen after crash");
        let res = db
            .query_rollup_view("ta_min", "tenant-a", None, None)
            .expect("query ta_min after reopen");
        let cnt_col = res
            .columns
            .iter()
            .position(|c| c == "count")
            .expect("count col");
        let sum_col = res
            .columns
            .iter()
            .position(|c| c == "sum_cost_usd")
            .expect("sum_cost_usd col");
        let total_cnt: u64 = res
            .rows
            .iter()
            .filter_map(|r| r[cnt_col].as_u64())
            .sum();
        let total_sum: f64 = res
            .rows
            .iter()
            .filter_map(|r| r[sum_col].as_f64())
            .sum();
        assert_eq!(total_cnt, 150, "WAL replay must recover all 150 spans");
        assert!(
            (total_sum - 300.0).abs() < 1e-6,
            "WAL replay must recover exact sum 300.0, got {total_sum}"
        );
    }
}

/// Crash safety: an auto-flush writes its segment before it saves rollups. When that save
/// fails, the flush must keep the WAL, and the next open must feed the retained spans back
/// into the rollup, including the ones already written to segments.
#[test]
fn failed_rollup_save_on_auto_flush_keeps_wal_for_replay() {
    let dir = TempDirGuard::new("tdb_tra279_autoflush");
    let timv_path = dir.0.join("streaming").join("incremental_mvs.timv");
    let base_ns = 1_760_000_040_000_000_000u64;
    let config = || {
        let mut cfg = DbConfig::new(&dir.0);
        cfg.span_memtable_flush_rows = 8;
        cfg
    };
    let saved = {
        let db = TrajectDb::open(config()).expect("open db");
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        let saved = fs::read(&timv_path).expect("timv exists");
        // A directory at the snapshot path makes every rollup save fail.
        fs::remove_file(&timv_path).expect("remove timv");
        fs::create_dir_all(timv_path.join("blocker")).expect("block timv");
        for i in 0..40u64 {
            db.ingest_spans(vec![make_span(i, None, "gpt-x", base_ns + 1_000, 2.0)])
                .expect("ingest");
        }
        assert!(
            db.stats().expect("stats").columnar_segments > 0,
            "the 8-row threshold must have run an auto-flush"
        );
        saved
        // Dropped without FLUSH, as after kill -9.
    };
    fs::remove_dir_all(&timv_path).expect("unblock timv");
    fs::write(&timv_path, saved).expect("restore timv");

    let db = TrajectDb::open(config()).expect("reopen");
    assert_eq!(
        db.query("SELECT count() FROM spans").expect("count").rows[0][0].as_u64(),
        Some(40)
    );
    let res = db
        .query_rollup_view("per_min", "", None, None)
        .expect("query per_min after reopen");
    let cnt_col = res.columns.iter().position(|c| c == "count").expect("count col");
    let sum_col = res
        .columns
        .iter()
        .position(|c| c == "sum_cost_usd")
        .expect("sum_cost_usd col");
    let total_cnt: u64 = res.rows.iter().filter_map(|r| r[cnt_col].as_u64()).sum();
    let total_sum: f64 = res.rows.iter().filter_map(|r| r[sum_col].as_f64()).sum();
    assert_eq!(total_cnt, 40, "replay must restore flushed spans the rollup save lost");
    assert!((total_sum - 80.0).abs() < 1e-6, "expected sum 80.0, got {total_sum}");
}

/// Crash safety on the background auto-flush branch, at the default flush threshold: a memtable
/// of 1,024 rows or more is written by a background thread, which saves rollups after writing
/// its segment. When that save fails, the branch must keep the WAL, and the next open must feed
/// every retained span back into the rollup, including the ones already in the segment.
#[test]
fn failed_rollup_save_on_background_auto_flush_keeps_wal_for_replay() {
    let dir = TempDirGuard::new("tdb_tra279_bg_autoflush");
    let timv_path = dir.0.join("streaming").join("incremental_mvs.timv");
    let base_ns = 1_760_000_040_000_000_000u64;
    let batch = 1_024u64;
    let threshold = DbConfig::new(&dir.0).span_memtable_flush_rows as u64;
    assert!(
        threshold >= batch,
        "the default threshold must take the background branch"
    );
    // Whole batches past the threshold, fewer than the 64-batch save cadence.
    let batches = threshold.div_ceil(batch) + 1;
    assert!(batches < 64, "{batches} batches would reach the save cadence");
    let total = batches * batch;
    let saved = {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        let saved = fs::read(&timv_path).expect("timv exists");
        // A directory at the snapshot path makes every rollup save fail.
        fs::remove_file(&timv_path).expect("remove timv");
        fs::create_dir_all(timv_path.join("blocker")).expect("block timv");
        for b in 0..batches {
            let spans = (b * batch..(b + 1) * batch)
                .map(|i| make_span(i, None, "gpt-x", base_ns + 1_000, 2.0))
                .collect();
            db.ingest_spans(spans).expect("ingest");
        }
        // The background thread commits its segment and makes its prune decision under one
        // lock, so a visible segment means the decision is made.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        while db.stats().expect("stats").columnar_segments == 0 {
            assert!(
                std::time::Instant::now() < deadline,
                "the background auto-flush never committed a segment"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        saved
        // Dropped without FLUSH, as after kill -9.
    };
    fs::remove_dir_all(&timv_path).expect("unblock timv");
    fs::write(&timv_path, saved).expect("restore timv");

    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
    assert_eq!(
        db.query("SELECT count() FROM spans").expect("count").rows[0][0].as_u64(),
        Some(total)
    );
    let res = db
        .query_rollup_view("per_min", "", None, None)
        .expect("query per_min after reopen");
    let cnt_col = res.columns.iter().position(|c| c == "count").expect("count col");
    let sum_col = res
        .columns
        .iter()
        .position(|c| c == "sum_cost_usd")
        .expect("sum_cost_usd col");
    let total_cnt: u64 = res.rows.iter().filter_map(|r| r[cnt_col].as_u64()).sum();
    let total_sum: f64 = res.rows.iter().filter_map(|r| r[sum_col].as_f64()).sum();
    assert_eq!(
        total_cnt, total,
        "replay must restore the spans the background flush wrote without a rollup save"
    );
    assert!(
        (total_sum - 2.0 * total as f64).abs() < 1e-6,
        "expected sum {}, got {total_sum}",
        2.0 * total as f64
    );
}

/// Group keys past the 64 MiB snapshot file limit, at full scale: 18,000 spans, each with its
/// own 4,000-byte model name (72 MB of distinct key bytes), into a view with
/// `MAX_GROUPS 1000000`. Every batch and `FLUSH` succeed, the view's buckets move to aggregate
/// pages that each stay under the page limit, the snapshot and its pages together hold more
/// than the file limit, and after a restart every group's count and sum equal what was
/// ingested.
#[test]
fn wide_group_keys_past_the_inline_budget_flush_and_reload_exactly() {
    const SPANS: u64 = 18_000;
    const KEY_BYTES: u64 = 4_000;
    const BATCH: u64 = 500;
    const PAGE_LIMIT: u64 = 16 * 1024 * 1024;
    const FILE_LIMIT: u64 = 64 * 1024 * 1024;
    const _: () = assert!(SPANS * KEY_BYTES > FILE_LIMIT);
    let dir = TempDirGuard::new("tdb_wide_group_keys");
    let base_ns = 1_760_000_040_000_000_000u64;
    // Hex digits of a SplitMix64 chain seeded by `i`, with no repeated padding, so the key
    // bytes stay distinct and do not compress away.
    let model = |i: u64| {
        let mut m = format!("model-{i:05}-");
        let mut state = i;
        while (m.len() as u64) < KEY_BYTES {
            state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
            let mut z = state;
            z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
            z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
            m.push_str(&format!("{:016x}", z ^ (z >> 31)));
        }
        m.truncate(KEY_BYTES as usize);
        m
    };
    let cost = |i: u64| (i % 7 + 1) as f64;
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query(
            "CREATE ROLLUP VIEW wide_models BUCKET 60s GROUP BY model \
             METRICS COUNT, SUM(cost_usd) MAX_GROUPS 1000000",
        )
        .expect("create wide_models");
        for start in (0..SPANS).step_by(BATCH as usize) {
            let spans = (start..(start + BATCH).min(SPANS))
                .map(|i| make_span(i, None, &model(i), base_ns + 1_000, cost(i)))
                .collect();
            db.ingest_spans(spans).expect("ingest batch");
        }
        db.flush().expect("FLUSH succeeds");
    }
    let streaming = dir.0.join("streaming");
    let timv_len = fs::metadata(streaming.join("incremental_mvs.timv"))
        .expect("snapshot exists")
        .len();
    assert!(timv_len < FILE_LIMIT, "the snapshot is {timv_len} bytes");
    let pages: Vec<u64> = fs::read_dir(streaming.join("incremental_mvs.runs"))
        .expect("runs directory exists")
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().ends_with(".tagp"))
        .map(|e| e.metadata().expect("page metadata").len())
        .collect();
    assert!(!pages.is_empty(), "the view's buckets moved to aggregate pages");
    for len in &pages {
        assert!(*len <= PAGE_LIMIT + 64 * 1024, "a page is {len} bytes");
    }
    let stored = timv_len + pages.iter().sum::<u64>();
    assert!(
        stored > FILE_LIMIT,
        "the snapshot ({timv_len} bytes) and its {} pages hold {stored} bytes, not more than \
         the {FILE_LIMIT}-byte file limit",
        pages.len()
    );

    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
    assert_eq!(
        db.query("SELECT count() FROM spans").expect("count").rows[0][0].as_u64(),
        Some(SPANS)
    );
    let res = db
        .query_rollup_view("wide_models", "", None, None)
        .expect("query wide_models after restart");
    let col = |name: &str| {
        res.columns
            .iter()
            .position(|c| c == name)
            .unwrap_or_else(|| panic!("no {name} column"))
    };
    let (model_col, cnt_col, sum_col) = (col("model"), col("count"), col("sum_cost_usd"));
    let mut got: BTreeMap<String, (u64, f64)> = BTreeMap::new();
    for r in &res.rows {
        let m = r[model_col].as_str().expect("model").to_string();
        let c = r[cnt_col].as_u64().expect("count");
        let s = r[sum_col].as_f64().expect("sum");
        assert!(got.insert(m, (c, s)).is_none(), "one row per group");
    }
    let expected: BTreeMap<String, (u64, f64)> =
        (0..SPANS).map(|i| (model(i), (1, cost(i)))).collect();
    assert!(
        got == expected,
        "after the restart {} groups were read, {} expected, and they differ",
        got.len(),
        expected.len()
    );
}

/// Positive control at the default `MAX_GROUPS`: 5 models x 10 minutes x 10 spans. Every
/// (minute, model) row of the view equals what was ingested, the per-model totals equal the
/// stored spans, and `SHOW ROLLUP VIEWS` reports no cardinality overflow drops. All of it holds
/// again after a restart without FLUSH, which replays the WAL.
#[test]
fn positive_control_exact_per_bucket_and_no_overflow() {
    const MODELS: u64 = 5;
    const MINUTES: u64 = 10;
    const PER_CELL: u64 = 10;
    let dir = TempDirGuard::new("tdb_tra279_positive_control");
    let base_ns = 1_760_000_040_000_000_000u64;
    let min_ns = 60_000_000_000u64;
    type Cells = BTreeMap<(i64, String), (u64, f64)>;
    let mut batches: Vec<Vec<Span>> = Vec::new();
    let mut expected: Cells = BTreeMap::new();
    for minute in 0..MINUTES {
        let bucket = base_ns + minute * min_ns;
        let mut batch = Vec::new();
        for m in 0..MODELS {
            let model = format!("model-{m}");
            for k in 0..PER_CELL {
                let idx = (minute * MODELS + m) * PER_CELL + k;
                // Quarter steps, so every sum is exact in f64 in any order.
                let cost = (idx % 7 + 1) as f64 * 0.25;
                batch.push(make_span(idx, None, &model, bucket + 1_000 + k * 1_000_000, cost));
                let cell = expected.entry((bucket as i64, model.clone())).or_insert((0, 0.0));
                cell.0 += 1;
                cell.1 += cost;
            }
        }
        batches.push(batch);
    }
    assert_eq!(expected.len() as u64, MODELS * MINUTES);

    let check = |db: &TrajectDb, label: &str| {
        let res = db.query_rollup_view("pc", "", None, None).expect("query pc");
        let col = |name: &str| {
            res.columns
                .iter()
                .position(|c| c == name)
                .unwrap_or_else(|| panic!("no {name} column"))
        };
        let (b, m) = (col("time_bucket_ns"), col("model"));
        let (c, s) = (col("count"), col("sum_cost_usd"));
        let mut got: Cells = BTreeMap::new();
        for r in &res.rows {
            let key = (r[b].as_i64().expect("bucket"), r[m].as_str().expect("model").to_string());
            let value = (r[c].as_u64().expect("count"), r[s].as_f64().expect("sum"));
            assert!(got.insert(key, value).is_none(), "{label}: one row per (minute, model)");
        }
        assert_eq!(got, expected, "{label}: per (minute, model)");

        let mut per_model: BTreeMap<String, (u64, f64)> = BTreeMap::new();
        for ((_, model), (n, sum)) in &got {
            let total = per_model.entry(model.clone()).or_insert((0, 0.0));
            total.0 += n;
            total.1 += sum;
        }
        let stored: BTreeMap<String, (u64, f64)> = db
            .query("SELECT model, count(), sum(cost_usd) FROM spans GROUP BY model")
            .expect("per-model totals of the stored spans")
            .rows
            .iter()
            .map(|r| {
                let model = r[0].as_str().expect("model").to_string();
                (model, (r[1].as_u64().expect("count"), r[2].as_f64().expect("sum")))
            })
            .collect();
        assert_eq!(per_model, stored, "{label}: per-model totals against the stored spans");

        let shown = db.query("SHOW ROLLUP VIEWS").expect("show rollup views");
        let name_col = shown.columns.iter().position(|c| c == "name").expect("name");
        let drops_col = shown
            .columns
            .iter()
            .position(|c| c == "cardinality_overflow_drops")
            .expect("cardinality_overflow_drops");
        let row = shown
            .rows
            .iter()
            .find(|r| r[name_col].as_str() == Some("pc"))
            .expect("pc is listed");
        assert_eq!(row[drops_col].as_i64(), Some(0), "{label}: cardinality_overflow_drops");
    };

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW pc BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create pc");
        for batch in batches {
            db.ingest_spans(batch).expect("ingest one minute");
        }
        check(&db, "before restart");
        // Dropped without FLUSH, as after kill -9.
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
    check(&db, "after restart");
}

/// In a full view, a span that would open a new group in a bucket older than every retained
/// bucket is dropped: it is not counted, evicts nothing and does not mark the view
/// incomplete, so reads of the retained buckets keep working (documented behaviour).
#[test]
fn late_key_older_than_every_retained_bucket_is_dropped_uncounted() {
    let dir = TempDirGuard::new("tdb_tra279_late_older");
    let base_ns = 1_760_000_040_000_000_000u64;
    let min_ns = 60_000_000_000u64;
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
    db.query("CREATE ROLLUP VIEW late_v BUCKET 60s GROUP BY model METRICS COUNT MAX_GROUPS 2")
        .expect("create late_v");
    db.ingest_spans(vec![
        make_span(1, None, "m1", base_ns + min_ns + 1_000, 1.0),
        make_span(2, None, "m2", base_ns + 2 * min_ns + 1_000, 1.0),
    ])
    .expect("fill 2 buckets");
    db.ingest_spans(vec![make_span(3, None, "m0", base_ns + 1_000, 1.0)])
        .expect("late key older than every bucket");
    let qr = db
        .query_rollup_view("late_v", "", None, None)
        .expect("reads stay complete after the dropped late key");
    let buckets: Vec<JsonValue> = qr.rows.iter().map(|r| r[0].clone()).collect();
    assert_eq!(
        buckets,
        [
            JsonValue::Int((base_ns + min_ns) as i64),
            JsonValue::Int((base_ns + 2 * min_ns) as i64),
        ],
        "both retained buckets stay and the late minute is not added"
    );
}

#[test]
fn late_key_on_oldest_bucket_does_not_poison_and_retained_window_reads() {
    let dir = TempDirGuard::new("tdb_tra279_blocker6");
    let base_ns = 1_760_000_040_000_000_000u64;
    let min_ns = 60_000_000_000u64;

    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        // MAX_GROUPS = 2 across 2 buckets (min 0 and min 1) -> view is full with >1 buckets.
        db.query("CREATE ROLLUP VIEW win_v BUCKET 60s GROUP BY model METRICS COUNT MAX_GROUPS 2")
            .expect("create win_v");
        db.ingest_spans(vec![
            make_span(1, None, "m0", base_ns + 1_000, 1.0),
            make_span(2, None, "m1", base_ns + min_ns + 1_000, 1.0),
        ])
        .expect("fill 2 buckets");

        // 1. Late new key arrives in the oldest bucket (min 0) while full with >1 buckets:
        //    must expire min 0 (`retained_from = min 1`) WITHOUT poisoning overflow drops!
        db.ingest_spans(vec![make_span(3, None, "m0-late", base_ns + 2_000, 1.0)])
            .expect("late key on oldest bucket");

        // Omitted-start read succeeds and returns retained window (min 1 only)!
        let qr_omitted = db
            .query_rollup_view("win_v", "", None, None)
            .expect("omitted-start must succeed without overflow poison");
        assert_eq!(qr_omitted.rows.len(), 1);
        assert_eq!(qr_omitted.rows[0][0], JsonValue::Int((base_ns + min_ns) as i64));

        // 2. Explicit pre-retention start_ns returns InvalidArgument naming `retained_from`!
        let err_pre = db
            .query_rollup_view("win_v", "", Some(base_ns), None)
            .expect_err("explicit pre-retention start_ns must return InvalidArgument");
        assert!(
            matches!(err_pre, trajectdb::error::DbError::InvalidArgument(_))
                && err_pre.to_string().contains("retained_from"),
            "expected InvalidArgument naming retained_from, got: {err_pre:?}"
        );

        // 3. End-only range before retained_from returns empty rows cleanly!
        let qr_end_only = db
            .query_rollup_view("win_v", "", None, Some(base_ns + 10_000))
            .expect("end-only before retained_from must return empty rows");
        assert!(qr_end_only.rows.is_empty());

        db.flush().expect("flush");
    }

    // 4. Reopen persists `retained_from` and stays unpoisoned!
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
        let qr = db
            .query_rollup_view("win_v", "", None, None)
            .expect("omitted-start after reopen must succeed");
        assert_eq!(qr.rows.len(), 1);
        assert_eq!(qr.rows[0][0], JsonValue::Int((base_ns + min_ns) as i64));
        assert!(db.query_rollup_view("win_v", "", Some(base_ns), None).is_err());
    }
}

/// Operators can see the eviction watermark without issuing a read: `view_stats` and the
/// rollup view listing report `retained_from`, which stays unset until the view evicts a
/// bucket and survives a reopen.
#[test]
fn retained_from_is_reported_by_view_stats_and_listing() {
    use trajectdb::streaming::incremental_mv::{
        IncrementalRollupEngine, RollupMetricSpec, RollupViewDef,
    };

    let base_ns = 1_760_000_040_000_000_000u64;
    let min_ns = 60_000_000_000u64;
    let fill = [
        make_span(1, None, "m0", base_ns + 1_000, 1.0),
        make_span(2, None, "m1", base_ns + min_ns + 1_000, 1.0),
    ];
    // A new key in the oldest bucket of a full two-bucket view evicts that bucket.
    let late = make_span(3, None, "m0-late", base_ns + 2_000, 1.0);

    // 1. The engine stats expose the watermark as a typed field.
    let engine = IncrementalRollupEngine::new();
    engine
        .create_view(RollupViewDef {
            name: "wm_v".into(),
            tenant_id: String::new(),
            time_bucket_ns: min_ns,
            group_by_fields: vec!["model".into()],
            where_filters: Vec::new(),
            metrics: vec![RollupMetricSpec::count()],
            max_groups_per_view: 2,
            created_ns: 1,
        })
        .expect("create wm_v");
    for sp in &fill {
        engine.ingest_span(sp).expect("ingest fill span");
    }
    assert_eq!(
        engine.view_stats("wm_v", "").expect("stats").retained_from,
        None,
        "no bucket evicted yet"
    );
    engine.ingest_span(&late).expect("ingest late key");
    let stats = engine.view_stats("wm_v", "").expect("stats after eviction");
    assert_eq!(stats.retained_from, Some(base_ns + min_ns));
    assert_eq!(stats.bucket_count, 1);

    // 2. The listing behind the REST and MCP rollup list reports the same watermark.
    let listed = |db: &TrajectDb| -> JsonValue {
        let views = db.list_rollup_views(None).expect("list rollup views");
        let view = views
            .iter()
            .find(|v| v.get("name").and_then(JsonValue::as_str) == Some("wm_v"))
            .expect("wm_v is listed");
        view.get("retained_from")
            .cloned()
            .expect("listing always carries retained_from")
    };
    let dir = TempDirGuard::new("tdb_tra279_retained_from");
    {
        let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("open db");
        db.query("CREATE ROLLUP VIEW wm_v BUCKET 60s GROUP BY model METRICS COUNT MAX_GROUPS 2")
            .expect("create wm_v");
        db.ingest_spans(fill.to_vec()).expect("fill 2 buckets");
        assert_eq!(listed(&db), JsonValue::Null, "unset before any eviction");
        db.ingest_spans(vec![late]).expect("late key on oldest bucket");
        assert_eq!(listed(&db), JsonValue::Int((base_ns + min_ns) as i64));
        db.flush().expect("flush");
    }
    let db = TrajectDb::open(DbConfig::new(&dir.0)).expect("reopen");
    assert_eq!(
        listed(&db),
        JsonValue::Int((base_ns + min_ns) as i64),
        "retained_from survives a reopen"
    );
}

/// `(COUNT, SUM(cost_usd))` over every row of rollup view `view` (global tenant).
fn stateless_rollup_totals(db: &TrajectDb, view: &str) -> (u64, f64) {
    let res = db
        .query_rollup_view(view, "", None, None)
        .expect("query rollup view");
    let col = |name: &str| res.columns.iter().position(|c| c == name).expect("column");
    let (c, s) = (col("count"), col("sum_cost_usd"));
    let count: u64 = res.rows.iter().filter_map(|r| r[c].as_u64()).sum();
    let sum: f64 = res.rows.iter().filter_map(|r| r[s].as_f64()).sum();
    (count, sum)
}

/// The rollup snapshot file of `db`. It lives under the storage root, which in stateless S3
/// mode is a per-process scratch directory, not the local cache directory.
fn rollup_snapshot_path(db: &TrajectDb) -> PathBuf {
    let report = db.doctor_report();
    let root = report
        .get("data_dir")
        .and_then(JsonValue::as_str)
        .expect("the doctor report names the storage root");
    PathBuf::from(root).join("streaming").join("incremental_mvs.timv")
}

/// Stateless S3 mode: a rollup view adds no catalog publish per ingest batch. The first batch
/// in a process publishes a rollup checkpoint, then one follows every 64 batches that update
/// a rollup view (or 30 seconds), so 200 single-span batches publish at most
/// ceil(200 / 64) + 1 bundles instead of 200.
#[test]
fn stateless_rollup_batches_publish_checkpoints_not_bundles() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::StatelessS3Config;

    #[derive(Default)]
    struct BundleCountingStore {
        inner: InMemoryObjectStore,
        bundle_puts: AtomicUsize,
    }
    impl ObjectStore for BundleCountingStore {
        fn put(&self, k: &str, d: &[u8]) -> trajectdb::Result<()> {
            if k.ends_with("catalog_bundle.json") {
                self.bundle_puts.fetch_add(1, Ordering::SeqCst);
            }
            self.inner.put(k, d)
        }
        fn put_if_none_match(&self, k: &str, d: &[u8]) -> trajectdb::Result<bool> {
            self.inner.put_if_none_match(k, d)
        }
        fn get(&self, k: &str) -> trajectdb::Result<Vec<u8>> {
            self.inner.get(k)
        }
        fn get_range(&self, k: &str, a: u64, b: u64) -> trajectdb::Result<Vec<u8>> {
            self.inner.get_range(k, a, b)
        }
        fn exists(&self, k: &str) -> trajectdb::Result<bool> {
            self.inner.exists(k)
        }
        fn delete(&self, k: &str) -> trajectdb::Result<()> {
            self.inner.delete(k)
        }
        fn list(&self, k: &str) -> trajectdb::Result<Vec<String>> {
            self.inner.list(k)
        }
    }

    const BATCHES: u64 = 200;
    let base_ns = 1_760_000_040_000_000_000u64;
    let dir = TempDirGuard::new("tdb_rollup_checkpoint_puts");
    let store = Arc::new(BundleCountingStore::default());
    let db = TrajectDb::open_stateless_s3(
        store.clone(),
        StatelessS3Config::new("rollup-puts", &dir.0),
        None,
    )
    .expect("open stateless");
    db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
        .expect("create per_min");
    let before = store.bundle_puts.load(Ordering::SeqCst);
    let timv = rollup_snapshot_path(&db);
    let mut timv_rewrites = 0u64;
    for i in 0..BATCHES {
        let timv_before = file_id(&timv).ok();
        db.ingest_spans(vec![make_span(i, None, "m1", base_ns + 1_000, 1.0)])
            .expect("ingest");
        if file_id(&timv).ok() != timv_before {
            timv_rewrites += 1;
        }
    }
    let published = (store.bundle_puts.load(Ordering::SeqCst) - before) as u64;
    assert!(published >= 1, "the first batch publishes the first rollup checkpoint");
    assert!(
        published <= BATCHES.div_ceil(64) + 1,
        "{BATCHES} batches published {published} catalog bundles"
    );
    // The local snapshot is saved only at checkpoints too.
    assert!(
        timv_rewrites <= BATCHES.div_ceil(64) + 1,
        "{BATCHES} batches replaced incremental_mvs.timv {timv_rewrites} times"
    );
    assert_eq!(stateless_rollup_totals(&db, "per_min"), (BATCHES, BATCHES as f64));
}

/// Stateless S3 mode: a pod replaced without FLUSH restores the last rollup checkpoint and
/// feeds the rollups every segment committed after it, so plain batches, LWW updates and
/// tombstones all count exactly. When a compaction of every segment has rewritten the
/// checkpoint's segments, which drops winning tombstones, the new pod rebuilds the views
/// from the stored spans instead. A further replacement finds nothing left to feed.
#[test]
fn stateless_replacement_without_flush_restores_exact_rollups() {
    use std::sync::Arc;
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::StatelessS3Config;

    let base_ns = 1_760_000_040_000_000_000u64;
    let versioned = |idx: u64, version: i64, cost: f64, deleted: bool| {
        let model = if idx.is_multiple_of(2) { "m1" } else { "m2" };
        let mut sp = make_span(idx, None, model, base_ns + 1_000, cost);
        sp.attributes
            .insert("_peerdb_version".into(), JsonValue::Int(version));
        sp.attributes
            .insert("_peerdb_is_deleted".into(), JsonValue::Bool(deleted));
        sp
    };
    for compact in [false, true] {
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let open = |dir: &TempDirGuard| {
            TrajectDb::open_stateless_s3(
                Arc::clone(&store),
                StatelessS3Config::new("rollup-replay", &dir.0).with_manifest_poll_ttl_ms(0),
                None,
            )
            .expect("open stateless")
        };
        let first = TempDirGuard::new("tdb_rollup_replace_first");
        {
            let db = open(&first);
            db.query(
                "CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)",
            )
            .expect("create per_min");
            // Only the first batch is in a published checkpoint.
            for batch in 0..10u64 {
                let spans = (0..5)
                    .map(|j| versioned(batch * 5 + j, 1, 1.0, false))
                    .collect();
                db.ingest_spans(spans).expect("plain batch");
            }
            db.ingest_spans_lww(vec![versioned(0, 2, 5.0, false)])
                .expect("update");
            db.ingest_spans_lww(vec![versioned(1, 2, 0.0, true)])
                .expect("tombstone");
            if compact {
                db.stateless_s3()
                    .expect("stateless engine")
                    .compact_and_gc()
                    .expect("compact every segment");
            }
            // 50 spans; span 0 now costs 5.0 and span 1 is deleted.
            assert_eq!(stateless_rollup_totals(&db, "per_min"), (49, 53.0));
            // Dropped without FLUSH, as when the pod is replaced.
        }
        for round in 0..2 {
            let dir = TempDirGuard::new("tdb_rollup_replace_next");
            let db = open(&dir);
            assert_eq!(
                stateless_rollup_totals(&db, "per_min"),
                (49, 53.0),
                "compact={compact} replacement={round}"
            );
        }
    }
}

/// Stateless S3 mode with a span materialized view next to a rollup view: an LWW batch saves
/// the rollup snapshot only at a rollup checkpoint, as a plain batch does. 200 single-span LWW
/// batches, 20 of them updates and 10 of them tombstones, replace `incremental_mvs.timv` at
/// most ceil(200 / 64) + 1 times, plus one per 30 seconds of run time. A pod that replaces
/// this one without FLUSH restores the last checkpoint, feeds the segments committed after it,
/// and its rollup totals equal the stored spans.
#[test]
fn stateless_lww_with_span_mv_saves_only_at_checkpoints() {
    use std::sync::Arc;
    use std::time::Instant;
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::StatelessS3Config;

    const NEW: u64 = 170;
    const UPDATES: u64 = 20;
    const TOMBSTONES: u64 = 10;
    const BATCHES: u64 = NEW + UPDATES + TOMBSTONES;
    let base_ns = 1_760_000_040_000_000_000u64;
    let cost = |idx: u64| (idx % 5 + 1) as f64;
    let versioned = |idx: u64, version: i64, cost: f64, deleted: bool| {
        let model = if idx.is_multiple_of(2) { "m1" } else { "m2" };
        let mut sp = make_span(idx, None, model, base_ns + 1_000, cost);
        sp.attributes
            .insert("_peerdb_version".into(), JsonValue::Int(version));
        sp.attributes
            .insert("_peerdb_is_deleted".into(), JsonValue::Bool(deleted));
        sp
    };
    // Spans 0..170 at version 1. Spans 0..20 then move to version 2 at cost 10.0, and spans
    // 20..30 are deleted at version 2.
    let batches: Vec<Span> = (0..NEW)
        .map(|i| versioned(i, 1, cost(i), false))
        .chain((0..UPDATES).map(|i| versioned(i, 2, 10.0, false)))
        .chain((UPDATES..UPDATES + TOMBSTONES).map(|i| versioned(i, 2, 0.0, true)))
        .collect();
    assert_eq!(batches.len() as u64, BATCHES);
    let expected = (
        NEW - TOMBSTONES,
        UPDATES as f64 * 10.0 + (UPDATES + TOMBSTONES..NEW).map(cost).sum::<f64>(),
    );

    let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
    let open = |dir: &TempDirGuard| {
        TrajectDb::open_stateless_s3(
            Arc::clone(&store),
            StatelessS3Config::new("lww-mv-checkpoints", &dir.0).with_manifest_poll_ttl_ms(0),
            None,
        )
        .expect("open stateless")
    };
    let check = |db: &TrajectDb, label: &str| {
        assert_eq!(stateless_rollup_totals(db, "per_min"), expected, "{label}: rollup");
        let stored = db
            .query("SELECT count(), sum(cost_usd) FROM spans")
            .expect("query stored spans");
        assert_eq!(
            (stored.rows[0][0].as_u64(), stored.rows[0][1].as_f64()),
            (Some(expected.0), Some(expected.1)),
            "{label}: stored spans"
        );
    };
    let first = TempDirGuard::new("tdb_lww_mv_checkpoints_first");
    {
        let db = open(&first);
        db.query(
            "CREATE MATERIALIZED VIEW usage_mv ENGINE = AggregatingMergeTree ORDER BY model \
             AS SELECT model, count() AS n, sum(cost_usd) AS cost FROM spans GROUP BY model",
        )
        .expect("create usage_mv");
        db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
            .expect("create per_min");
        let timv = rollup_snapshot_path(&db);
        let started = Instant::now();
        let mut timv_rewrites = 0u64;
        for sp in batches {
            let timv_before = file_id(&timv).ok();
            db.ingest_spans_lww(vec![sp]).expect("LWW batch");
            if file_id(&timv).ok() != timv_before {
                timv_rewrites += 1;
            }
        }
        let elapsed_secs = started.elapsed().as_secs();
        assert!(
            timv_rewrites <= BATCHES.div_ceil(64) + 1 + elapsed_secs / 30,
            "{BATCHES} LWW batches in {elapsed_secs} s replaced incremental_mvs.timv \
             {timv_rewrites} times"
        );
        check(&db, "writer");
        // Dropped without FLUSH, as when the pod is replaced.
    }
    let next = TempDirGuard::new("tdb_lww_mv_checkpoints_next");
    check(&open(&next), "replacement");
}

/// Stateless S3 rollup checkpoints: what each ingest batch uploads, and what a pod that
/// replaces another restores.
mod stateless_rollup_uploads {
    use super::*;
    use std::sync::{Arc, Mutex};
    use std::time::Instant;
    use trajectdb::storage::object_store::{InMemoryObjectStore, ObjectStore};
    use trajectdb::storage::stateless_ingest::{
        stateless_state_key, StatelessDurability, StatelessS3Config,
    };

    const BASE_NS: u64 = 1_760_000_040_000_000_000;

    /// An in-memory object store that records the key and size of every upload, and the body
    /// of every catalog bundle upload.
    #[derive(Default)]
    struct UploadRecordingStore {
        inner: InMemoryObjectStore,
        puts: Mutex<Vec<(String, usize)>>,
        bundles: Mutex<Vec<Vec<u8>>>,
    }

    impl UploadRecordingStore {
        fn record(&self, key: &str, bytes: &[u8]) {
            self.puts.lock().unwrap().push((key.to_string(), bytes.len()));
            if key.ends_with("catalog_bundle.json") {
                self.bundles.lock().unwrap().push(bytes.to_vec());
            }
        }

        /// Number of catalog bundle uploads so far.
        fn bundle_uploads(&self) -> usize {
            self.bundles.lock().unwrap().len()
        }

        /// The bodies of the catalog bundle uploads after the first `from`.
        fn bundles_since(&self, from: usize) -> Vec<Vec<u8>> {
            self.bundles.lock().unwrap()[from..].to_vec()
        }

        /// Number of uploads so far.
        fn uploads(&self) -> usize {
            self.puts.lock().unwrap().len()
        }

        /// The uploads after the first `from`.
        fn uploads_since(&self, from: usize) -> Vec<(String, usize)> {
            self.puts.lock().unwrap()[from..].to_vec()
        }
    }

    impl ObjectStore for UploadRecordingStore {
        fn uri_root(&self) -> trajectdb::Result<Option<String>> {
            self.inner.uri_root()
        }
        fn put(&self, k: &str, d: &[u8]) -> trajectdb::Result<()> {
            self.record(k, d);
            self.inner.put(k, d)
        }
        fn put_if_none_match(&self, k: &str, d: &[u8]) -> trajectdb::Result<bool> {
            self.record(k, d);
            self.inner.put_if_none_match(k, d)
        }
        fn get(&self, k: &str) -> trajectdb::Result<Vec<u8>> {
            self.inner.get(k)
        }
        fn head_size(&self, k: &str) -> trajectdb::Result<Option<u64>> {
            self.inner.head_size(k)
        }
        fn last_modified_secs(&self, k: &str) -> trajectdb::Result<Option<u64>> {
            self.inner.last_modified_secs(k)
        }
        fn get_range(&self, k: &str, a: u64, b: u64) -> trajectdb::Result<Vec<u8>> {
            self.inner.get_range(k, a, b)
        }
        fn exists(&self, k: &str) -> trajectdb::Result<bool> {
            self.inner.exists(k)
        }
        fn delete(&self, k: &str) -> trajectdb::Result<()> {
            self.inner.delete(k)
        }
        fn list(&self, k: &str) -> trajectdb::Result<Vec<String>> {
            self.inner.list(k)
        }
    }

    fn open(
        store: Arc<dyn ObjectStore>,
        prefix: &str,
        dir: &TempDirGuard,
        durability: StatelessDurability,
    ) -> TrajectDb {
        TrajectDb::open_stateless_s3(
            store,
            StatelessS3Config::new(prefix, &dir.0)
                .with_manifest_poll_ttl_ms(0)
                .with_durability(durability),
            None,
        )
        .expect("open stateless")
    }

    /// Upload cost of a large rollup view in stateless S3 mode. A view holds 100,000 groups,
    /// and its 100,000 per-span records move to a record run at the first checkpoint. Then
    /// 1,000 single-span batches arrive. Only rollup checkpoints upload catalog state: one
    /// after every 64 batches, plus at most one per 30 seconds of run time (the time-based
    /// cadence). Every other batch uploads no catalog state, only its span segment objects
    /// and manifest entry. The record run is uploaded once, as a content-addressed blob that
    /// each bundle lists by hash, so the bundle a checkpoint uploads does not grow over the
    /// batches. A pod that replaces this one without FLUSH restores the run, feeds the
    /// batches committed after the last checkpoint and is exact, and its own publishes do
    /// not upload the run again.
    #[test]
    fn a_100k_group_view_uploads_rollup_state_only_at_checkpoints() {
        const PREFIX: &str = "rollup-upload-cost";
        const GROUPS: u64 = 100_000;
        const POSTS: u64 = 1_000;
        let state_prefix = stateless_state_key(PREFIX, "catalog_bundle.json")
            .expect("state key")
            .trim_end_matches("catalog_bundle.json")
            .to_string();
        let bundle_key = format!("{state_prefix}catalog_bundle.json");
        let runs_prefix = "streaming/incremental_mvs.runs/";
        let expected = (GROUPS + POSTS, (GROUPS + POSTS) as f64);
        let store = Arc::new(UploadRecordingStore::default());
        // `(bundle path, blob key)` of each file the published bundle lists by hash.
        let mut blobs: Vec<(String, String)> = Vec::new();
        let uploaded_once = |blobs: &[(String, String)]| {
            let uploads = store.uploads_since(0);
            for (rel, blob_key) in blobs {
                let puts = uploads.iter().filter(|(k, _)| k == blob_key).count();
                assert_eq!(puts, 1, "{rel} was uploaded {puts} times");
            }
        };
        // Span `idx` of user `u<user>`. The group key is `user_id`, which segment zone maps do
        // not list, so 100,000 groups do not grow the manifest.
        let user_span = |idx: u64, user: u64, start_ns: u64| {
            let mut sp = make_span(idx, None, "m1", start_ns, 1.0);
            sp.user_id = format!("u{user}");
            sp
        };
        let first = TempDirGuard::new("tdb_rollup_upload_cost_first");
        {
            let db = open(store.clone(), PREFIX, &first, StatelessDurability::Sync);
            db.query(
                "CREATE ROLLUP VIEW per_user BUCKET 60s GROUP BY user_id \
                 METRICS COUNT, SUM(cost_usd) MAX_GROUPS 200000",
            )
            .expect("create per_user");
            let seed: Vec<Span> = (0..GROUPS)
                .map(|i| user_span(i, i, BASE_NS + 1_000))
                .collect();
            db.ingest_spans(seed).expect("seed 100,000 groups");

            let started = Instant::now();
            let mut checkpoint_bundles: Vec<usize> = Vec::new();
            // Local saves count too: each replacement of the rollup snapshot file.
            let timv = rollup_snapshot_path(&db);
            let mut timv_rewrites = 0usize;
            for i in 0..POSTS {
                let before = store.uploads();
                let timv_before = file_id(&timv).ok();
                db.ingest_spans(vec![user_span(GROUPS + i, (i * 97) % GROUPS, BASE_NS + 2_000)])
                    .expect("single-span batch");
                if file_id(&timv).ok() != timv_before {
                    timv_rewrites += 1;
                }
                let puts = store.uploads_since(before);
                if let Some((_, len)) = puts.iter().find(|(k, _)| *k == bundle_key) {
                    checkpoint_bundles.push(*len);
                } else {
                    let state: Vec<&(String, usize)> = puts
                        .iter()
                        .filter(|(k, _)| k.starts_with(&state_prefix))
                        .collect();
                    assert!(
                        state.is_empty(),
                        "batch {i} uploaded catalog state outside a checkpoint: {state:?}"
                    );
                }
            }
            let elapsed_secs = started.elapsed().as_secs();
            let checkpoints = checkpoint_bundles.len() as u64;
            assert!(
                checkpoints >= POSTS / 64,
                "{POSTS} batches took only {checkpoints} rollup checkpoints"
            );
            assert!(
                checkpoints <= POSTS.div_ceil(64) + 1 + elapsed_secs / 30,
                "{POSTS} batches in {elapsed_secs} s took {checkpoints} rollup checkpoints"
            );
            assert!(
                timv_rewrites <= checkpoint_bundles.len(),
                "{POSTS} batches replaced incremental_mvs.timv {timv_rewrites} times, \
                 with {checkpoints} rollup checkpoints"
            );
            let first_bundle = checkpoint_bundles[0];
            let largest = checkpoint_bundles.iter().copied().max().unwrap_or(0);
            assert!(
                largest <= first_bundle + (1 << 20),
                "the checkpoint bundle grew from {first_bundle} to {largest} bytes over {POSTS} batches"
            );

            // The published bundle lists the record run by hash, and its blob was uploaded
            // once, at the first checkpoint.
            let published = store.get(&bundle_key).expect("published bundle");
            let bundle =
                trajectdb::codec::json::parse(std::str::from_utf8(&published).expect("utf-8"))
                    .expect("bundle json");
            let files = bundle
                .get("files")
                .and_then(JsonValue::as_object)
                .expect("files map");
            let runs: Vec<(&String, &JsonValue)> = files
                .iter()
                .filter(|(rel, _)| rel.starts_with(runs_prefix) && rel.ends_with(".rrun"))
                .collect();
            assert!(
                !runs.is_empty(),
                "the bundle lists no record run: {:?}",
                files.keys().collect::<Vec<_>>()
            );
            for (rel, entry) in &runs {
                let hash = entry
                    .get("blake3")
                    .and_then(JsonValue::as_str)
                    .unwrap_or_else(|| panic!("{rel} is carried inline instead of by hash"));
                blobs.push((rel.to_string(), format!("{state_prefix}state_blobs/{hash}")));
            }
            uploaded_once(&blobs[..]);
            assert_eq!(stateless_rollup_totals(&db, "per_user"), expected);
            // Dropped without FLUSH, as when the pod is replaced.
        }
        let second = TempDirGuard::new("tdb_rollup_upload_cost_second");
        let db = open(store.clone(), PREFIX, &second, StatelessDurability::Sync);
        assert_eq!(stateless_rollup_totals(&db, "per_user"), expected);
        // The seed spans' records are only in the restored run: a resend changes nothing.
        db.ingest_spans(vec![user_span(0, 0, BASE_NS + 1_000)])
            .expect("resend");
        assert_eq!(stateless_rollup_totals(&db, "per_user"), expected);
        // The replacement pod publishes the restored run without uploading it again.
        db.flush().expect("flush");
        uploaded_once(&blobs[..]);
    }

    /// The hash that catalog bundle `bundle` lists for the rollup snapshot, which it must list
    /// as a content-addressed blob entry with a size, not carry inline.
    fn listed_rollup_snapshot_hash(bundle: &[u8]) -> String {
        let parsed = trajectdb::codec::json::parse(std::str::from_utf8(bundle).expect("utf-8"))
            .expect("bundle json");
        let entry = parsed
            .get("files")
            .and_then(|files| files.get("streaming/incremental_mvs.timv"))
            .cloned()
            .expect("the bundle lists the rollup snapshot");
        assert!(entry.as_str().is_none(), "the rollup snapshot is carried inline");
        assert!(
            entry
                .get("size")
                .and_then(JsonValue::as_i64)
                .is_some_and(|size| size > 0),
            "the rollup snapshot entry has no size"
        );
        entry
            .get("blake3")
            .and_then(JsonValue::as_str)
            .expect("the rollup snapshot entry has no hash")
            .to_string()
    }

    /// A span materialized view beside a 100,000-group rollup view. Every ingest batch then
    /// publishes the catalog bundle for the span view. The bundle lists the rollup snapshot by
    /// hash, as a content-addressed blob, so a batch between rollup checkpoints uploads a
    /// small bundle and no snapshot bytes: each snapshot a checkpoint saves is uploaded once,
    /// and the snapshots listed number at most one per checkpoint plus the one before the
    /// batches. A pod that replaces this one without FLUSH is exact for both views. A pod
    /// opened from a published bundle lists the restored snapshot by the same hash and
    /// uploads no blob for its first batches, and it takes that hash from the restore, not
    /// from hashing the file: a change to the file's bytes that keeps its size and
    /// modification time does not change what it lists.
    #[test]
    fn a_span_mv_lists_the_rollup_snapshot_by_hash_between_checkpoints() {
        const PREFIX: &str = "span-mv-timv-blob";
        const GROUPS: u64 = 100_000;
        const POSTS: u64 = 1_000;
        const LATER: u64 = 10;
        let state_prefix = stateless_state_key(PREFIX, "catalog_bundle.json")
            .expect("state key")
            .trim_end_matches("catalog_bundle.json")
            .to_string();
        let bundle_key = format!("{state_prefix}catalog_bundle.json");
        let blob_prefix = format!("{state_prefix}state_blobs/");
        let expected = (GROUPS + POSTS, (GROUPS + POSTS) as f64);
        let store = Arc::new(UploadRecordingStore::default());
        let user_span = |idx: u64, user: u64, start_ns: u64| {
            let mut sp = make_span(idx, None, "m1", start_ns, 1.0);
            sp.user_id = format!("u{user}");
            sp
        };
        let first = TempDirGuard::new("tdb_span_mv_timv_first");
        {
            let db = open(store.clone(), PREFIX, &first, StatelessDurability::Sync);
            db.query(
                "CREATE ROLLUP VIEW per_user BUCKET 60s GROUP BY user_id \
                 METRICS COUNT, SUM(cost_usd) MAX_GROUPS 200000",
            )
            .expect("create per_user");
            // One group, created before the seed so that it counts every span.
            db.query(
                "CREATE MATERIALIZED VIEW per_model ENGINE = AggregatingMergeTree ORDER BY model \
                 AS SELECT model, count() AS n FROM spans GROUP BY model",
            )
            .expect("create per_model");
            let seed: Vec<Span> = (0..GROUPS)
                .map(|i| user_span(i, i, BASE_NS + 1_000))
                .collect();
            db.ingest_spans(seed).expect("seed 100,000 groups");

            let started = Instant::now();
            // Distinct snapshot hashes the bundles of the batches list, in order.
            let mut listed: Vec<String> = Vec::new();
            for i in 0..POSTS {
                let before = store.uploads();
                let bundles_before = store.bundle_uploads();
                db.ingest_spans(vec![user_span(GROUPS + i, (i * 97) % GROUPS, BASE_NS + 2_000)])
                    .expect("single-span batch");
                let bundle_puts: Vec<usize> = store
                    .uploads_since(before)
                    .into_iter()
                    .filter(|(k, _)| *k == bundle_key)
                    .map(|(_, len)| len)
                    .collect();
                assert!(!bundle_puts.is_empty(), "batch {i} published no catalog bundle");
                for len in bundle_puts {
                    assert!(
                        len < 1 << 20,
                        "batch {i} published a {len}-byte catalog bundle"
                    );
                }
                for body in store.bundles_since(bundles_before) {
                    let hash = listed_rollup_snapshot_hash(&body);
                    if !listed.contains(&hash) {
                        listed.push(hash);
                    }
                }
            }
            let elapsed_secs = started.elapsed().as_secs();
            let uploads = store.uploads_since(0);
            for hash in &listed {
                let key = format!("{blob_prefix}{hash}");
                let puts = uploads.iter().filter(|(k, _)| *k == key).count();
                assert_eq!(puts, 1, "rollup snapshot {hash} was uploaded {puts} times");
            }
            assert!(
                listed.len() as u64 <= POSTS.div_ceil(64) + 2 + elapsed_secs / 30,
                "{POSTS} batches in {elapsed_secs} s listed {} rollup snapshots",
                listed.len()
            );
            let published = store.get(&bundle_key).expect("published bundle");
            listed_rollup_snapshot_hash(&published);
            assert_eq!(stateless_rollup_totals(&db, "per_user"), expected);
            // Dropped without FLUSH, as when the pod is replaced.
        }
        let per_model = |db: &TrajectDb| {
            let rows = db.query("SELECT * FROM per_model").expect("read per_model").rows;
            assert_eq!(rows.len(), 1, "{rows:?}");
            assert_eq!(rows[0][0].as_str(), Some("m1"));
            rows[0][1].as_i64()
        };
        let second = TempDirGuard::new("tdb_span_mv_timv_second");
        {
            let db = open(store.clone(), PREFIX, &second, StatelessDurability::Sync);
            assert_eq!(stateless_rollup_totals(&db, "per_user"), expected);
            assert_eq!(per_model(&db), Some((GROUPS + POSTS) as i64));
            // A published checkpoint that lists every segment, so the next pod feeds none.
            db.flush().expect("flush");
        }

        let third = TempDirGuard::new("tdb_span_mv_timv_third");
        let db = open(store.clone(), PREFIX, &third, StatelessDurability::Sync);
        assert_eq!(stateless_rollup_totals(&db, "per_user"), expected);
        let restored = listed_rollup_snapshot_hash(&store.get(&bundle_key).expect("bundle"));
        // Proof that the publishes below use the hash the restore seeded and never hash the
        // file: its bytes are changed in place, with its size and modification time kept. The
        // rollup engine read the file at open and does not read it again, and no batch below
        // saves it. With the seed, each publish lists the restored hash without reading the
        // file. Without it, a publish would hash the changed bytes, list another hash and
        // upload them, and the checks below would fail.
        {
            use std::io::Write as _;
            let timv = rollup_snapshot_path(&db);
            let mtime = std::fs::metadata(&timv)
                .and_then(|m| m.modified())
                .expect("rollup snapshot modification time");
            let mut bytes = std::fs::read(&timv).expect("read the rollup snapshot");
            let last = bytes.len() - 1;
            bytes[last] ^= 0xff;
            let mut f = std::fs::OpenOptions::new()
                .write(true)
                .open(&timv)
                .expect("open the rollup snapshot");
            f.write_all(&bytes).expect("change the rollup snapshot in place");
            f.set_modified(mtime).expect("keep the modification time");
        }
        let before = store.uploads();
        let bundles_before = store.bundle_uploads();
        for i in 0..LATER {
            db.ingest_spans(vec![user_span(GROUPS + POSTS + i, i, BASE_NS + 3_000)])
                .expect("batch after restore");
        }
        let puts = store.uploads_since(before);
        let blob_puts: Vec<&(String, usize)> =
            puts.iter().filter(|(k, _)| k.starts_with(&blob_prefix)).collect();
        assert!(
            blob_puts.is_empty(),
            "batches after a restore uploaded catalog blobs: {blob_puts:?}"
        );
        let bundles = store.bundles_since(bundles_before);
        assert!(
            bundles.len() as u64 >= LATER,
            "{LATER} span batches published {} catalog bundles",
            bundles.len()
        );
        for body in &bundles {
            assert!(body.len() < 1 << 20, "a {}-byte catalog bundle", body.len());
            assert_eq!(
                listed_rollup_snapshot_hash(body),
                restored,
                "a batch after the restore changed the listed rollup snapshot"
            );
        }
        assert_eq!(
            stateless_rollup_totals(&db, "per_user"),
            (expected.0 + LATER, expected.1 + LATER as f64)
        );
    }

    /// The rollup snapshot holds every rollup view's definition. When the object that holds
    /// it is missing, a pod that restores the bundle refuses to open with an error that names
    /// the entry, instead of opening with no rollup views and publishing that state, and the
    /// published bundle is left as it was. Once the object is back, a pod opens and its rollup
    /// totals equal the stored spans.
    #[test]
    fn missing_rollup_snapshot_blob_refuses_open_and_keeps_published_views() {
        const PREFIX: &str = "missing-timv-blob";
        const SPANS: u64 = 20;
        let state_prefix = stateless_state_key(PREFIX, "catalog_bundle.json")
            .expect("state key")
            .trim_end_matches("catalog_bundle.json")
            .to_string();
        let bundle_key = format!("{state_prefix}catalog_bundle.json");
        let store = Arc::new(InMemoryObjectStore::new());
        let first = TempDirGuard::new("tdb_missing_timv_first");
        {
            let db = open(store.clone(), PREFIX, &first, StatelessDurability::Sync);
            db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
                .expect("create per_min");
            for i in 0..SPANS {
                let model = if i.is_multiple_of(2) { "m1" } else { "m2" };
                db.ingest_spans(vec![make_span(i, None, model, BASE_NS + 1_000, (i + 1) as f64)])
                    .expect("ingest");
            }
            db.flush().expect("flush");
        }
        let bundle = store.get(&bundle_key).expect("published bundle");
        let blob_key = format!(
            "{state_prefix}state_blobs/{}",
            listed_rollup_snapshot_hash(&bundle)
        );
        let blob = store.get(&blob_key).expect("the rollup snapshot object");
        store.delete(&blob_key).expect("delete the rollup snapshot object");

        let refused = TempDirGuard::new("tdb_missing_timv_refused");
        match TrajectDb::open_stateless_s3(
            store.clone(),
            StatelessS3Config::new(PREFIX, &refused.0).with_manifest_poll_ttl_ms(0),
            None,
        ) {
            Ok(_) => panic!("a pod opened without the rollup snapshot object"),
            Err(e) => assert!(e.to_string().contains("incremental_mvs.timv"), "{e}"),
        }
        assert_eq!(
            store.get(&bundle_key).expect("published bundle"),
            bundle,
            "a refused open changed the published bundle"
        );

        store.put(&blob_key, &blob).expect("put the rollup snapshot object back");
        let next = TempDirGuard::new("tdb_missing_timv_next");
        let db = open(store.clone(), PREFIX, &next, StatelessDurability::Sync);
        let base = db
            .query("SELECT count(), sum(cost_usd) FROM spans")
            .expect("query stored spans");
        let stored = (
            base.rows[0][0].as_u64().expect("stored count"),
            base.rows[0][1].as_f64().expect("stored sum"),
        );
        assert_eq!(stored, (SPANS, (1..=SPANS).sum::<u64>() as f64));
        assert_eq!(stateless_rollup_totals(&db, "per_min"), stored);
    }

    /// With `async` durability a plain batch is acknowledged before its segment is written. A
    /// rollup checkpoint writes buffered spans before it lists the segments, and between
    /// checkpoints a plain batch that only updates rollup views publishes no rollup state.
    /// So after a drop without FLUSH, the replacement pod's rollup totals never count a span
    /// that the object store lacks. Buffered spans may reach the object store later or never,
    /// so only that bound is checked.
    #[test]
    fn async_plain_batches_never_publish_rollups_ahead_of_stored_spans() {
        const PREFIX: &str = "async-plain-rollup";
        let store: Arc<dyn ObjectStore> = Arc::new(InMemoryObjectStore::new());
        let first = TempDirGuard::new("tdb_async_plain_rollup_first");
        {
            let db = open(Arc::clone(&store), PREFIX, &first, StatelessDurability::Async);
            db.query("CREATE ROLLUP VIEW per_min BUCKET 60s GROUP BY model METRICS COUNT, SUM(cost_usd)")
                .expect("create per_min");
            for i in 0..6u64 {
                db.ingest_spans(vec![make_span(i, None, "m1", BASE_NS + 1_000, (i + 1) as f64)])
                    .expect("ingest");
            }
            assert_eq!(stateless_rollup_totals(&db, "per_min"), (6, 21.0));
            // Dropped without FLUSH, as when the pod is replaced.
        }
        let second = TempDirGuard::new("tdb_async_plain_rollup_next");
        let db = open(store, PREFIX, &second, StatelessDurability::Async);
        let (count, sum) = stateless_rollup_totals(&db, "per_min");
        let base = db
            .query("SELECT count(), sum(cost_usd) FROM spans WHERE model = 'm1'")
            .expect("query base spans");
        let stored_count = base.rows[0][0].as_i64().expect("stored count") as u64;
        let stored_sum = base.rows[0][1].as_f64().expect("stored sum");
        assert!(count >= 1, "the first checkpoint holds the first span");
        assert!(
            count <= stored_count && sum <= stored_sum,
            "rollup ({count}, {sum}) counts spans the object store lacks ({stored_count}, {stored_sum})"
        );
    }
}
