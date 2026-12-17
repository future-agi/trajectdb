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
fn tra279_rolling_retention_evicts_old_buckets_and_overflow_rejects_reads() {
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
fn tra279_checkpoint_cadence_unrelated_tenant_and_crash_wal_replay() {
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
fn tra279_failed_rollup_save_on_auto_flush_keeps_wal_for_replay() {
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
fn tra279_failed_rollup_save_on_background_auto_flush_keeps_wal_for_replay() {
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

/// In a full view, a span that would open a new group in a bucket older than every retained
/// bucket is dropped: it is not counted, evicts nothing and does not mark the view
/// incomplete, so reads of the retained buckets keep working (documented behaviour).
#[test]
fn tra279_late_key_older_than_every_retained_bucket_is_dropped_uncounted() {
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
fn tra279_late_key_on_oldest_bucket_does_not_poison_and_retained_window_reads() {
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
fn tra279_retained_from_is_reported_by_view_stats_and_listing() {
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
