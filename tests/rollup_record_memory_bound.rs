//! Heap bound of a rollup view's per-span LWW records, in its own process because it counts
//! every allocation through a custom global allocator.
//!
//! A view keeps one record per span it has counted. Each save moves the in-memory records to
//! sorted on-disk runs once a view holds `ROLLUP_RECORD_SPILL_THRESHOLD` of them, and only each
//! run's Bloom filter (10 bits per record) and block index (the first and last key of every
//! 256 records) stay in memory. The test feeds 2,097,152 distinct spans into a COUNT/SUM view
//! (set `TRAJECTDB_ROLLUP_RECORD_STRESS=1` for 10,027,008), saving early whenever the engine
//! asks to, as the database does. Peak heap growth must stay under a fixed allowance for the
//! in-memory records, one batch and one save, plus 8 bytes per tracked span. Keeping every
//! record in memory takes more than 100 bytes per span, so it fails the bound.
use std::alloc::{GlobalAlloc, Layout, System};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

use trajectdb::codec::json::JsonValue;
use trajectdb::model::ids::{SpanId, TraceId};
use trajectdb::model::span::Span;
use trajectdb::streaming::incremental_mv::{
    IncrementalRollupEngine, ROLLUP_RECORD_SPILL_THRESHOLD, RollupMetricSpec, RollupViewDef,
};

/// The counters are shared, so the tests of this file take turns.
static MEASURE: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Count;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
#[global_allocator]
static ALLOC: Count = Count;
unsafe impl GlobalAlloc for Count {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = unsafe { System.alloc(layout) };
        if !ptr.is_null() {
            let n = LIVE.fetch_add(layout.size(), Ordering::Relaxed) + layout.size();
            PEAK.fetch_max(n, Ordering::Relaxed);
        }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Ordering::Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}

const SEC: u64 = 1_000_000_000;
const BASE_NS: u64 = 1_760_000_040_000_000_000;
const BATCH: u64 = 4_096;
const MODELS: u64 = 4;
const BUCKETS: u64 = 8;

struct TempDirGuard(PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Span `i`, version 1, in one of `MODELS` x `BUCKETS` groups (1-second buckets).
fn span(i: u64) -> Span {
    let mut attributes = BTreeMap::new();
    attributes.insert("_version".into(), JsonValue::Int(1));
    let mut trace = [0u8; 16];
    trace[0] = 7;
    let start_ns = BASE_NS + ((i / MODELS) % BUCKETS) * SEC;
    Span {
        trace_id: TraceId(trace),
        span_id: SpanId((i + 1).to_le_bytes()),
        model: format!("m{}", i % MODELS),
        start_ns,
        end_ns: start_ns + 1,
        cost_usd: 1.0,
        attributes,
        ..Default::default()
    }
}

#[test]
fn per_span_records_past_the_in_memory_threshold_add_only_bytes_per_span_to_the_heap() {
    let _one = MEASURE.lock().unwrap_or_else(|e| e.into_inner());
    let stress = std::env::var_os("TRAJECTDB_ROLLUP_RECORD_STRESS").is_some();
    let n: u64 = if stress { 2_448 * BATCH } else { 512 * BATCH };
    let dir = TempDirGuard(std::env::temp_dir().join(format!(
        "tdb_rollup_record_memory_{}",
        SpanId::new_random().to_hex()
    )));
    std::fs::create_dir_all(&dir.0).unwrap();
    let snapshot = dir.0.join("incremental_mvs.timv");
    let eng = IncrementalRollupEngine::new();
    eng.create_view(RollupViewDef {
        name: "v".into(),
        tenant_id: String::new(),
        time_bucket_ns: SEC,
        group_by_fields: vec!["model".into()],
        where_filters: Vec::new(),
        metrics: vec![RollupMetricSpec::count(), RollupMetricSpec::sum("cost_usd")],
        max_groups_per_view: 100_000,
        created_ns: 1,
    })
    .unwrap();

    let base = LIVE.load(Ordering::Relaxed);
    PEAK.store(base, Ordering::Relaxed);
    let mut saves = 0u32;
    let mut start = 0u64;
    while start < n {
        let batch: Vec<Span> = (start..start + BATCH).map(span).collect();
        eng.ingest_batch(&batch).unwrap();
        drop(batch);
        // As the database does: a view that gains another threshold of records saves early.
        if eng.record_spill_wanted() {
            eng.save_snapshot(&snapshot, None).unwrap();
            saves += 1;
        }
        start += BATCH;
    }
    eng.save_snapshot(&snapshot, None).unwrap();
    let peak_growth = PEAK.load(Ordering::Relaxed).saturating_sub(base);
    let retained_growth = LIVE.load(Ordering::Relaxed).saturating_sub(base);

    let res = eng.query_rollup("v", "", None, &[]).unwrap();
    let count: u64 = res.rows.iter().filter_map(|r| r.count("count")).sum();
    let sum: f64 = res.rows.iter().filter_map(|r| r.sum("sum_cost_usd")).sum();
    assert_eq!(count, n, "every span is counted once");
    assert!((sum - n as f64).abs() < 0.5, "sum {sum} for {n} spans of cost 1");
    assert!(saves >= 2, "the view asked for early saves ({saves})");

    let spans = usize::try_from(n).unwrap();
    // The in-memory records up to the threshold (generously 512 bytes each, hash table
    // included), plus 64 MiB for one batch, one save and its snapshot payload.
    let fixed = ROLLUP_RECORD_SPILL_THRESHOLD * 512 + (64 << 20);
    let per_span = 8;
    let bound = fixed + per_span * spans;
    assert!(
        peak_growth <= bound,
        "peak heap grew by {peak_growth} bytes for {n} tracked spans; the bound is {bound}"
    );
    // After the last save no batch or save is in flight: what stays is at most the in-memory
    // records, the aggregates, and each run's Bloom filter and block index (about 2 bytes per
    // record).
    let retained_bound = ROLLUP_RECORD_SPILL_THRESHOLD * 512 + (16 << 20) + 4 * spans;
    assert!(
        retained_growth <= retained_bound,
        "the heap kept {retained_growth} more bytes after the last save for {n} tracked spans; the bound is {retained_bound}"
    );
}

/// A `COUNT(DISTINCT)` over one group spills its set in runs of about the memory limit each. The
/// merge of those runs must hold only a small part of every run at a time, both when one merge
/// reads all of them and when they are first merged into fewer runs, and `peak_ram_bytes` must not
/// claim much less than the heap really took.
#[test]
fn spilled_distinct_set_merges_within_the_memory_limit() {
    use trajectdb::query::spill::{AggInput, ExternalSpillGroupBy};
    const LIMIT: usize = 1024 * 1024;
    let _one = MEASURE.lock().unwrap_or_else(|e| e.into_inner());
    // A merge reads at most 42 runs at once under this limit.
    for (values, runs) in [(1_000_000i64, 30..=42), (1_500_000, 50..=70)] {
        let dir = TempDirGuard(std::env::temp_dir().join(format!(
            "trajectdb_distinct_merge_{}_{values}",
            std::process::id()
        )));
        let mut gb = ExternalSpillGroupBy::new(&dir.0, LIMIT);
        for i in 0..values {
            gb.push(vec![JsonValue::Int(1)], vec![AggInput::CountDistinct(JsonValue::Int(i))])
                .unwrap();
        }
        let spilled = gb.stats().spilled_runs;
        assert!(runs.contains(&spilled), "{spilled} runs of {values} values");
        let before = LIVE.load(Ordering::Relaxed);
        PEAK.store(before, Ordering::Relaxed);
        let (groups, stats) = gb.finish().unwrap();
        let heap = PEAK.load(Ordering::Relaxed) - before;
        println!("{values} values, {spilled} runs: heap {heap}, reported {}", stats.peak_ram_bytes);
        assert_eq!(groups[0].1, [JsonValue::Int(values)]);
        assert!(heap <= 6 * LIMIT, "{values} values took {heap} bytes");
        assert!(heap <= 3 * stats.peak_ram_bytes, "{heap} bytes, reported {}", stats.peak_ram_bytes);
    }
}
