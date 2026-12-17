//! Measure only newly installed seen files, not the base WAL or aggregate checkpoint.
use std::{collections::HashSet, fs};
use trajectdb::{
    codec::json::JsonValue,
    model::{
        ids::{SpanId, TraceId},
        span::Span,
    },
    storage::materialized_views::{
        MaterializedViewCatalog as Catalog, MaterializedViewDef, MvAggregateFunc, MvAggregateSpec,
        MvGroupKey, MvSourceTable, DEFAULT_MV_CHECKPOINT_EVERY,
    },
};

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn batch_of(start: usize, size: usize, ver: i64, deleted: bool) -> Vec<Span> {
    (start..start + size)
        .map(|i| Span {
            trace_id: TraceId([1; 16]),
            span_id: SpanId(((i + 1) as u64).to_be_bytes()),
            model: "model".into(),
            attributes: [
                ("_version".into(), JsonValue::Int(ver)),
                ("is_deleted".into(), JsonValue::Bool(deleted)),
            ]
            .into(),
            ..Default::default()
        })
        .collect()
}

fn measure(n: usize) -> Result<(u64, u64, u64)> {
    measure_with(n, 1000, DEFAULT_MV_CHECKPOINT_EVERY, 128_000, 1_936_000)
}

/// Ingest `n` spans in `size`-span batches into a catalog that checkpoints every `every`
/// matching batches. Returns the total bytes of new seen files, and the bytes written by
/// the first checkpoints at or after spans `early_at` and `late_at`.
fn measure_with(
    n: usize,
    size: usize,
    every: usize,
    early_at: usize,
    late_at: usize,
) -> Result<(u64, u64, u64)> {
    let path = std::env::temp_dir().join(format!("tra278_{}", SpanId::new_random().to_hex()));
    let cat = Catalog::open(&path)?.with_checkpoint_every(every);
    cat.create_mv(
        MaterializedViewDef::new(
            "m",
            MvSourceTable::Spans,
            None,
            vec![MvGroupKey::Column("model".into())],
            None,
            vec![MvAggregateSpec::new("c", MvAggregateFunc::Count, "*")],
        ),
        false,
    )?;
    let mut seen = HashSet::new();
    let (mut total, mut early, mut late) = (0, 0, 0);
    for i in (0..n).step_by(size) {
        assert_eq!(cat.on_spans_ingested(&batch_of(i, size, 1, false))?, size);
        let mut written = 0;
        for file in fs::read_dir(path.join("mv_states"))? {
            let f = file?;
            if f.file_name().to_string_lossy().contains(".seen.") && seen.insert(f.file_name()) {
                written += f.metadata()?.len();
            }
        }
        if written > 0 {
            if i + size >= early_at && early == 0 {
                early = written;
            }
            if i + size >= late_at && late == 0 {
                late = written;
            }
            println!("checkpoint rows={} bytes={written}", i + size);
        }
        total += written;
    }
    let mut cat = cat;
    for (v, deleted, matched, count) in [
        (2, false, size, n),
        (3, true, size, n - size),
        (3, true, 0, n - size),
    ] {
        assert_eq!(cat.on_spans_ingested(&batch_of(0, size, v, deleted))?, matched);
        assert_eq!(
            cat.query_mv_rows("m")?[0].values["c"].as_u64(),
            Some(count as u64)
        );
        drop(cat);
        cat = Catalog::open(&path)?.with_checkpoint_every(every);
        assert_eq!(
            cat.query_mv_rows("m")?[0].values["c"].as_u64(),
            Some(count as u64)
        );
        assert_eq!(cat.on_spans_ingested(&batch_of(0, size, v, deleted))?, 0);
    }
    drop(cat);
    fs::remove_dir_all(path)?;
    println!(
        "N={n} total={total} early={early} late={late} retry/tombstone/reopen controls passed"
    );
    Ok((total, early, late))
}

#[test]
#[ignore = "2M rows, manual write amplification measurement"]
fn scaling() -> Result {
    let (a, _, _) = measure(200_000)?;
    let (b, early, late) = measure(2_000_000)?;
    assert!(
        early > 0 && late > 0 && late <= 2 * early && b <= 20 * a,
        "B2/B1={b}/{a}, late/early={late}/{early}"
    );
    Ok(())
}

/// Acceptance checks 1 and 2 at CI scale. A checkpoint after every 100-span batch makes
/// each batch one seen run, so 100 and 1,000 batches go through the same run counts as
/// 6.4M and 64M spans at the default cadence of 64 1,000-span batches. The larger run
/// crosses the 9th, 65th and 513th checkpoints, where runs carry into levels 1, 2 and 3.
/// Run 2 and run 31 are the same runs the full-scale test compares (after spans 128,000
/// and 1,936,000). Rewriting the whole history on every checkpoint gives B2/B1 of about
/// 100; tiered runs give about 13.
#[test]
fn ci_scale_write_amplification() -> Result {
    let (a, _, _) = measure_with(10_000, 100, 1, 200, 3_100)?;
    let (b, early, late) = measure_with(100_000, 100, 1, 200, 3_100)?;
    assert!(
        early > 0 && late > 0 && late <= 2 * early && b <= 20 * a,
        "B2/B1={b}/{a}, late/early={late}/{early}"
    );
    Ok(())
}

#[test]
fn multiple_spills() -> Result {
    let (total, early, _) = measure(128_000)?;
    assert!(
        early > 0 && early * 10 <= total * 6,
        "total={total}, second spill={early}"
    );
    Ok(())
}
