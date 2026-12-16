//! TRA-24: the brand-asset generator must not hard-code the ClickHouse cold figures.
//!
//! The 114.06 GB ClickHouse cold size and its 3.03x ratio are backed by raw reports under
//! benchmarks/raw/agy/: scale_200x_vs_clickhouse/report_200x.json (114.061 GB),
//! v130_bench/r4_v4/report_200x.json and v140_bench/final/report_200x_v140_merged.json
//! (114.063 GB). The 4.18x cold ratio is computed from the 27.31 GB TrajectDB and 114.06 GB
//! ClickHouse cold sizes in the last two reports; no report records it. In the v1.4.0 run the
//! ClickHouse sizes are constant byte overrides (v140_bench/run_v140_bench.sh). This test checks
//! that the generator source does not contain these figures. The generator needs Pillow, so
//! this check reads the script source instead of running it.

use std::path::PathBuf;
use std::process::Command;

const SCRIPT: &str = include_str!("../scripts/generate_brand_assets.py");

#[test]
fn brand_assets_do_not_rebuild_the_retracted_clickhouse_cold_figures() {
    for retracted in [
        // `--bench-json` fallback that rebuilt about 4.18x from a hard-coded 3.03x ratio.
        "or 3.03",
        // Default callout that rendered as "1.00x Smaller cold GCS footprint".
        "\"cold_size_ratio\": 1.0",
        // Default TCO "CH GCS" column: raw / 3.03 at $0.02/GB.
        "\"$66\"",
        "\"$660\"",
        "\"$6,601\"",
        "114.06",
        "4.18×",
        "4.18x",
        // Architecture diagram: the 3.0x low end is the hard-coded ClickHouse cold ratio, and the
        // 4x low end of the cost multiple is the hard-coded 4.18x cold ratio.
        "3.0×–7.5×",
        "4–14× higher TCO",
        // Default proof line: cached TrajectDB cold QPS over uncached ClickHouse cold QPS.
        "\"cold_qps_ratio\": 214.2",
    ] {
        assert!(
            !SCRIPT.contains(retracted),
            "scripts/generate_brand_assets.py still contains the retracted figure {retracted:?}"
        );
    }
    // The scaling curve's default ClickHouse series is the hot active-parts footprint, so its
    // legend comes from the data instead of a fixed "ClickHouse Cold GCS" label.
    assert!(
        !SCRIPT.contains("y3 + 69, \"ClickHouse Cold GCS\""),
        "the scaling-curve legend must name the ClickHouse series it plots"
    );
    assert!(
        SCRIPT.contains("\"curve_ch_label\": \"ClickHouse Hot SSD\""),
        "the default scaling curve plots ClickHouse hot sizes and must say so"
    );
    // A `--bench-json` report is charted only from traceable sizes: no CLI byte overrides,
    // ClickHouse active parts on both policies and a TrajectDB cold object inventory.
    for guard in [
        "BENCH_CH_ACTIVE_PARTS_SOURCE = \"system.parts.active_1.bytes_on_disk\"",
        "BENCH_TRAJECT_COLD_INVENTORY_SOURCE = \"traject_cold_inventory\"",
        "the report uses CLI byte overrides",
    ] {
        assert!(
            SCRIPT.contains(guard),
            "scripts/generate_brand_assets.py lost its --bench-json storage guard {guard:?}"
        );
    }
}

/// The 200x harness's storage inputs are covered by
/// `benchmarks/prod_200x_suite/test_storage_accounting.py` (stdlib only, tiny fixtures, no
/// TrajectDB, ClickHouse or object store): the same active-parts metric for both ClickHouse
/// policies, ground-truth row checks, recorded byte overrides that block publication, and a cold
/// object inventory that counts each object once. The CI Python unittest steps do not discover
/// tests under `benchmarks/`, so this test runs that file as part of the Rust suite. A missing
/// `python3` fails the test; it is never treated as a skip.
#[test]
fn tra24_bench_200x_storage_accounting_python_suite_passes() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("benchmarks/prod_200x_suite/test_storage_accounting.py");
    assert!(script.is_file(), "missing {}", script.display());
    // `-I` keeps the environment and the working directory off `sys.path`; the test file adds
    // its own directory, which is where the harness module lives.
    let output = Command::new("python3")
        .arg("-I")
        .arg(&script)
        .arg("-v")
        .current_dir(&manifest_dir)
        .output()
        .expect("run python3 benchmarks/prod_200x_suite/test_storage_accounting.py -v");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "200x storage-accounting Python suite failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        !stderr.contains("skipped="),
        "200x storage-accounting Python suite skipped tests:\nstderr:\n{stderr}"
    );
    // `unittest -v` names every test it ran on stderr. Require each case by name, so a run that
    // collects none of them cannot pass.
    for name in [
        "test_same_active_parts_metric_and_diagnostic_du_ignored",
        "test_explicit_overrides_recorded_and_publication_refused",
        "test_cold_local_override_alone_is_not_a_stored_size",
        "test_negative_override_rejected_before_any_report",
        "test_missing_scores_or_row_mismatch_never_counted_as_full_load",
        "test_cold_inventory_counts_each_object_once",
        "test_duplicate_inventory_object_fails_before_any_report",
        "test_unexpected_row_rejected",
        "test_empty_inventory_rejected",
        "test_target_without_stored_size_blocks_publication",
    ] {
        assert!(
            stderr.lines().any(|l| l.starts_with(&format!("{name} ("))),
            "200x storage-accounting Python suite did not run {name}:\nstderr:\n{stderr}"
        );
    }
}
