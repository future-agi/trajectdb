//! the brand-asset generator must not hard-code the ClickHouse cold figures.
//!
//! The 114.06 GB ClickHouse cold size and its 3.03x ratio are backed by raw reports under
//! benchmarks/raw/agy/: scale_200x_vs_clickhouse/report_200x.json (114.061 GB),
//! v130_bench/r4_v4/report_200x.json and v140_bench/final/report_200x_v140_merged.json
//! (114.063 GB). The 4.18x cold ratio is computed from the 27.31 GB TrajectDB and 114.06 GB
//! ClickHouse cold sizes in the last two reports; no report records it. In the v1.4.0 run the
//! ClickHouse sizes are constant byte overrides (v140_bench/run_v140_bench.sh). This test checks
//! that the generator source does not contain these figures. Drawing needs Pillow, so the first
//! check reads the script source; the Python suite below runs the generator's loader and argument
//! checks, which need only the standard library.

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
    // The scaling curve's ClickHouse series is the hot active-parts footprint unless the report
    // measured ClickHouse cold, so its legend comes from the data instead of a fixed label.
    assert!(
        !SCRIPT.contains("y3 + 69, \"ClickHouse Cold GCS\""),
        "the scaling-curve legend must name the ClickHouse series it plots"
    );
    assert!(
        SCRIPT.contains("curve_ch_label = \"ClickHouse Hot SSD\""),
        "a scaling curve that plots ClickHouse hot sizes must say so"
    );
    // The generator has no built-in 200x figures: the old default data set (27.31 GB, 12.67x,
    // 96/96, 3,031 QPS and the latency rows) and the same figures in the architecture diagram are
    // gone, and every chart figure is drawn from `--bench-json`.
    for removed in [
        "\"mode\": \"verified_baseline\"",
        "default[\"",
        "27.31",
        "31.16",
        "12.67",
        "3,031",
        "3031.12",
        "96/96",
        "20.1 ms",
        // Fixed proof line and stress heading on the hash-stamped chart: both now come from the
        // report's stress runs.
        "0.00% errors · 0 OOMs",
        "(2,000 mixed queries)",
        // GIF figures with no artifact: a ClickHouse full-text comparison and a storage-cost
        // multiple computed from a withdrawn run.
        "35× faster",
        "191.2 ms",
        "14.3×",
    ] {
        assert!(
            !SCRIPT.contains(removed),
            "scripts/generate_brand_assets.py still carries the built-in figure {removed:?}"
        );
    }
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

/// `scripts/test_generate_brand_assets.py` (stdlib only) checks that the brand generator draws
/// benchmark figures only from a committed report: no numeric literal in `load_benchmark_data`,
/// exit status 2 without `--bench-json`, refusal of a report outside `benchmarks/` or missing a
/// needed field, a recorded storage source for every drawn size, a chart PNG that names a
/// report only with that report's committed sha256, and a chart or architecture PNG that records
/// no source only as a legacy image pinned by sha256. A missing `python3` fails the test.
#[test]
fn brand_generator_python_suite_passes() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let script = manifest_dir.join("scripts/test_generate_brand_assets.py");
    assert!(script.is_file(), "missing {}", script.display());
    let output = Command::new("python3")
        .arg(&script)
        .arg("-v")
        .current_dir(&manifest_dir)
        .env("PYTHONDONTWRITEBYTECODE", "1")
        .output()
        .expect("run python3 scripts/test_generate_brand_assets.py -v");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "brand generator Python suite failed ({}):\nstdout:\n{stdout}\nstderr:\n{stderr}",
        output.status
    );
    assert!(
        !stderr.contains("skipped="),
        "brand generator Python suite skipped tests:\nstderr:\n{stderr}"
    );
    for name in [
        "test_load_benchmark_data_has_no_numeric_literal",
        "test_figures_come_from_the_report",
        "test_missing_field_is_refused_not_filled_in",
        "test_report_without_storage_or_latency_is_refused",
        "test_stored_size_needs_its_recorded_source",
        "test_byte_overrides_are_refused",
        "test_report_outside_benchmarks_is_refused",
        "test_without_bench_json_exits_2_and_writes_nothing",
        "test_uncommitted_report_is_refused_before_drawing",
        "test_untracked_or_modified_report_is_refused",
        "test_png_text_parser_reads_the_artifact_chunks",
        "test_chart_pngs_name_a_committed_report_with_their_hash",
        "test_architecture_diagram_is_the_generators_or_a_pinned_legacy_image",
        "test_legacy_pins_name_existing_unregenerated_images",
        "test_architecture_diagram_is_written_with_its_label",
        "test_stress_heading_and_error_line_follow_the_report",
        "test_target_without_a_stress_run_gets_no_row",
        "test_stress_run_without_a_read_counter_or_with_hits_is_refused",
        "test_refused_or_unchecked_session_is_refused",
    ] {
        assert!(
            stderr.lines().any(|l| l.starts_with(&format!("{name} ("))),
            "brand generator Python suite did not run {name}:\nstderr:\n{stderr}"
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
fn bench_200x_storage_accounting_python_suite_passes() {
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
        "test_clean_session_may_publish",
        "test_asymmetric_cache_drops_block",
        "test_cold_without_true_cold_protocol_blocks",
        "test_unread_clickhouse_cache_counter_blocks",
        "test_result_cache_hits_block",
        "test_host_mismatch_blocks",
        "test_targets_hours_apart_block",
        "test_engine_off_the_harness_host_blocks",
        "test_unknown_page_cache_drop_on_a_remote_engine_blocks",
        "test_refused_session_records_its_blockers",
        "test_remote_endpoint_page_cache_drop_is_unknown",
        "test_stale_uptime_after_restart_is_not_a_restart",
        "test_uptime_read_failure_is_none",
        "test_wait_polls_until_inactive_parts_are_gone",
        "test_wait_gives_up_after_timeout_and_reports_remaining",
        "test_remote_bytes_read_failure_is_recorded_not_zero",
        "test_restart_waits_for_ready_and_returns_startup_time",
        "test_failed_restart_or_never_ready_aborts",
        "test_argv_redaction_hides_hosts_buckets_homes_and_restart_commands",
        "test_argv_redaction_drops_user_info_every_listed_host_and_any_restart_spelling",
        "test_abbreviated_option_is_rejected",
        "test_report_records_provenance",
        "test_report_records_sequential_target_order",
        "test_targets_not_interleaved_block",
        "test_engines_alternate_query_by_query",
        "test_tiers_run_one_after_the_other_hot_first",
        "test_benchmark_single_target_runs_every_step",
        "test_interleaving_is_read_from_what_ran",
    ] {
        assert!(
            stderr.lines().any(|l| l.starts_with(&format!("{name} ("))),
            "200x storage-accounting Python suite did not run {name}:\nstderr:\n{stderr}"
        );
    }
}
