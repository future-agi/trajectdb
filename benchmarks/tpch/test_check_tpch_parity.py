"""Regression tests for check_tpch_parity.py cache-drop handling and the pure parts of
the opt-in fair protocol (bootstrap interval, verdict rule, DuckDB variant selection).

Run from the repository root:

    python3 -m unittest benchmarks/tpch/test_check_tpch_parity.py -v

DuckDB is not needed: `main()` imports it lazily, and the test that calls
`main()` substitutes a stub module.
"""
import argparse
import contextlib
import importlib.util
import io
import json
import random
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

_SPEC = importlib.util.spec_from_file_location(
    "check_tpch_parity", Path(__file__).with_name("check_tpch_parity.py")
)
cp = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(cp)


class CacheDropFailsClosed(unittest.TestCase):
    def test_failed_drop_raises(self):
        with mock.patch.object(cp, "drop_os_caches", return_value=False):
            with self.assertRaises(cp.CacheDropError):
                cp.require_cache_drop()

    def test_successful_drop_passes(self):
        with mock.patch.object(cp, "drop_os_caches", return_value=True) as drop:
            cp.require_cache_drop()
        drop.assert_called_once_with()

    def test_main_stops_before_loading_when_drop_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            tdb_json = Path(tmp) / "tdb.json"
            tdb_json.write_text(json.dumps({"queries": []}), encoding="utf-8")
            out_json = Path(tmp) / "out.json"
            argv = [
                "check_tpch_parity.py",
                "--tdb-json", str(tdb_json),
                "--parquet-dir", tmp,
                "--out-json", str(out_json),
                "--bench-duckdb",
                "--drop-os-caches",
            ]
            stub = types.ModuleType("duckdb")
            stub.__version__ = "stub"
            with mock.patch.dict(sys.modules, {"duckdb": stub}), \
                    mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(cp, "drop_os_caches", return_value=False), \
                    mock.patch.object(cp, "load_duckdb_from_parquet") as load:
                rc = cp.main()
            self.assertEqual(rc, 2)
            load.assert_not_called()
            self.assertFalse(out_json.exists())


class RunConfigRecorded(unittest.TestCase):
    def test_records_drop_settings_and_tpch_bench_config(self):
        args = argparse.Namespace(drop_os_caches=True, bench_duckdb=True, tries=3)
        tdb = {"config": {"drop_os_caches": True, "tries": 3}}
        cfg = cp.build_run_config(tdb, args, 23)
        self.assertIs(cfg["drop_os_caches"], True)
        self.assertEqual(cfg["duckdb_os_cache_drops_succeeded"], 23)
        self.assertIs(cfg["bench_duckdb"], True)
        self.assertEqual(cfg["duckdb_tries"], 3)
        self.assertEqual(cfg["trajectdb"], {"drop_os_caches": True, "tries": 3})

    def test_records_explicit_false_when_not_requested(self):
        args = argparse.Namespace(drop_os_caches=False, bench_duckdb=False, tries=3)
        cfg = cp.build_run_config({}, args, 0)
        self.assertIs(cfg["drop_os_caches"], False)
        self.assertEqual(cfg["duckdb_os_cache_drops_succeeded"], 0)
        self.assertEqual(cfg["duckdb_tries"], 1)
        self.assertIsNone(cfg["trajectdb"])


class PerTryCountersAreOptionalNumbers(unittest.TestCase):
    def test_report_without_per_try_gives_none(self):
        self.assertIsNone(cp.per_try_counters({"id": "Q01", "runs_ms": [1.0]}))

    def test_present_fields_are_copied_and_missing_ones_stay_missing(self):
        q = {
            "id": "Q12",
            "per_try": [
                {
                    "attempt": 0,
                    "run_ms": 54.1,
                    "minflt_delta": 31000,
                    "majflt_delta": 0,
                    "read_bytes_delta": 4096,
                    "rchar_delta": 8192,
                    "vm_rss_kb_before": 900000,
                    "vm_rss_kb_after": 880000,
                    "block_cache": {"hits_delta": 3},
                    "statements": [],
                },
                {"attempt": 1, "run_ms": 27.6, "minflt_delta": None, "majflt_delta": None},
                {"attempt": 2, "run_ms": 27.0},
            ],
        }
        got = cp.per_try_counters(q)
        self.assertEqual(len(got), 3)
        self.assertEqual(got[0]["minflt_delta"], 31000)
        self.assertEqual(got[0]["vm_rss_kb_after"], 880000)
        self.assertNotIn("block_cache", got[0])
        self.assertNotIn("statements", got[0])
        self.assertIsNone(got[1]["minflt_delta"])
        self.assertEqual(got[1]["attempt"], 1)
        self.assertNotIn("minflt_delta", got[2])
        self.assertEqual(cp.per_try_counters({"id": "Q01", "per_try": []}), [])

    def test_non_numbers_are_rejected(self):
        for bad in ("12", True, [1], {"v": 1}):
            with self.assertRaises(ValueError):
                cp.per_try_counters({"id": "Q01", "per_try": [{"minflt_delta": bad}]})
        with self.assertRaises(ValueError):
            cp.per_try_counters({"id": "Q01", "per_try": {"minflt_delta": 1}})
        with self.assertRaises(ValueError):
            cp.per_try_counters({"id": "Q01", "per_try": [3]})


# Ten samples per engine, as the fair protocol recommends. DuckDB is slower here.
DUCK_MS = [100.0, 104.0, 98.0, 101.0, 120.0, 99.0, 102.0, 97.0, 103.0, 100.5]
TDB_MS = [80.0, 82.0, 79.0, 95.0, 81.0, 80.5, 78.0, 83.0, 80.0, 79.5]


class MedianAndQuantile(unittest.TestCase):
    def test_median_odd_and_even(self):
        self.assertEqual(cp.sample_median([3.0, 1.0, 2.0]), 2.0)
        self.assertEqual(cp.sample_median([4.0, 1.0, 3.0, 2.0]), 2.5)

    def test_median_of_empty_sample_raises(self):
        with self.assertRaises(ValueError):
            cp.sample_median([])

    def test_quantile_interpolates_between_order_statistics(self):
        vals = [1.0, 2.0, 3.0, 4.0, 5.0]
        self.assertEqual(cp.quantile_sorted(vals, 0.0), 1.0)
        self.assertEqual(cp.quantile_sorted(vals, 0.5), 3.0)
        self.assertEqual(cp.quantile_sorted(vals, 1.0), 5.0)
        self.assertEqual(cp.quantile_sorted(vals, 0.125), 1.5)


class BootstrapConfidenceInterval(unittest.TestCase):
    def test_same_seed_gives_the_same_interval(self):
        first = cp.bootstrap_speedup_ci(DUCK_MS, TDB_MS, resamples=2_000, seed=7)
        second = cp.bootstrap_speedup_ci(DUCK_MS, TDB_MS, resamples=2_000, seed=7)
        self.assertEqual(first, second)

    def test_default_resamples_and_seed_are_deterministic(self):
        self.assertEqual(
            cp.bootstrap_speedup_ci(DUCK_MS, TDB_MS),
            cp.bootstrap_speedup_ci(DUCK_MS, TDB_MS),
        )
        self.assertGreaterEqual(cp.DEFAULT_BOOTSTRAP_RESAMPLES, 10_000)

    def test_uses_a_private_generator(self):
        random.seed(12345)
        expected = random.random()
        random.seed(12345)
        cp.bootstrap_speedup_ci(DUCK_MS, TDB_MS, resamples=500, seed=1)
        self.assertEqual(random.random(), expected)

    def test_constant_samples_give_a_point_interval(self):
        lo, hi = cp.bootstrap_speedup_ci([20.0] * 10, [10.0] * 10, resamples=500, seed=3)
        self.assertEqual((lo, hi), (2.0, 2.0))

    def test_ratio_is_duckdb_over_trajectdb(self):
        lo, hi = cp.bootstrap_speedup_ci([10.0] * 10, [40.0] * 10, resamples=200, seed=3)
        self.assertEqual((lo, hi), (0.25, 0.25))

    def test_interval_is_ordered_and_contains_the_point_estimate(self):
        lo, hi = cp.bootstrap_speedup_ci(DUCK_MS, TDB_MS, resamples=2_000, seed=11)
        point = cp.sample_median(DUCK_MS) / cp.sample_median(TDB_MS)
        self.assertLess(lo, hi)
        self.assertLessEqual(lo, point)
        self.assertGreaterEqual(hi, point)

    def test_rejects_empty_samples_and_bad_settings(self):
        with self.assertRaises(ValueError):
            cp.bootstrap_speedup_ci([], TDB_MS, resamples=10, seed=1)
        with self.assertRaises(ValueError):
            cp.bootstrap_speedup_ci(DUCK_MS, [], resamples=10, seed=1)
        with self.assertRaises(ValueError):
            cp.bootstrap_speedup_ci(DUCK_MS, TDB_MS, resamples=0, seed=1)
        with self.assertRaises(ValueError):
            cp.bootstrap_speedup_ci(DUCK_MS, TDB_MS, resamples=10, seed=1, confidence=1.0)


class VerdictRule(unittest.TestCase):
    def test_lower_bound_exactly_one_is_inconclusive(self):
        self.assertEqual(cp.verdict_from_ci(1.0, 1.3), cp.VERDICT_INCONCLUSIVE)

    def test_lower_bound_just_above_one_is_a_win(self):
        self.assertEqual(cp.verdict_from_ci(1.0000001, 1.3), cp.VERDICT_WIN)

    def test_upper_bound_exactly_one_is_inconclusive(self):
        self.assertEqual(cp.verdict_from_ci(0.7, 1.0), cp.VERDICT_INCONCLUSIVE)

    def test_upper_bound_just_below_one_is_a_loss(self):
        self.assertEqual(cp.verdict_from_ci(0.7, 0.9999999), cp.VERDICT_LOSS)

    def test_small_loss_is_not_hidden_as_a_tie(self):
        # A 2-4% loss whose interval lies below 1.0 is a LOSS: there is no tolerance band.
        self.assertEqual(cp.verdict_from_ci(0.96, 0.98), cp.VERDICT_LOSS)

    def test_interval_spanning_one_is_inconclusive(self):
        self.assertEqual(cp.verdict_from_ci(0.95, 1.05), cp.VERDICT_INCONCLUSIVE)

    def test_compare_reports_a_consistent_loss(self):
        block = cp.compare_query_samples(
            [10.5] * 10, {cp.DUCKDB_DBGEN_VARIANT: [10.0] * 10}, [cp.DUCKDB_DBGEN_VARIANT],
            resamples=200, seed=5,
        )
        self.assertEqual(block["verdict"], cp.VERDICT_LOSS)
        self.assertLess(block["ci95_high"], 1.0)


class VariantSelection(unittest.TestCase):
    ORDER = [cp.DUCKDB_DBGEN_VARIANT, cp.DUCKDB_CLUSTERED_VARIANT]

    def test_picks_the_variant_with_the_lower_median(self):
        samples = {
            cp.DUCKDB_DBGEN_VARIANT: [10.0, 11.0, 12.0],
            cp.DUCKDB_CLUSTERED_VARIANT: [8.0, 9.0, 30.0],
        }
        self.assertEqual(cp.select_faster_variant(samples, self.ORDER), cp.DUCKDB_CLUSTERED_VARIANT)

    def test_uses_the_median_not_the_minimum(self):
        samples = {
            cp.DUCKDB_DBGEN_VARIANT: [10.0, 10.0, 10.0],
            cp.DUCKDB_CLUSTERED_VARIANT: [1.0, 20.0, 20.0],
        }
        self.assertEqual(cp.select_faster_variant(samples, self.ORDER), cp.DUCKDB_DBGEN_VARIANT)

    def test_tie_goes_to_the_variant_listed_first(self):
        samples = {cp.DUCKDB_DBGEN_VARIANT: [5.0, 5.0], cp.DUCKDB_CLUSTERED_VARIANT: [5.0, 5.0]}
        self.assertEqual(cp.select_faster_variant(samples, self.ORDER), cp.DUCKDB_DBGEN_VARIANT)
        self.assertEqual(
            cp.select_faster_variant(samples, list(reversed(self.ORDER))), cp.DUCKDB_CLUSTERED_VARIANT
        )

    def test_skips_variants_without_samples(self):
        samples = {cp.DUCKDB_DBGEN_VARIANT: [], cp.DUCKDB_CLUSTERED_VARIANT: [3.0]}
        self.assertEqual(cp.select_faster_variant(samples, self.ORDER), cp.DUCKDB_CLUSTERED_VARIANT)

    def test_no_samples_at_all_raises(self):
        with self.assertRaises(ValueError):
            cp.select_faster_variant({}, self.ORDER)

    def test_trajectdb_is_compared_with_the_faster_variant(self):
        block = cp.compare_query_samples(
            [10.0] * 5,
            {cp.DUCKDB_DBGEN_VARIANT: [30.0] * 5, cp.DUCKDB_CLUSTERED_VARIANT: [12.0] * 5},
            self.ORDER,
            resamples=200,
            seed=5,
        )
        self.assertEqual(block["duckdb_variant"], cp.DUCKDB_CLUSTERED_VARIANT)
        self.assertEqual(block["duckdb_median_ms"], 12.0)
        self.assertEqual(block["speedup"], 1.2)
        self.assertEqual(block["verdict"], cp.VERDICT_WIN)
        self.assertEqual(
            block["duckdb_variant_medians_ms"],
            {cp.DUCKDB_DBGEN_VARIANT: 30.0, cp.DUCKDB_CLUSTERED_VARIANT: 12.0},
        )


class VerdictSummary(unittest.TestCase):
    def test_all_22_wins_is_undefeated(self):
        summary = cp.summarize_verdicts([cp.VERDICT_WIN] * 22)
        self.assertEqual(summary["wins"], 22)
        self.assertIs(summary["undefeated"], True)

    def test_one_inconclusive_is_not_undefeated(self):
        summary = cp.summarize_verdicts([cp.VERDICT_WIN] * 21 + [cp.VERDICT_INCONCLUSIVE])
        self.assertEqual((summary["wins"], summary["inconclusive"], summary["losses"]), (21, 1, 0))
        self.assertIs(summary["undefeated"], False)

    def test_invalid_parity_is_never_a_win(self):
        summary = cp.summarize_verdicts([cp.VERDICT_WIN] * 21 + [cp.VERDICT_INVALID])
        self.assertEqual(summary["invalid"], 1)
        self.assertIs(summary["undefeated"], False)

    def test_a_query_subset_is_not_undefeated(self):
        summary = cp.summarize_verdicts([cp.VERDICT_WIN] * 21)
        self.assertIs(summary["undefeated"], False)

    def test_parity_failure_turns_the_verdict_invalid(self):
        recs = [{"query_ms": 10.0, "open_ms": 1.0}] * 3
        samples = {
            cp.TRAJECTDB_ENGINE: recs,
            cp.DUCKDB_DBGEN_VARIANT: [{"query_ms": 50.0, "open_ms": 2.0}] * 3,
        }
        block = cp.summarize_temperature(samples, [cp.DUCKDB_DBGEN_VARIANT], False, 200, 5)
        self.assertEqual(block["verdict"], cp.VERDICT_INVALID)
        self.assertEqual(block["timing_verdict"], cp.VERDICT_WIN)
        self.assertEqual(block["open_ms_median"], {cp.TRAJECTDB_ENGINE: 1.0, cp.DUCKDB_DBGEN_VARIANT: 2.0})


class FairProtocolHelpers(unittest.TestCase):
    def test_engine_order_alternates_per_sample(self):
        engines = ["trajectdb", "duckdb_dbgen_order", "duckdb_clustered"]
        self.assertEqual(cp.interleaved_order(engines, 0), engines)
        self.assertEqual(cp.interleaved_order(engines, 1), list(reversed(engines)))
        self.assertEqual(cp.interleaved_order(engines, 2), engines)

    def test_clustered_order_matches_tpch_bench_sort_keys(self):
        self.assertEqual(cp.clustered_order_by_sql("lineitem"), "l_shipdate, l_orderkey")
        self.assertEqual(cp.clustered_order_by_sql("orders"), "o_orderdate, o_orderkey")
        self.assertEqual(cp.clustered_order_by_sql("partsupp"), "ps_partkey, ps_suppkey")
        self.assertEqual(cp.clustered_order_by_sql("customer"), "c_custkey")

    def test_clustered_order_with_shards_groups_by_orderkey_range(self):
        ob = cp.clustered_order_by_sql("lineitem", 64, 60_000_000)
        self.assertTrue(ob.startswith("LEAST((GREATEST(CAST(l_orderkey AS BIGINT) - 1, 0) * 64) // 60000000, 63)"))
        self.assertTrue(ob.endswith(", l_shipdate, l_orderkey"))
        self.assertEqual(cp.clustered_order_by_sql("partsupp", 64, 60_000_000), "ps_partkey, ps_suppkey")
        with self.assertRaises(ValueError):
            cp.clustered_order_by_sql("orders", 64, None)

    def test_tdb_sample_takes_the_last_run_and_checks_the_sql(self):
        report = {
            "open_ms": 12.5,
            "query_cache_hits": 0,
            "queries": [{"id": "Q06", "status": "OK", "sql": "SELECT 1", "runs_ms": [50.0, 9.0], "row_count": 1}],
        }
        sample = cp.tdb_sample_from_report(report, "SELECT 1", warmups=1)
        self.assertEqual(sample["query_ms"], 9.0)
        self.assertEqual(sample["warmup_ms"], [50.0])
        self.assertEqual(sample["open_ms"], 12.5)
        with self.assertRaises(cp.FairSampleError):
            cp.tdb_sample_from_report(report, "SELECT 2", warmups=1)
        with self.assertRaises(cp.FairSampleError):
            cp.tdb_sample_from_report(report, "SELECT 1", warmups=0)

    def test_fair_args_reject_reserved_tpch_bench_flags_and_few_resamples(self):
        ap = cp.build_fair_arg_parser()
        base = [
            "--fair-protocol", "--tdb-json", "t.json", "--parquet-dir", "p", "--out-json", "o.json",
            "--tdb-bin", "b", "--tdb-data-dir", "d", "--duckdb-dir", "dd",
        ]
        self.assertEqual(cp.validate_fair_args(ap.parse_args(base)), [])
        errors = cp.validate_fair_args(ap.parse_args(base + ["--tdb-arg=--queries", "--bootstrap-resamples", "500"]))
        self.assertEqual(len(errors), 2)
        errors = cp.validate_fair_args(ap.parse_args(base + ["--hot-warmups", "0"]))
        self.assertEqual(len(errors), 1)
        errors = cp.validate_fair_args(ap.parse_args(base + ["--duckdb-cluster-shards", "64"]))
        self.assertEqual(len(errors), 1)

    def test_env_items_keep_equals_signs_in_values(self):
        self.assertEqual(cp.parse_env_items(["mount=/dev/x ext4 rw,a=b"]), {"mount": "/dev/x ext4 rw,a=b"})
        with self.assertRaises(ValueError):
            cp.parse_env_items(["no-separator"])


FAIR_BASE_ARGV = [
    "--fair-protocol", "--tdb-json", "t.json", "--parquet-dir", "p", "--out-json", "o.json",
    "--tdb-bin", "b", "--tdb-data-dir", "d", "--duckdb-dir", "dd",
]


class SampleCountRule(unittest.TestCase):
    def _errors(self, extra):
        ap = cp.build_fair_arg_parser()
        return cp.validate_fair_args(ap.parse_args(FAIR_BASE_ARGV + extra))

    def test_nine_samples_are_rejected(self):
        self.assertEqual(len(self._errors(["--cold-samples", "9"])), 1)
        self.assertEqual(len(self._errors(["--hot-samples", "9"])), 1)
        self.assertEqual(len(self._errors(["--cold-samples", "1", "--hot-samples", "1"])), 2)

    def test_ten_samples_are_accepted(self):
        self.assertEqual(self._errors(["--cold-samples", "10", "--hot-samples", "10"]), [])

    def test_zero_still_skips_a_temperature(self):
        self.assertEqual(self._errors(["--cold-samples", "0"]), [])
        self.assertEqual(self._errors(["--hot-samples", "0"]), [])

    def test_allow_few_samples_accepts_one_sample(self):
        self.assertEqual(
            self._errors(["--cold-samples", "1", "--hot-samples", "1", "--allow-few-samples"]), []
        )

    def test_few_samples_or_the_flag_force_inconclusive(self):
        self.assertTrue(cp.verdict_forced_inconclusive(1, False))
        self.assertTrue(cp.verdict_forced_inconclusive(9, False))
        self.assertFalse(cp.verdict_forced_inconclusive(10, False))
        self.assertTrue(cp.verdict_forced_inconclusive(10, True))

    def test_one_sample_never_wins(self):
        # One sample per engine: every resample is the same value, so the interval is one point.
        samples = {
            cp.TRAJECTDB_ENGINE: [{"query_ms": 10.0, "open_ms": 1.0}],
            cp.DUCKDB_DBGEN_VARIANT: [{"query_ms": 50.0, "open_ms": 2.0}],
        }
        forced = cp.verdict_forced_inconclusive(1, True)
        block = cp.summarize_temperature(
            samples, [cp.DUCKDB_DBGEN_VARIANT], True, 200, 5, force_inconclusive=forced
        )
        self.assertEqual((block["ci95_low"], block["ci95_high"]), (5.0, 5.0))
        self.assertEqual(block["verdict"], cp.VERDICT_INCONCLUSIVE)
        self.assertEqual(block["timing_verdict"], cp.VERDICT_WIN)
        summary = cp.summarize_verdicts([block["verdict"]] * 22)
        self.assertEqual(summary["wins"], 0)
        self.assertIs(summary["undefeated"], False)

    def test_parity_failure_still_wins_over_forced_inconclusive(self):
        samples = {
            cp.TRAJECTDB_ENGINE: [{"query_ms": 10.0, "open_ms": 1.0}],
            cp.DUCKDB_DBGEN_VARIANT: [{"query_ms": 50.0, "open_ms": 2.0}],
        }
        block = cp.summarize_temperature(
            samples, [cp.DUCKDB_DBGEN_VARIANT], False, 200, 5, force_inconclusive=True
        )
        self.assertEqual(block["verdict"], cp.VERDICT_INVALID)
        self.assertEqual(block["timing_verdict"], cp.VERDICT_WIN)

    def test_without_force_the_block_is_unchanged(self):
        samples = {
            cp.TRAJECTDB_ENGINE: [{"query_ms": 10.0, "open_ms": 1.0}] * 10,
            cp.DUCKDB_DBGEN_VARIANT: [{"query_ms": 50.0, "open_ms": 2.0}] * 10,
        }
        block = cp.summarize_temperature(samples, [cp.DUCKDB_DBGEN_VARIANT], True, 200, 5)
        self.assertEqual(block["verdict"], cp.VERDICT_WIN)
        self.assertNotIn("timing_verdict", block)
        self.assertNotIn("verdict_note", block)


class FairProtocolExitStatus(unittest.TestCase):
    def _run(self, exc):
        err = io.StringIO()
        with mock.patch.object(cp, "run_fair_protocol", side_effect=exc), contextlib.redirect_stderr(err):
            rc = cp.fair_protocol_main(list(FAIR_BASE_ARGV))
        return rc, err.getvalue()

    def test_cache_drop_failure_names_the_fair_protocol_options(self):
        rc, err = self._run(cp.CacheDropError("legacy message naming --drop-os-caches"))
        self.assertEqual(rc, 2)
        self.assertIn("--cold-samples 0", err)
        self.assertNotIn("--drop-os-caches", err)

    def test_setup_error_exits_2(self):
        rc, _ = self._run(cp.FairSetupError("no data"))
        self.assertEqual(rc, 2)

    def test_sample_error_exits_3(self):
        rc, _ = self._run(cp.FairSampleError("child failed"))
        self.assertEqual(rc, 3)

    def test_unexpected_error_exits_2_not_the_parity_status(self):
        rc, err = self._run(KeyError("queries"))
        self.assertEqual(rc, 2)
        self.assertIn("KeyError", err)

    def test_too_few_samples_stop_before_the_run(self):
        with mock.patch.object(cp, "run_fair_protocol") as run, contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                cp.fair_protocol_main(FAIR_BASE_ARGV + ["--cold-samples", "9"])
        self.assertEqual(ctx.exception.code, 2)
        run.assert_not_called()


class FairProtocolInputErrors(unittest.TestCase):
    @staticmethod
    def _stub_modules():
        duck = types.ModuleType("duckdb")
        duck.__version__ = "stub"
        arrow = types.ModuleType("pyarrow")
        arrow.__version__ = "stub"
        return mock.patch.dict(sys.modules, {"duckdb": duck, "pyarrow": arrow})

    def test_unusable_tdb_json_is_a_setup_error(self):
        cases = {
            "missing.json": None,
            "bad.json": "{not json",
            "list.json": "[]",
            "no_queries.json": "{}",
            "no_sql.json": json.dumps({"queries": [{"index": 1, "id": "Q01", "row_count": 1, "rows": []}]}),
        }
        with tempfile.TemporaryDirectory() as tmp:
            ap = cp.build_fair_arg_parser()
            for name, text in cases.items():
                path = Path(tmp) / name
                if text is not None:
                    path.write_text(text, encoding="utf-8")
                args = ap.parse_args([
                    "--fair-protocol", "--tdb-json", str(path), "--parquet-dir", tmp,
                    "--out-json", str(Path(tmp) / "o.json"), "--tdb-bin", str(Path(tmp) / "b"),
                    "--tdb-data-dir", tmp, "--duckdb-dir", str(Path(tmp) / "dd"),
                ])
                with self.subTest(name=name), self._stub_modules():
                    with self.assertRaises(cp.FairSetupError):
                        cp.run_fair_protocol(args)

    def test_corrupt_child_report_is_a_sample_error(self):
        bad_reports = [
            "{truncated",
            "[]",
            json.dumps({"queries": [
                {"id": "Q06", "status": "OK", "sql": "SELECT 1", "runs_ms": ["x"], "row_count": 1}
            ]}),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "sample.json"
            for body in bad_reports:
                def fake_run(cmd, body=body, **kwargs):
                    out.write_text(body, encoding="utf-8")
                    return subprocess.CompletedProcess(cmd, 0, stdout=None, stderr=b"")

                with self.subTest(child="tpch_bench", report=body[:20]), \
                        mock.patch.object(cp.subprocess, "run", side_effect=fake_run):
                    with self.assertRaises(cp.FairSampleError):
                        cp.run_tdb_sample(Path(tmp) / "b", Path(tmp), 6, "SELECT 1", 0, 10.0, [], out, 60.0)
                with self.subTest(child="duckdb", report=body[:20]), \
                        mock.patch.object(cp.subprocess, "run", side_effect=fake_run):
                    with self.assertRaises(cp.FairSampleError):
                        cp.run_duckdb_sample(Path(tmp) / "x.duckdb", Path(tmp) / "Q06.sql", 0, out, 60.0)


if __name__ == "__main__":
    unittest.main()
