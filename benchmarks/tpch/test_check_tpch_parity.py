"""Regression tests for check_tpch_parity.py: cache-drop handling, the same-design DuckDB setup,
win counting, the hot-time confidence interval, the recorded load time and hardware, and the pure
parts of the opt-in fair protocol (bootstrap interval, verdict rule, DuckDB variant selection).

Run from the repository root:

    python3 -m unittest benchmarks/tpch/test_check_tpch_parity.py -v

tests/bench_table_checks.rs runs this file under cargo nextest. DuckDB is not needed:
`main()` imports it lazily, and the tests that call `main()` substitute a stub module.
"""
import argparse
import contextlib
import hashlib
import importlib.util
import io
import itertools
import json
import os
import platform
import random
import re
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

    def test_records_hardware_and_the_same_design_setting(self):
        args = argparse.Namespace(drop_os_caches=False, bench_duckdb=True, tries=11,
                                  duckdb_same_design=True, instance_type="n2d-standard-32")
        cfg = cp.build_run_config({}, args, 0)
        self.assertIs(cfg["duckdb_same_design"], True)
        self.assertEqual(cfg["instance_type"], "n2d-standard-32")
        self.assertEqual(cfg["min_hot_runs_for_ci"], cp.MIN_HOT_RUNS_FOR_CI)
        self.assertEqual(cfg["hardware_spec"]["logical_cpus"], os.cpu_count())

    def test_hardware_spec_names_the_host(self):
        spec = cp.hardware_spec()
        self.assertEqual(set(spec), {"machine", "os", "logical_cpus", "cpu_model", "mem_total_kib"})
        self.assertEqual(spec["machine"], platform.machine())
        self.assertEqual(spec["logical_cpus"], os.cpu_count())
        if Path("/proc/meminfo").is_file():
            self.assertIsInstance(spec["mem_total_kib"], int)


ROOT = Path(__file__).resolve().parents[2]


class SameDesignSetup(unittest.TestCase):
    def test_sort_keys_match_tpch_bench(self):
        # The same-design setup must sort on the keys TrajectDB uses, so read them from the loader.
        source = (ROOT / "examples" / "tpch_bench.rs").read_text(encoding="utf-8")
        body = source.split("fn build_tpch_table_plans()", 1)[1].split("\n}\n", 1)[0]
        plans = {
            name: tuple(re.findall(r'"(\w+)"', keys))
            for name, keys in re.findall(r'name: "(\w+)",.*?order_by: vec!\[([^\]]*)\]', body, re.S)
        }
        self.assertEqual(plans, cp.TRAJECTDB_SORT_KEYS)
        self.assertEqual(set(plans), set(cp.TPCH_TABLES))

    def test_create_sql_casts_decimals_and_sorts_on_the_trajectdb_keys(self):
        sql = cp.same_design_create_sql(
            "lineitem",
            [("l_orderkey", "BIGINT"), ("l_quantity", "DECIMAL(15,2)"), ("l_shipdate", "DATE"),
             ("l_comment", "VARCHAR")],
            "/data/lineitem.parquet",
        )
        self.assertEqual(
            sql,
            'CREATE TABLE lineitem AS SELECT "l_orderkey", CAST("l_quantity" AS DOUBLE) AS "l_quantity", '
            '"l_shipdate", "l_comment" FROM read_parquet(\'/data/lineitem.parquet\') '
            'ORDER BY "l_shipdate", "l_orderkey"',
        )


class WinCounting(unittest.TestCase):
    def test_a_win_must_beat_the_faster_setup(self):
        # Faster than the default setup on both runs, but slower than the same-design cold run.
        self.assertEqual(cp.best_setup_wins(5.0, 5.0, [(10.0, 10.0), (4.0, 6.0)]), (False, True))
        self.assertEqual(cp.best_setup_wins(None, 1.0, [(10.0, 10.0)]), (False, True))
        # A tie is not a win.
        self.assertEqual(cp.best_setup_wins(5.0, 5.0, [(5.0, 5.0)]), (False, False))

    def test_cold_is_run_zero_and_hot_is_the_fastest_later_run(self):
        self.assertEqual(cp.cold_and_hot([9.0, 3.0, 2.0]), (9.0, 2.0))
        self.assertEqual(cp.cold_and_hot([9.0]), (9.0, 9.0))


class HotRatioInterval(unittest.TestCase):
    def test_needs_enough_hot_runs_on_each_side(self):
        self.assertIsNone(cp.hot_ratio_ci95([1.0] * 9, [2.0] * 10))
        self.assertIsNone(cp.hot_ratio_ci95([1.0] * 10, [2.0] * 9))

    def test_a_clear_win_has_an_interval_below_one(self):
        self.assertEqual(cp.hot_ratio_ci95([10.0] * 10, [20.0] * 10), (0.5, 0.5, 0.5))

    def test_overlapping_runs_give_an_interval_that_holds_one(self):
        ours = [10.0, 30.0] * 5
        result = cp.hot_ratio_ci95(ours, [20.0] * 10)
        ratio, low, high = result
        self.assertEqual(ratio, 1.0)
        self.assertLess(low, 1.0)
        self.assertGreater(high, 1.0)
        # The fixed seed makes the interval reproducible.
        self.assertEqual(cp.hot_ratio_ci95(ours, [20.0] * 10), result)


class LoadTimeRecorded(unittest.TestCase):
    ROWS = {"lineitem": 6, "orders": 2}

    def test_query_run_load_time_is_kept(self):
        tdb = {"load_secs": 3.5, "optimize_secs": 1.0, "table_rows": self.ROWS}
        self.assertEqual(cp.trajectdb_load_record(tdb, None),
                         {"load_secs": 3.5, "optimize_secs": 1.0, "load_secs_source": "query_run"})

    def test_skip_load_run_takes_the_load_only_report(self):
        tdb = {"load_secs": None, "table_rows": self.ROWS}
        self.assertEqual(cp.trajectdb_load_record(tdb, None),
                         {"load_secs": None, "optimize_secs": None, "load_secs_source": None})
        report = {"load_secs": 20.669, "optimize_secs": None, "table_rows": dict(self.ROWS)}
        self.assertEqual(cp.trajectdb_load_record(tdb, report),
                         {"load_secs": 20.669, "optimize_secs": None, "load_secs_source": "load_only_report"})

    def test_a_report_for_other_data_or_without_a_time_is_refused(self):
        tdb = {"load_secs": None, "table_rows": self.ROWS}
        with self.assertRaises(ValueError):
            cp.trajectdb_load_record(tdb, {"load_secs": 20.0, "table_rows": {"lineitem": 7, "orders": 2}})
        with self.assertRaises(ValueError):
            cp.trajectdb_load_record(tdb, {"load_secs": None, "table_rows": self.ROWS})


def tdb_query(index, qid, ms, tries):
    return {"index": index, "id": qid, "sql": f"SELECT {index}", "rows": [[1, 2.5]], "row_count": 1,
            "runs_ms": [ms] * tries, "cold_ms": ms, "hot_min_ms": ms}


class MainWritesBothSetups(unittest.TestCase):
    """`main()` against a stub DuckDB on a clock where every DuckDB run takes 1000 ms. TrajectDB
    takes 1 ms on Q01 (a win) and 5000 ms on Q02 (a loss)."""

    def run_main(self, tries, *extra_args):
        with tempfile.TemporaryDirectory() as tmp:
            tdb = {"load_secs": None, "table_rows": {"region": 5},
                   "queries": [tdb_query(1, "Q01", 1.0, tries), tdb_query(2, "Q02", 5000.0, tries)]}
            tdb_json = Path(tmp) / "tdb.json"
            tdb_json.write_text(json.dumps(tdb), encoding="utf-8")
            load_json = Path(tmp) / "load.json"
            load_json.write_text(json.dumps({"load_secs": 12.5, "table_rows": {"region": 5}}),
                                 encoding="utf-8")
            out_json = Path(tmp) / "out.json"
            argv = ["check_tpch_parity.py", "--tdb-json", str(tdb_json), "--parquet-dir", tmp,
                    "--out-json", str(out_json), "--bench-duckdb", "--tries", str(tries),
                    "--tdb-load-json", str(load_json), *extra_args]

            class Cursor:
                def fetchall(self):
                    return [(1, 2.5)]

            class Connection:
                def execute(self, sql):
                    return Cursor()

                def close(self):
                    pass

            stub = types.ModuleType("duckdb")
            stub.__version__ = "stub"
            stub.connect = lambda path, read_only=False: Connection()
            clock = itertools.count()
            with mock.patch.dict(sys.modules, {"duckdb": stub}), \
                    mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(cp.time, "perf_counter", side_effect=lambda: float(next(clock))), \
                    mock.patch.object(cp, "load_duckdb_from_parquet", return_value=(1.0, 100)) as load:
                rc = cp.main()
            out = json.loads(out_json.read_text(encoding="utf-8"))
        return rc, out, load

    def test_wins_are_counted_against_the_faster_setup(self):
        rc, out, load = self.run_main(3)
        self.assertEqual(rc, 0)
        self.assertEqual(load.call_count, 2)
        self.assertEqual(load.call_args_list[1].kwargs, {"same_design": True})
        summary = out["summary"]["trajectdb"]
        self.assertEqual((summary["hot_wins_vs_duckdb"], summary["cold_wins_vs_duckdb"]), (1, 1))
        self.assertEqual((summary["hot_wins_vs_duckdb_best_setup"],
                          summary["cold_wins_vs_duckdb_best_setup"]), (1, 1))
        # Two hot runs per engine are too few for the interval.
        self.assertIsNone(summary["hot_wins_vs_duckdb_best_setup_ci95"])
        self.assertEqual((summary["load_secs"], summary["load_secs_source"]), (12.5, "load_only_report"))
        same = out["summary"][f"{cp.SAME_DESIGN_SETUP}_same_vm"]
        self.assertEqual((same["queries_passed"], same["queries_total"]), (2, 2))
        first = out["queries"][0]
        self.assertEqual(first[cp.SAME_DESIGN_SETUP]["runs_ms"], [1000.0] * 3)
        self.assertEqual(first[cp.SAME_DESIGN_SETUP]["parity"], "PASS")
        self.assertEqual(first["speedup_vs_duckdb_best_setup"], {"cold": 1000.0, "hot_min": 1000.0})
        self.assertIs(out["config"]["duckdb_same_design"], True)

    def test_interval_rule_counts_only_wins_whose_interval_lies_below_one(self):
        rc, out, _ = self.run_main(cp.MIN_HOT_RUNS_FOR_CI + 1)
        self.assertEqual(rc, 0)
        self.assertEqual(out["summary"]["trajectdb"]["hot_wins_vs_duckdb_best_setup_ci95"], 1)
        self.assertEqual(out["queries"][0]["hot_median_ratio_vs_duckdb_best_setup"],
                         {"setup": cp.DEFAULT_SETUP, "ratio": 0.001, "ci95": [0.001, 0.001]})
        self.assertEqual(out["queries"][1]["hot_median_ratio_vs_duckdb_best_setup"]["ratio"], 5.0)

    def test_same_design_setup_can_be_turned_off(self):
        rc, out, load = self.run_main(3, "--no-duckdb-same-design")
        self.assertEqual(rc, 0)
        self.assertEqual(load.call_count, 1)
        self.assertNotIn("hot_wins_vs_duckdb_best_setup", out["summary"]["trajectdb"])
        self.assertNotIn(cp.SAME_DESIGN_SETUP, out["queries"][0])
        self.assertIs(out["config"]["duckdb_same_design"], False)


class IntervalWinNeedsABestSetupWin(unittest.TestCase):
    def test_a_median_win_with_a_minimum_loss_is_not_counted(self):
        # TrajectDB's median hot time is a third of DuckDB's, so the interval of the median ratio
        # lies below 1. One DuckDB hot run is faster than every TrajectDB run, so the query is not
        # a best-setup hot win, and the interval count must not count it either.
        tries = cp.MIN_HOT_RUNS_FOR_CI + 1
        duck_runs = {"tpch.duckdb": [40.0, 1.0] + [30.0] * (tries - 2),
                     "tpch_same_design.duckdb": [40.0] + [31.0] * (tries - 1)}
        query = {"index": 1, "id": "Q01", "sql": "SELECT 1", "rows": [[1, 2.5]], "row_count": 1,
                 "runs_ms": [10.0] * tries, "cold_ms": 10.0, "hot_min_ms": 10.0}
        with tempfile.TemporaryDirectory() as tmp:
            tdb_json = Path(tmp) / "tdb.json"
            tdb_json.write_text(json.dumps({"queries": [query]}), encoding="utf-8")
            out_json = Path(tmp) / "out.json"
            argv = ["check_tpch_parity.py", "--tdb-json", str(tdb_json), "--parquet-dir", tmp,
                    "--out-json", str(out_json), "--bench-duckdb", "--tries", str(tries)]
            stub = types.ModuleType("duckdb")
            stub.__version__ = "stub"
            # Only the provenance block connects; its settings read as null.
            stub.connect = lambda *_a, **_k: _StubConnection([])
            with mock.patch.dict(sys.modules, {"duckdb": stub}), \
                    mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(cp, "load_duckdb_from_parquet", return_value=(1.0, 100)), \
                    mock.patch.object(cp, "time_duckdb_query",
                                      side_effect=lambda mod, path, sql, n: (duck_runs[path.name], [[1, 2.5]])):
                rc = cp.main()
            out = json.loads(out_json.read_text(encoding="utf-8"))
        self.assertEqual(rc, 0)
        interval = out["queries"][0]["hot_median_ratio_vs_duckdb_best_setup"]
        self.assertEqual(interval["setup"], cp.DEFAULT_SETUP)
        self.assertLess(interval["ci95"][1], 1.0)
        summary = out["summary"]["trajectdb"]
        self.assertEqual(summary["hot_wins_vs_duckdb_best_setup"], 0)
        self.assertEqual(summary["hot_wins_vs_duckdb_best_setup_ci95"], 0)
        self.assertEqual(summary["cold_wins_vs_duckdb_best_setup"], 1)


class QgenCommentLines(unittest.TestCase):
    # `qgen` output for Q15 starts with a seed banner and the template header. This copy also has
    # a comment line before the SELECT and a comment-only piece after the last statement.
    Q15 = ("-- using 7 as a seed to the RNG\n"
           "-- $ID$\n"
           "-- TPC-H/TPC-R Top Supplier Query (Q15)\n"
           "\n"
           "create view revenue0 (supplier_no, total_revenue) as\n"
           "\tselect l_suppkey, sum(l_extendedprice) from lineitem group by l_suppkey;\n"
           "\n"
           "-- the query\n"
           "select s_suppkey, total_revenue from supplier, revenue0;\n"
           "\n"
           "drop view revenue0;\n"
           "-- end of file\n")

    def test_strip_leading_comments(self):
        self.assertEqual(cp.strip_leading_comments("-- a\n\n  -- b\n create view v as select 1"),
                         "create view v as select 1")
        self.assertEqual(cp.strip_leading_comments("-- only a comment\n"), "")
        self.assertEqual(cp.strip_leading_comments("SELECT 1 -- trailing"), "SELECT 1 -- trailing")

    def test_q15_with_comment_lines_runs_on_a_writable_connection(self):
        opened: list[bool] = []
        executed: list[str] = []

        class Cursor:
            def __init__(self, sql):
                self.sql = sql

            def fetchall(self):
                return [(7, 1.5)] if "from supplier, revenue0" in self.sql else []

        class Connection:
            def execute(self, sql):
                executed.append(sql)
                return Cursor(sql)

            def close(self):
                pass

        def connect(path, read_only=False):
            opened.append(read_only)
            return Connection()

        stub = types.SimpleNamespace(connect=connect)
        runs, rows = cp.time_duckdb_query(stub, Path("tpch.duckdb"), self.Q15, 2)
        # A read-only connection would refuse `create view`.
        self.assertEqual(opened, [False])
        self.assertEqual(rows, [[7, 1.5]])
        self.assertEqual(len(runs), 2)
        # Three statements per run; the comment-only piece is not sent.
        self.assertEqual(len(executed), 6)
        self.assertTrue(all(cp.strip_leading_comments(sql) for sql in executed))

    def test_fair_protocol_opens_q15_with_comment_lines_writable(self):
        self.assertTrue(cp.sql_creates_view(self.Q15))
        self.assertFalse(cp.sql_creates_view("-- create view\nselect 1"))

    def test_fair_protocol_fetches_the_select_behind_a_comment_line(self):
        executed: list[str] = []

        class Cursor:
            def __init__(self, sql):
                self.sql = sql

            def fetch_arrow_table(self):
                return ("arrow", self.sql)

        class Connection:
            def execute(self, sql):
                executed.append(sql)
                return Cursor(sql)

        table = cp.exec_duckdb_query_arrow(Connection(), self.Q15, "fetch_arrow_table")
        # The table comes from the SELECT, which follows a `--` line in its piece.
        self.assertIsNotNone(table)
        self.assertEqual(table[0], "arrow")
        self.assertIn("from supplier, revenue0", table[1])
        # Three statements; the comment-only piece is not sent.
        self.assertEqual(len(executed), 3)
        self.assertTrue(all(cp.strip_leading_comments(sql) for sql in executed))


_JITTER = (-1.0, -0.75, -0.5, -0.25, 0.0, 0.25, 0.5, 0.75, 1.0)


def _around(center, jitter=_JITTER):
    return [center + j for j in jitter]


def _classify(tdb, duck, **kw):
    return cp.classify_samples(tdb, duck, **kw)


class WinTieLossClassifier(unittest.TestCase):
    def test_one_percent_faster_is_a_tie(self):
        # 1.01x: TrajectDB median 100 ms, DuckDB 101 ms, tight samples.
        res = _classify(_around(100.0), _around(101.0))
        self.assertEqual(res["verdict"], "tie", res)
        self.assertAlmostEqual(res["speedup_geomean"], 1.01, places=4)

    def test_0994x_is_a_tie_not_a_loss(self):
        # 0.994x: TrajectDB 0.6% slower is inside the 5% floor.
        res = _classify(_around(100.6), _around(100.0))
        self.assertEqual(res["verdict"], "tie", res)
        self.assertLess(res["speedup_geomean"], 1.0)

    def test_clear_win(self):
        res = _classify(_around(50.0, tuple(j * 2 for j in _JITTER)), _around(100.0, tuple(j * 2 for j in _JITTER)))
        self.assertEqual(res["verdict"], "win", res)
        self.assertEqual(res["trajectdb_median_ms"], 50.0)
        self.assertEqual(res["duckdb_median_ms"], 100.0)

    def test_verdict_is_the_documentation_gate_rule(self):
        # The harness and scripts/check_docs_site.py must never disagree about a query.
        noisy = (0.0, -40.0, 40.0, -20.0, 20.0, -10.0, 10.0, -30.0, 30.0)
        cases = [
            (_around(100.0), _around(101.0)),
            (_around(50.0, tuple(j * 2 for j in _JITTER)), _around(100.0, tuple(j * 2 for j in _JITTER))),
            (_around(100.0, noisy), _around(102.0, noisy)),
        ]
        for tdb, duck in cases:
            res = _classify(tdb, duck)
            self.assertIsNotNone(cp._GATE)
            self.assertEqual(res["verdict"], cp._GATE.significance_verdict(tdb, duck))

    def test_clear_loss(self):
        res = _classify(_around(100.0, tuple(j * 2 for j in _JITTER)), _around(50.0, tuple(j * 2 for j in _JITTER)))
        self.assertEqual(res["verdict"], "loss", res)

    def test_noisy_small_difference_is_unstable(self):
        noisy = (0.0, -40.0, 40.0, -20.0, 20.0, -10.0, 10.0, -30.0, 30.0)
        res = _classify(_around(100.0, noisy), _around(102.0, noisy))
        self.assertEqual(res["verdict"], "unstable", res)

    def test_large_difference_inside_the_noise_is_not_a_win(self):
        # 10% faster, but the samples overlap so much that the permutation test does not
        # confirm the difference at the 1% level.
        noisy = (0.0, -60.0, 60.0, -45.0, 45.0, -30.0, 30.0, -15.0, 15.0)
        res = _classify(_around(100.0, noisy), _around(110.0, noisy))
        self.assertNotEqual(res["verdict"], "win", res)

    def test_too_few_samples(self):
        res = _classify([10.0, 11.0], [20.0, 21.0])
        self.assertEqual(res["verdict"], "insufficient_samples")
        res = _classify(_around(10.0), _around(20.0), min_samples=10)
        self.assertEqual(res["verdict"], "insufficient_samples")

    def test_verdict_is_reproducible(self):
        noisy = (0.0, -40.0, 40.0, -20.0, 20.0, -10.0, 10.0, -30.0, 30.0)
        a = _classify(_around(100.0, noisy), _around(104.0, noisy))
        b = _classify(_around(100.0, noisy), _around(104.0, noisy))
        self.assertEqual(a, b)


class Q11FractionAndInvalidQueries(unittest.TestCase):
    def test_q11_fraction_must_scale_with_sf(self):
        self.assertTrue(cp.q11_fraction_is_valid({"q11_fraction": 1e-05}, 10.0))
        self.assertFalse(cp.q11_fraction_is_valid({"q11_fraction": 0.0001}, 10.0))
        self.assertTrue(cp.q11_fraction_is_valid({"id": "Q01"}, 10.0))
        self.assertFalse(cp.q11_fraction_is_valid({"q11_fraction": 1e-05}, None))

    def test_parity_failure_and_wrong_q11_are_invalid(self):
        samples = {"hot": (_around(10.0), _around(20.0)), "cold": (_around(10.0), _around(20.0))}
        bad = cp.query_verdicts("Q03", False, True, samples, min_samples=5)
        self.assertEqual(bad["hot"]["verdict"], "invalid")
        self.assertEqual(bad["cold"]["verdict"], "invalid")
        q11 = cp.query_verdicts("Q11", True, False, samples, min_samples=5)
        self.assertIn("Q11", q11["hot"]["reason"])
        good = cp.query_verdicts("Q03", True, True, samples, min_samples=5)
        self.assertEqual(good["hot"]["verdict"], "win")

    def test_significance_block_follows_the_schema_layout(self):
        five = {"hot": (_around(10.0)[:5], _around(20.0)[:5]), "cold": ([10.0], [20.0])}
        block = cp.significance_block(
            [("Q01", True, five), ("Q11", False, five)], 5, {"hot": "h", "cold": "c"}
        )
        # Cold has one sample per engine, below the schema's 5: that phase is left out.
        self.assertEqual(sorted(block), ["hot"])
        self.assertEqual(block["hot"]["config"], "h")
        self.assertEqual(
            block["hot"]["queries"][1],
            {"id": "Q11", "parity_ok": False, "trajectdb_ms": _around(10.0)[:5], "comparator_ms": _around(20.0)[:5]},
        )
        self.assertEqual(cp.significance_block([], 5, {"hot": "h", "cold": "c"}), {})


class HeadlineClaims(unittest.TestCase):
    def test_undefeated_allows_ties_but_not_losses(self):
        counts = cp.count_verdicts(["win"] * 20 + ["tie"] * 2)
        claims = cp.claims_from_counts(counts, 22)
        self.assertTrue(claims["undefeated_supported"])
        self.assertFalse(claims["all_wins_supported"])
        self.assertEqual(claims["significant_wins"], 20)
        self.assertEqual(claims["ties"], 2)

    def test_one_loss_blocks_undefeated(self):
        claims = cp.claims_from_counts(cp.count_verdicts(["win"] * 21 + ["loss"]), 22)
        self.assertFalse(claims["undefeated_supported"])
        self.assertEqual(claims["significant_losses"], 1)

    def test_unstable_insufficient_or_invalid_block_undefeated(self):
        for other in ("unstable", "insufficient_samples", "invalid"):
            claims = cp.claims_from_counts(cp.count_verdicts(["win"] * 21 + [other]), 22)
            self.assertFalse(claims["undefeated_supported"], other)

    def test_n_of_n_needs_n_significant_wins(self):
        claims = cp.claims_from_counts(cp.count_verdicts(["win"] * 22), 22)
        self.assertTrue(claims["all_wins_supported"])
        self.assertTrue(claims["undefeated_supported"])
        self.assertFalse(cp.claims_from_counts(cp.count_verdicts([]), 0)["undefeated_supported"])

    def test_summary_records_rule_and_interleaving(self):
        v = {"hot": {"verdict": "win"}, "cold": {"verdict": "tie"}}
        s = cp.summarize_verdicts([v, v], min_samples=5, duckdb_cold_trials=5, tdb_cold_runs=5)
        self.assertEqual(s["min_samples"], 5)
        self.assertEqual(s["duckdb_cold_trials"], 5)
        self.assertEqual(s["hot"]["win"], 2)
        self.assertEqual(s["cold"]["tie"], 2)
        self.assertIs(s["engines_interleaved"], False)
        self.assertIn("Hot-min is shown for display only", s["decision_rule"])
        self.assertTrue(s["claims"]["cold"]["undefeated_supported"])
        self.assertFalse(s["claims"]["cold"]["all_wins_supported"])


class ExtraColdRuns(unittest.TestCase):
    def _write(self, tmp, name, payload):
        p = Path(tmp) / name
        p.write_text(json.dumps(payload), encoding="utf-8")
        return p

    def test_collects_first_tries_from_each_run(self):
        queries = [{"id": "Q01", "sql": "SELECT 1"}, {"id": "Q02", "sql": "SELECT 2"}]
        with tempfile.TemporaryDirectory() as tmp:
            a = self._write(tmp, "a.json", {"query_cache_hits": 0, "queries": [
                {"id": "Q01", "sql": "SELECT 1", "cold_ms": 5.0},
                {"id": "Q02", "sql": "SELECT 2", "cold_ms": 7.0},
            ]})
            b = self._write(tmp, "b.json", {"query_cache_hits": 0, "queries": [
                {"id": "Q01", "sql": "SELECT 1", "cold_ms": 6.0},
                {"id": "Q02", "sql": "SELECT 2", "cold_ms": 8.0},
            ]})
            got = cp.load_extra_cold_runs([a, b], queries)
        self.assertEqual(got, {"Q01": [5.0, 6.0], "Q02": [7.0, 8.0]})

    def test_rejects_different_sql_cache_hits_or_missing_query(self):
        queries = [{"id": "Q11", "sql": "SELECT frac"}]
        with tempfile.TemporaryDirectory() as tmp:
            other_sql = self._write(tmp, "s.json", {"queries": [{"id": "Q11", "sql": "SELECT old", "cold_ms": 1.0}]})
            hits = self._write(tmp, "h.json", {"query_cache_hits": 3, "queries": [{"id": "Q11", "sql": "SELECT frac", "cold_ms": 1.0}]})
            missing = self._write(tmp, "m.json", {"queries": []})
            for p in (other_sql, hits, missing):
                with self.assertRaises(ValueError, msg=str(p)):
                    cp.load_extra_cold_runs([p], queries)


class _StubCursor:
    def __init__(self, rows):
        self._rows = rows

    def fetchall(self):
        return self._rows


class _StubConnection:
    """Records SQL; DESCRIBE reports one DECIMAL and one BIGINT column for every table."""

    def __init__(self, log):
        self._log = log

    def execute(self, sql):
        self._log.append(sql)
        if sql.startswith("DESCRIBE"):
            return _StubCursor([("x_price", "DECIMAL(15,2)", "YES"), ("x_key", "BIGINT", "YES")])
        return _StubCursor([])

    def close(self):
        pass


class DuckdbDecimalAsDouble(unittest.TestCase):
    def test_decimal_columns_are_cast_to_double(self):
        sql = cp.duckdb_table_select(
            "/d/lineitem.parquet",
            [
                ("l_orderkey", "BIGINT"),
                ("l_quantity", "DECIMAL(15,2)"),
                ("l_shipdate", "DATE"),
                ("l_extendedprice", "decimal(15,2)"),
            ],
        )
        self.assertEqual(
            sql,
            'SELECT * REPLACE (CAST("l_quantity" AS DOUBLE) AS "l_quantity", '
            'CAST("l_extendedprice" AS DOUBLE) AS "l_extendedprice") '
            "FROM read_parquet('/d/lineitem.parquet')",
        )

    def test_without_decimal_columns_parquet_types_are_kept(self):
        plain = "SELECT * FROM read_parquet('/d/nation.parquet')"
        self.assertEqual(cp.duckdb_table_select("/d/nation.parquet", []), plain)
        self.assertEqual(cp.duckdb_table_select("/d/nation.parquet", [("n_name", "VARCHAR")]), plain)

    def test_load_casts_decimals_only_when_asked(self):
        with tempfile.TemporaryDirectory() as tmp:
            for tbl in cp.TPCH_TABLES:
                (Path(tmp) / f"{tbl}.parquet").write_bytes(b"")
            for decimal_as_double in (False, True):
                log = []
                stub = types.ModuleType("duckdb")
                stub.connect = lambda *_a, **_k: _StubConnection(log)
                with mock.patch.dict(sys.modules, {"duckdb": stub}):
                    cp.load_duckdb_from_parquet(
                        Path(tmp), Path(tmp) / "tpch.duckdb", decimal_as_double=decimal_as_double
                    )
                creates = [s for s in log if s.startswith("CREATE TABLE")]
                self.assertEqual(len(creates), len(cp.TPCH_TABLES))
                if decimal_as_double:
                    for sql in creates:
                        self.assertIn('REPLACE (CAST("x_price" AS DOUBLE) AS "x_price")', sql)
                        self.assertNotIn('"x_key"', sql)
                else:
                    self.assertFalse(any(s.startswith("DESCRIBE") for s in log))
                    for sql in creates:
                        self.assertNotIn("REPLACE", sql)

    def test_setting_is_recorded_in_the_run_config(self):
        asked = argparse.Namespace(drop_os_caches=False, bench_duckdb=True, tries=3, duckdb_decimal_as_double=True)
        self.assertIs(cp.build_run_config({}, asked, 0)["duckdb_decimal_as_double"], True)
        default = argparse.Namespace(drop_os_caches=False, bench_duckdb=True, tries=3)
        self.assertIs(cp.build_run_config({}, default, 0)["duckdb_decimal_as_double"], False)


_ROOT = Path(__file__).resolve().parents[2]


def _docs_gate():
    """scripts/check_docs_site.py, whose schema check validates committed result files."""
    scripts = _ROOT / "scripts"
    if str(scripts) not in sys.path:
        sys.path.insert(0, str(scripts))
    spec = importlib.util.spec_from_file_location("check_docs_site", scripts / "check_docs_site.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class ProvenanceRecorded(unittest.TestCase):
    HOST = {
        "cpu_model": "Neoverse-V2", "nproc": 16, "mem_total_kib": 65_000_000,
        "kernel": "6.8.0", "machine_type": "c4a-standard-16", "zone": "europe-west3-a",
    }
    INVOCATION = {
        "argv": ["tpch_bench", "--data-dir", "~/tpch"], "binary_name": "tpch_bench",
        "binary_sha256": "ab" * 32, "git_sha": "c" * 40, "build_profile": "release opt-level 3",
        "debug_assertions": False,
    }

    def _setup(self, tmp):
        pq = Path(tmp) / "pq"
        for tbl in cp.TPCH_TABLES:
            (pq / tbl).mkdir(parents=True)
            (pq / tbl / "part-0.parquet").write_bytes(tbl.encode())
        tdb_json = Path(tmp) / "tdb.json"
        tdb_json.write_bytes(b"{}")
        args = argparse.Namespace(
            tdb_json=tdb_json, tdb_cold_json=[], parquet_dir=pq,
            drop_os_caches=True, bench_duckdb=True,
        )
        tdb = {
            "query_cache_hits": 0,
            "config": {"drop_os_caches": True, "cache_clear_mode": "per_query"},
            "invocation": dict(self.INVOCATION),
        }
        return args, tdb

    def _provenance(self, tdb, args, cold_runs=()):
        return cp.tpch_provenance(
            tdb, args, cold_runs=list(cold_runs),
            comparator={"name": "duckdb", "version": "2.0.1", "settings": {"threads": "16"}},
            argv=["check_tpch_parity.py", "--parquet-dir", "/home/alice/pq", "--x", "gs://my-bucket/p"],
            # The harness checkout is at the commit the binary was built from.
            git=("c" * 40, False), host=dict(self.HOST),
        )

    def _schema_errors(self, prov):
        schema = json.loads((_ROOT / "benchmarks/schema/bench_result_v2.json").read_text(encoding="utf-8"))
        return list(_docs_gate().schema_errors({"provenance": prov}, schema))

    def test_combined_report_records_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, tdb = self._setup(tmp)
            prov = self._provenance(tdb, args)
            # tpch_bench hides home directories only; the checker also hides bucket names.
            tdb["invocation"]["argv"] = ["tpch_bench", "--parquet-dir", "/home/alice/pq", "gs://my-bucket/x"]
            self.assertEqual(
                self._provenance(tdb, args)["argv"]["tpch_bench"],
                ["tpch_bench", "--parquet-dir", "~/pq", "gs://<bucket>/x"],
            )
        self.assertEqual(self._schema_errors(prov), [])
        self.assertEqual(
            prov["argv"]["check_tpch_parity"],
            ["check_tpch_parity.py", "--parquet-dir", "~/pq", "--x", "gs://<bucket>/p"],
        )
        self.assertEqual(prov["argv"]["tpch_bench"], self.INVOCATION["argv"])
        self.assertEqual(prov["binaries"], [{
            "role": "tpch_bench", "name": "tpch_bench", "sha256": "ab" * 32,
            "git_sha": "c" * 40, "build_profile": "release opt-level 3", "debug_assertions": False,
        }])
        # The profile is the one the binary recorded; there is no typed override.
        self.assertEqual(prov["build_profile"], "release opt-level 3")
        self.assertEqual(prov["binary_problems"], [])
        self.assertEqual(prov["comparators"][0]["version"], "2.0.1")
        self.assertEqual(
            prov["protocol"]["trajectdb"],
            {"restart_before_cold": False, "os_cache_drop": True, "internal_caches_cleared": ["block_cache"]},
        )
        self.assertEqual(
            prov["protocol"]["duckdb"],
            {"restart_before_cold": False, "os_cache_drop": True, "internal_caches_cleared": ["buffer_pool"]},
        )
        self.assertEqual(prov["result_cache_hits"], {"trajectdb": {"queries": 0}})
        datasets = {d["name"]: d["sha256"] for d in prov["datasets"]}
        self.assertEqual(len(datasets), 1 + len(cp.TPCH_TABLES))
        self.assertEqual(datasets["tpch_bench_json"], hashlib.sha256(b"{}").hexdigest())
        self.assertEqual(
            datasets["parquet/lineitem/part-0.parquet"], hashlib.sha256(b"lineitem").hexdigest()
        )

    def test_run_without_recorded_facts_fails_the_schema(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, tdb = self._setup(tmp)
            del tdb["invocation"]
            # A further cold run that did not drop the page cache: the protocol is not one protocol.
            cold = {"query_cache_hits": 0, "config": {"drop_os_caches": False, "cache_clear_mode": "per_query"}}
            prov = self._provenance(tdb, args, [cold])
        errors = "\n".join(self._schema_errors(prov))
        self.assertIn("$.provenance.build_profile: expected string", errors)
        self.assertIn("$.provenance.binaries: needs at least 1 items", errors)
        self.assertIn("$.provenance.protocol.trajectdb.os_cache_drop: expected boolean", errors)
        self.assertEqual(prov["result_cache_hits"], {"trajectdb": {"queries": 0, "cold_run_1": 0}})

    def test_result_digest_ignores_row_order_only(self):
        import datetime
        import decimal

        rows = [[1, "BRAND#12", 0.5], [2, None, datetime.date(1995, 3, 15)], [3, "x", decimal.Decimal("1.25")]]
        digest = cp.rows_digest(rows)
        self.assertEqual(len(digest), 64)
        self.assertEqual(cp.rows_digest(list(reversed(rows))), digest)
        # Normalized the same way as the parity check: Decimal as float, dates as ISO strings.
        self.assertEqual(cp.rows_digest([[3, "x", 1.25], [1, "BRAND#12", 0.5], [2, None, "1995-03-15"]]), digest)
        self.assertNotEqual(cp.rows_digest([[1, "BRAND#12", 0.5000001], rows[1], rows[2]]), digest)
        self.assertNotEqual(cp.rows_digest(rows[:2]), digest)
        self.assertNotEqual(cp.rows_digest([]), digest)

    def _assert_rejected(self, prov, reason):
        """`prov` names no binary and no build profile, says why, and fails the schema."""
        self.assertEqual(prov["binaries"], [])
        self.assertIsNone(prov["build_profile"])
        self.assertTrue(any(reason in p for p in prov["binary_problems"]), prov["binary_problems"])
        errors = "\n".join(self._schema_errors(prov))
        self.assertIn("$.provenance.binaries: needs at least 1 items", errors)
        self.assertIn("$.provenance.build_profile: expected string", errors)

    def test_build_profile_comes_from_the_binaries(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, tdb = self._setup(tmp)
            # A binary that records no profile: no profile is recorded, so the report is refused.
            del tdb["invocation"]["build_profile"]
            self._assert_rejected(self._provenance(tdb, args), "--tdb-json: no build_profile")
            # Runs from binaries built with different profiles are not one build.
            args, tdb = self._setup(tmp + "/second")
            cold = {"invocation": dict(self.INVOCATION, build_profile="debug opt-level 0", binary_sha256="ef" * 32)}
            prov = self._provenance(tdb, args, [cold])
        self._assert_rejected(prov, "different build profiles")
        self._assert_rejected(prov, "2 different binaries")

    def test_every_run_must_identify_its_binary(self):
        # The main run's binary recorded nothing, while a further cold run did: the hot samples
        # and the first cold samples came from an unidentified binary, so nothing is recorded.
        with tempfile.TemporaryDirectory() as tmp:
            args, tdb = self._setup(tmp)
            del tdb["invocation"]
            prov = self._provenance(tdb, args, [{"invocation": dict(self.INVOCATION)}])
            self._assert_rejected(prov, "--tdb-json: no invocation block")
            self.assertNotIn("tpch_bench", prov["argv"])
            self.assertIn("tpch_bench_cold_run_1", prov["argv"])
            # The same with a null binary hash in the main run.
            args, tdb = self._setup(tmp + "/null-sha")
            tdb["invocation"]["binary_sha256"] = None
            prov = self._provenance(tdb, args, [{"invocation": dict(self.INVOCATION)}])
            self._assert_rejected(prov, "--tdb-json: no binary_sha256")
            # A further cold run that recorded no argv.
            args, tdb = self._setup(tmp + "/no-argv")
            cold_inv = dict(self.INVOCATION)
            del cold_inv["argv"]
            prov = self._provenance(tdb, args, [{"invocation": cold_inv}])
            self._assert_rejected(prov, "--tdb-cold-json #1: no argv")

    def test_runs_with_different_binaries_are_not_pooled(self):
        with tempfile.TemporaryDirectory() as tmp:
            args, tdb = self._setup(tmp)
            cold = {"invocation": dict(self.INVOCATION, binary_sha256="ef" * 32)}
            prov = self._provenance(tdb, args, [cold])
            self._assert_rejected(prov, "2 different binaries")
            # The same binary in every run, with the same cold protocol, is one binary entry.
            args, tdb = self._setup(tmp + "/same")
            same = {"query_cache_hits": 0, "config": dict(tdb["config"]), "invocation": dict(self.INVOCATION)}
            prov = self._provenance(tdb, args, [same])
        self.assertEqual(prov["binary_problems"], [])
        self.assertEqual([b["sha256"] for b in prov["binaries"]], ["ab" * 32])
        self.assertEqual(self._schema_errors(prov), [])

    def test_binary_must_be_built_from_the_harness_commit(self):
        # build.rs records HEAD, not uncommitted edits: a binary built at another commit, or
        # with no recorded commit, is not tied to the source the harness commit names.
        with tempfile.TemporaryDirectory() as tmp:
            args, tdb = self._setup(tmp)
            tdb["invocation"]["git_sha"] = "e" * 40
            self._assert_rejected(self._provenance(tdb, args), "binary built from commit " + "e" * 40)
            args, tdb = self._setup(tmp + "/unknown")
            tdb["invocation"]["git_sha"] = None
            self._assert_rejected(self._provenance(tdb, args), "--tdb-json: no build commit")

    def test_main_writes_the_provenance_block(self):
        class _SettingsConnection:
            def execute(self, sql):
                return _StubCursor([("4",)] if "current_setting" in sql else [])

            def close(self):
                pass

        with tempfile.TemporaryDirectory() as tmp:
            tdb_json = Path(tmp) / "tdb.json"
            tdb_json.write_text(json.dumps({
                "queries": [],
                "query_cache_hits": 0,
                "config": {"drop_os_caches": False, "cache_clear_mode": "per_query"},
                "invocation": dict(self.INVOCATION),
            }), encoding="utf-8")
            out_json = Path(tmp) / "out.json"
            argv = [
                "check_tpch_parity.py",
                "--tdb-json", str(tdb_json),
                "--parquet-dir", tmp,
                "--out-json", str(out_json),
                "--min-samples", "5",
            ]
            stub = types.ModuleType("duckdb")
            stub.__version__ = "stub"
            stub.connect = lambda *_a, **_k: _SettingsConnection()
            # The harness checkout is at the commit the binary records.
            with mock.patch.dict(sys.modules, {"duckdb": stub}), \
                    mock.patch.object(sys, "argv", argv), \
                    mock.patch.object(cp, "git_state", return_value=("c" * 40, False)), \
                    mock.patch.object(cp, "load_duckdb_from_parquet", return_value=(0.0, 0)):
                rc = cp.main()
            self.assertEqual(rc, 0)
            prov = json.loads(out_json.read_text(encoding="utf-8"))["provenance"]
        self.assertEqual(prov["comparators"], [{
            "name": "duckdb", "version": "stub",
            "settings": {"threads": "4", "memory_limit": "4", "decimal_as_double": False},
        }])
        self.assertEqual(prov["binaries"][0]["sha256"], "ab" * 32)
        self.assertEqual(prov["build_profile"], "release opt-level 3")
        self.assertEqual(prov["argv"]["tpch_bench"], self.INVOCATION["argv"])
        self.assertIn("--min-samples", prov["argv"]["check_tpch_parity"])
        self.assertEqual(prov["binary_problems"], [])
        self.assertEqual(prov["git_sha"], "c" * 40)
        self.assertEqual(prov["datasets"][0]["name"], "tpch_bench_json")
        self.assertEqual(prov["result_cache_hits"], {"trajectdb": {"queries": 0}})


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
        summary = cp.summarize_fair_verdicts([cp.VERDICT_WIN] * 22)
        self.assertEqual(summary["wins"], 22)
        self.assertIs(summary["undefeated"], True)

    def test_one_inconclusive_is_not_undefeated(self):
        summary = cp.summarize_fair_verdicts([cp.VERDICT_WIN] * 21 + [cp.VERDICT_INCONCLUSIVE])
        self.assertEqual((summary["wins"], summary["inconclusive"], summary["losses"]), (21, 1, 0))
        self.assertIs(summary["undefeated"], False)

    def test_invalid_parity_is_never_a_win(self):
        summary = cp.summarize_fair_verdicts([cp.VERDICT_WIN] * 21 + [cp.VERDICT_INVALID])
        self.assertEqual(summary["invalid"], 1)
        self.assertIs(summary["undefeated"], False)

    def test_a_query_subset_is_not_undefeated(self):
        summary = cp.summarize_fair_verdicts([cp.VERDICT_WIN] * 21)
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
        summary = cp.summarize_fair_verdicts([block["verdict"]] * 22)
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
