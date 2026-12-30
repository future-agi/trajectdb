#!/usr/bin/env python3
"""Unit regression tests for sandbox K8s manifests, shadow verifier, harness, benchmarks, and chaos tools."""

from __future__ import annotations

import collections
import contextlib
import importlib.util
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import types
import unittest
import uuid
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest import mock

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_module(name: str, rel_path: str):
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestSandboxK8sManifestsHardening(unittest.TestCase):
    def test_k8s_sandbox_readonly2_networkpolicy_and_cronjob_metrics_script(self):
        ch_xml = (REPO_ROOT / "deploy/k8s-sandbox/clickhouse-sandbox.yaml").read_text(encoding="utf-8")
        self.assertIn("<readonly>2</readonly>", ch_xml)
        self.assertIn("<constraints>", ch_xml)
        self.assertEqual(ch_xml.count("<min>1</min>"), 3)

        ns_docs = list(yaml.safe_load_all((REPO_ROOT / "deploy/k8s-sandbox/namespace.yaml").read_text(encoding="utf-8")))
        netpol = next(d for d in ns_docs if isinstance(d, dict) and d.get("kind") == "NetworkPolicy")
        egress_ports = [p["port"] for rule in netpol["spec"]["egress"] for p in rule.get("ports", [])]
        ingress_ports = [p["port"] for rule in netpol["spec"]["ingress"] for p in rule.get("ports", [])]
        self.assertIn(9091, egress_ports)
        self.assertIn(9091, ingress_ports)

        cj = list(yaml.safe_load_all((REPO_ROOT / "deploy/k8s-sandbox/shadow-diff-cronjob.yaml").read_text(encoding="utf-8")))
        cron = next(d for d in cj if isinstance(d, dict) and d.get("kind") == "CronJob")
        script_sh = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["args"][0]
        py_src = script_sh.split("<<'PY'\n", 1)[1].split("\nPY", 1)[0]
        py_src = "\n".join(line[18:] if line.startswith(" " * 18) else line for line in py_src.splitlines())

        with tempfile.TemporaryDirectory() as td:
            rep = Path(td) / "report.json"
            prom = Path(td) / "metrics.prom"
            rep.write_text(
                json.dumps(
                    {
                        "parity_ok": False,
                        "checks": {
                            "c1": {"ok": True},
                            "c2": {"ok": True},
                            "c3": {"ok": True},
                            "c4": {"ok": False},
                            "c5": {"ok": False},
                            "c6": {"ok": False},
                        },
                    }
                ),
                encoding="utf-8",
            )
            env = dict(os.environ, PROMETHEUS_PUSHGATEWAY_URL="http://127.0.0.1:1")
            res = subprocess.run(
                [sys.executable, "-c", py_src, str(rep), str(prom), "2"],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            prom_txt = prom.read_text(encoding="utf-8")
            self.assertIn('trajectdb_sandbox_shadow_diff_checks_total{namespace="trajectdb-sandbox"} 6', prom_txt)
            self.assertIn('trajectdb_sandbox_shadow_diff_passed_total{namespace="trajectdb-sandbox"} 3', prom_txt)
            self.assertIn('trajectdb_sandbox_shadow_diff_mismatches_total{namespace="trajectdb-sandbox"} 3', prom_txt)
            self.assertIn("WARNING: failed to push shadow-diff metrics", res.stderr)

    def test_sandbox_soak_job_yaml_passes_skip_native_tcp_for_embedded_slim_image(self):
        docs = list(yaml.safe_load_all((REPO_ROOT / "deploy/k8s-sandbox/sandbox-soak-job.yaml").read_text(encoding="utf-8")))
        cm = next(d for d in docs if isinstance(d, dict) and d.get("kind") == "ConfigMap")
        job = next(d for d in docs if isinstance(d, dict) and d.get("kind") == "Job")
        data = cm["data"]
        self.assertEqual(data.get("SOAK_MODE"), "embedded")
        self.assertEqual(data.get("SOAK_SKIP_NATIVE_TCP"), "true")

        args_script = job["spec"]["template"]["spec"]["containers"][0]["args"][0]
        self.assertIn("--skip-native-tcp", args_script)

        # Execute the embedded shell command with a stub python harness to prove default config passes --skip-native-tcp
        with tempfile.TemporaryDirectory() as td:
            stub = Path(td) / "run_full_sandbox_validation.py"
            out_argv = Path(td) / "argv.json"
            stub.write_text(
                f"import json, sys; open({str(out_argv)!r}, 'w').write(json.dumps(sys.argv[1:]))\n",
                encoding="utf-8",
            )
            work_dir = Path(td) / "work"
            adapted = (
                args_script.replace("/opt/trajectdb/sandbox/run_full_sandbox_validation.py", str(stub))
                .replace("/work", str(work_dir))
            )
            env_default = {**os.environ, **{k: str(v) for k, v in data.items()}}
            subprocess.run(["/bin/sh", "-eu", "-c", adapted], env=env_default, check=True, capture_output=True)
            argv_default = json.loads(out_argv.read_text(encoding="utf-8"))
            self.assertIn("--skip-native-tcp", argv_default)

            # And setting SOAK_SKIP_NATIVE_TCP=false omits --skip-native-tcp for custom images with clickhouse-driver
            env_with_tcp = dict(env_default, SOAK_SKIP_NATIVE_TCP="false")
            subprocess.run(["/bin/sh", "-eu", "-c", adapted], env=env_with_tcp, check=True, capture_output=True)
            argv_with_tcp = json.loads(out_argv.read_text(encoding="utf-8"))
            self.assertNotIn("--skip-native-tcp", argv_with_tcp)

    def test_sandbox_soak_job_cluster_mode_polls_every_shard_pod(self):
        def documents(name):
            text = (REPO_ROOT / "deploy" / "k8s-sandbox" / name).read_text(encoding="utf-8")
            return [d for d in yaml.safe_load_all(text) if d]

        docs = {d["kind"]: d for d in documents("sandbox-soak-job.yaml")}
        (container,) = docs["Job"]["spec"]["template"]["spec"]["containers"]
        (values,) = documents("trajectdb-values-sandbox.yaml")

        def argv(**settings):
            with tempfile.TemporaryDirectory() as td:
                stub, out = Path(td) / "harness.py", Path(td) / "argv.json"
                stub.write_text(f"import json, sys; json.dump(sys.argv[1:], open({str(out)!r}, 'w'))\n", encoding="utf-8")
                script = container["args"][0].replace("/opt/trajectdb/sandbox/run_full_sandbox_validation.py", str(stub))
                env = {**os.environ, **docs["ConfigMap"]["data"], "SOAK_MODE": "cluster", **settings}
                command = [*container["command"], script.replace("/work", f"{td}/work")]
                subprocess.run(command, env=env, check=True, capture_output=True)
                return json.loads(out.read_text(encoding="utf-8"))

        args = argv()
        urls = args[args.index("--cluster-health-url") + 1].split(",")
        # The coordinator Service would mix several processes and never show a shard.
        self.assertEqual(urls, [
            f"http://trajectdb-sandbox-shard-{i}.trajectdb-sandbox-shards.trajectdb-sandbox.svc.cluster.local:8081"
            for i in range(values["shards"]["replicas"])
        ])
        self.assertNotIn("--skip-rss-check", args)
        self.assertIn("--skip-rss-check", argv(SOAK_SKIP_RSS_CHECK="true"))
        # The embedded run always measures its own process, and the harness refuses the switch there.
        self.assertNotIn("--skip-rss-check", argv(SOAK_MODE="embedded", SOAK_SKIP_RSS_CHECK="true"))

    def test_k8s_72h_soak_job_traps_term_and_waits_for_python(self):
        docs = list(yaml.safe_load_all((REPO_ROOT / "deploy/chaos/k8s-72h-soak-job.yaml").read_text(encoding="utf-8")))
        job = next(d for d in docs if isinstance(d, dict) and d.get("kind") == "Job")
        args_script = job["spec"]["template"]["spec"]["containers"][0]["args"][0]
        self.assertIn("PY_PID=$!", args_script)
        self.assertIn("kill -TERM", args_script)
        self.assertIn('wait "${PY_PID}"', args_script)


class TestSandboxVerifierAndHarnessHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.scv = _load_module("scv_hardening_mod", "deploy/sandbox/shadow_cutover_verifier.py")
        cls.harness = _load_module("harness_hardening_mod", "deploy/sandbox/run_full_sandbox_validation.py")

    def test_string_column_not_coerced_to_number_and_relative_float_tolerance(self):
        scv = self.scv
        b = scv.QueryExecResult(ok=True, latency_ms=1.0, columns=["code"], column_types=["String"], rows=[["1.0"]], row_count=1)
        c = scv.QueryExecResult(ok=True, latency_ms=1.0, columns=["code"], column_types=["String"], rows=[["1"]], row_count=1)
        res = scv.compare_row_sets(b, c, ordered=True)
        self.assertFalse(res.passed)

        # Tiny non-zero floats use relative scale (not scale=1.0) and preserve distinct candidate_hash
        b_small = scv.QueryExecResult(ok=True, latency_ms=1.0, columns=["v"], column_types=["Float64"], rows=[[1e-7]], row_count=1)
        c_small = scv.QueryExecResult(ok=True, latency_ms=1.0, columns=["v"], column_types=["Float64"], rows=[[2e-7]], row_count=1)
        res_small = scv.compare_row_sets(b_small, c_small, ordered=True, float_tol=1e-4)
        self.assertFalse(res_small.passed)

        b_tol = scv.QueryExecResult(ok=True, latency_ms=1.0, columns=["v"], column_types=["Float64"], rows=[[1.00001]], row_count=1)
        c_tol = scv.QueryExecResult(ok=True, latency_ms=1.0, columns=["v"], column_types=["Float64"], rows=[[1.00009]], row_count=1)
        res_tol = scv.compare_row_sets(b_tol, c_tol, ordered=True, float_tol=1e-4)
        self.assertTrue(res_tol.passed)
        self.assertNotEqual(res_tol.baseline_hash, res_tol.candidate_hash)

    def test_unordered_large_int_collision_and_float_multiset_and_special_types(self):
        scv = self.scv
        # 1<<53 and (1<<53)+1 collide in IEEE-754 float64; equal secondary column forces float-key sort to fail on old code
        big0 = 1 << 53
        big1 = (1 << 53) + 1
        self.assertEqual(float(big0), float(big1))
        b_int = scv.QueryExecResult(
            ok=True, latency_ms=1.0, columns=["id", "x"], rows=[[big0, 1.0], [big1, 1.0]], row_count=2
        )
        c_int = scv.QueryExecResult(
            ok=True, latency_ms=1.0, columns=["id", "x"], rows=[[big1, 1.0], [big0, 1.0]], row_count=2
        )
        res_int = scv.compare_row_sets(b_int, c_int, ordered=False, float_tol=1e-4)
        self.assertTrue(res_int.passed, res_int.diff_summary)

        # Unordered float-tolerant rows whose lexicographic float order flips across columns require multiset matching
        b_flt = scv.QueryExecResult(
            ok=True,
            latency_ms=1.0,
            columns=["k", "x", "y"],
            rows=[["g", 1.00000, 2.0], ["g", 1.00004, 1.0]],
            row_count=2,
        )
        c_flt = scv.QueryExecResult(
            ok=True,
            latency_ms=1.0,
            columns=["k", "x", "y"],
            rows=[["g", 1.00005, 2.0], ["g", 1.00001, 1.0]],
            row_count=2,
        )
        res_flt = scv.compare_row_sets(b_flt, c_flt, ordered=False, float_tol=1e-4)
        self.assertTrue(res_flt.passed, res_flt.diff_summary)
        self.assertEqual(res_flt.match_mode, "UNORDERED_FLOAT_TOLERANT")

        # Exact-pair-in-chain case must still augment rather than locking an exact match prematurely
        b_chain = scv.QueryExecResult(
            ok=True,
            latency_ms=1.0,
            columns=["k", "x"],
            rows=[["g", 1.000], ["g", 1.008]],
            row_count=2,
        )
        c_chain = scv.QueryExecResult(
            ok=True,
            latency_ms=1.0,
            columns=["k", "x"],
            rows=[["g", 1.000], ["g", 0.992]],
            row_count=2,
        )
        res_chain = scv.compare_row_sets(b_chain, c_chain, ordered=False, float_tol=0.01)
        self.assertTrue(res_chain.passed, res_chain.diff_summary)

        self.assertEqual(scv.normalize_cell(Decimal("12.5")), ("num", 12.5))
        self.assertEqual(scv.normalize_cell(date(2026, 1, 1)), ("str", "2026-01-01"))
        self.assertEqual(scv.normalize_cell(datetime(2026, 1, 1, tzinfo=timezone.utc))[0], "str")
        self.assertEqual(scv.normalize_cell(uuid.UUID(int=1)), ("str", "00000000-0000-0000-0000-000000000001"))
        self.assertEqual(scv.normalize_cell(b"abc"), ("str", "abc"))

    def test_unordered_float_multiset_deep_chain_avoids_recursion_error(self):
        """A single-group 1500-hop augmenting chain (> sys.getrecursionlimit()) runs BFS without RecursionError."""
        scv = self.scv
        n = 1500
        self.assertGreater(n, sys.getrecursionlimit())
        pops = 0

        class _CountingDeque(collections.deque):
            def popleft(self):
                nonlocal pops
                pops += 1
                return super().popleft()

        # Two float columns (w and v) force the BFS augmenting-path matcher (1-float-col uses O(n log n) sort).
        # The greedy initial pass picks the last free candidate in adj[bi] when all matches use float tolerance:
        # with c_norm built in ascending order (j = 0..n-1), b[0] takes j=1, ..., b[n-2] takes j=n-1, leaving
        # j=0 free and b[n-1] (which fits only j=n-1) unmatched, forcing a 1500-hop BFS augmenting path to j=0.
        b_norm = [
            [("str", "grp"), ("num", 2.5), ("num", 1.0 + (i + 0.5) * 1e-6)]
            for i in range(n)
        ]
        c_norm = [
            [("str", "grp"), ("num", 2.5), ("num", 1.0 + j * 1e-6)]
            for j in range(n)
        ]
        with mock.patch.object(scv, "deque", _CountingDeque):
            matched, used_tol, err = scv._unordered_float_multiset_match(b_norm, c_norm, float_tol=1.2e-6)
        self.assertTrue(matched, err)
        self.assertTrue(used_tol)
        self.assertGreaterEqual(pops, n - 1, f"expected deep BFS search, got {pops} pops")

        # Also exercise the deep augmenting-path BFS end-to-end through compare_row_sets(ordered=False):
        # compare_row_sets sorts both sides ascending by (k, w, v), so giving only c row j=0 w = 2.5 + 1e-6
        # moves j=0 to c_norm[n-1], leaving j=1..n-1 at c_norm[0..n-2]. Greedy pairs b[0]->j=0 (last free) and
        # b[i]->j=i+1 for i=1..n-2, leaving c_norm[0] (j=1) free and b[n-1] unmatched for an (n-1)-hop BFS.
        pops = 0
        b_res = scv.QueryExecResult(
            ok=True,
            latency_ms=1.0,
            columns=["k", "w", "v"],
            rows=[["grp", 2.5, 1.0 + (i + 0.5) * 1e-6] for i in range(n)],
            row_count=n,
        )
        c_res = scv.QueryExecResult(
            ok=True,
            latency_ms=1.0,
            columns=["k", "w", "v"],
            rows=[
                ["grp", 2.5 + (1e-6 if j == 0 else 0.0), 1.0 + j * 1e-6]
                for j in range(n)
            ],
            row_count=n,
        )
        with mock.patch.object(scv, "deque", _CountingDeque):
            parity = scv.compare_row_sets(b_res, c_res, ordered=False, float_tol=1.2e-6)
        self.assertTrue(parity.passed, parity.diff_summary)
        self.assertEqual(parity.match_mode, "UNORDERED_FLOAT_TOLERANT")
        self.assertGreaterEqual(pops, n - 1, f"expected deep BFS search via compare_row_sets, got {pops} pops")

    def test_shadow_verifier_single_float_sort_multi_float_cap_bool_key_and_simple_agg(self):
        """1-float-col sorts 10k rows linearly; >1 float cols >2000 rows reports error; Bool==0/1; SimpleAggregateFunction."""
        scv = self.scv
        # 1. SimpleAggregateFunction(f, T) unwrapping
        self.assertEqual(scv._unwrap_column_type("SimpleAggregateFunction(sum, Float64)"), "Float64")
        self.assertEqual(scv._unwrap_column_type("SimpleAggregateFunction(anyLast, Nullable(Int64))"), "Int64")
        self.assertEqual(scv._unwrap_column_type("SimpleAggregateFunction(any, String)"), "String")
        self.assertTrue(scv._column_is_declared_numeric("SimpleAggregateFunction(sum, Int64)"))
        self.assertFalse(scv._column_is_declared_numeric("SimpleAggregateFunction(any, String)"))
        b_saf = scv.QueryExecResult(
            ok=True, latency_ms=1.0, columns=["s", "n"],
            column_types=["SimpleAggregateFunction(any, String)", "SimpleAggregateFunction(sum, Int64)"],
            rows=[["1.0", "42"]], row_count=1,
        )
        c_saf = scv.QueryExecResult(
            ok=True, latency_ms=1.0, columns=["s", "n"],
            column_types=["SimpleAggregateFunction(any, String)", "SimpleAggregateFunction(sum, Int64)"],
            rows=[["1", 42]], row_count=1,
        )
        self.assertFalse(scv.compare_row_sets(b_saf, c_saf, ordered=True).passed)
        c_saf_ok = scv.QueryExecResult(
            ok=True, latency_ms=1.0, columns=["s", "n"],
            column_types=["SimpleAggregateFunction(any, String)", "SimpleAggregateFunction(sum, Int64)"],
            rows=[["1.0", 42]], row_count=1,
        )
        self.assertTrue(scv.compare_row_sets(b_saf, c_saf_ok, ordered=True).passed)

        # 2. Bool has the same sort & group key as 1 and 0
        b_bool = scv.QueryExecResult(
            ok=True, latency_ms=1.0, columns=["flag", "score"],
            rows=[[True, 1.00001], [False, 2.00002]], row_count=2,
        )
        c_bool = scv.QueryExecResult(
            ok=True, latency_ms=1.0, columns=["flag", "score"],
            rows=[[0, 2.00001], [1, 1.00002]], row_count=2,
        )
        res_bool = scv.compare_row_sets(b_bool, c_bool, ordered=False, float_tol=1e-4)
        self.assertTrue(res_bool.passed, res_bool.diff_summary)

        # 3. Single float column with 10,000 rows sorts and compares in O(n log n) without O(n^2) memory
        n_big = 10_000
        b_10k = scv.QueryExecResult(
            ok=True, latency_ms=1.0, columns=["k", "v"],
            rows=[["same", 1.50001] for _ in range(n_big)], row_count=n_big,
        )
        c_10k = scv.QueryExecResult(
            ok=True, latency_ms=1.0, columns=["k", "v"],
            rows=[["same", 1.50002] for _ in range(n_big)], row_count=n_big,
        )
        res_10k = scv.compare_row_sets(b_10k, c_10k, ordered=False, float_tol=1e-4)
        self.assertTrue(res_10k.passed, res_10k.diff_summary)

        # 4. >1 float columns with >2,000 rows in a group reports "too many rows to match without ORDER BY"
        n_over = 2001
        b_over = scv.QueryExecResult(
            ok=True, latency_ms=1.0, columns=["k", "x", "y"],
            rows=[["g", 1.50000, 2.5]] + [["g", 1.50004, 1.5] for _ in range(n_over - 1)],
            row_count=n_over,
        )
        c_over = scv.QueryExecResult(
            ok=True, latency_ms=1.0, columns=["k", "x", "y"],
            rows=[["g", 1.50005, 2.5]] + [["g", 1.50001, 1.5] for _ in range(n_over - 1)],
            row_count=n_over,
        )
        res_over = scv.compare_row_sets(b_over, c_over, ordered=False, float_tol=1e-4)
        self.assertFalse(res_over.passed)
        self.assertIn("too many rows to match without ORDER BY", res_over.diff_summary or "")

    def test_jsonl_missing_sql_raises_and_error_delta_gate_and_print_json_stdout(self):
        scv = self.scv
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.jsonl"
            p.write_text('{"name": "missing_sql"}\n', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, ":1:"):
                scv.load_workload_file(p)

        cards = [
            scv.QueryScorecard(
                query_id=f"Q{i}",
                name=f"Q{i}",
                category="c",
                ordered=True,
                iterations=50,
                parity_passed=(i != 0),
                match_mode="EXACT_HASH",
                baseline_hash="a",
                candidate_hash="a",
                baseline_rows=1,
                candidate_rows=1,
                baseline_p50_ms=1,
                baseline_p95_ms=1,
                baseline_p99_ms=1,
                candidate_p50_ms=1,
                candidate_p95_ms=1,
                candidate_p99_ms=1,
                speedup_p50=1,
                speedup_p95=1,
                speedup_p99=1,
                baseline_errors=0,
                candidate_errors=(1 if i == 0 else 0),
            )
            for i in range(12)
        ]
        tco = scv.compute_storage_and_tco(None, None, None, None, 10, 30, 5, 10, 0.023, 0.023, 8, 8, 0.05)
        payload = scv.build_scorecard_payload(
            mode="live",
            baseline_label="b",
            candidate_label="c",
            queries=cards,
            all_b_times=[1.0],
            all_c_times=[1.0],
            total_b_errors=0,
            total_c_errors=1,
            storage_tco=tco,
            float_tol=1e-4,
            min_parity_pct=90.0,
            max_error_delta_pct=5.0,
            min_p95_speedup=0.0,
        )
        self.assertEqual(payload["verdict"], "GO")
        md = scv.render_markdown_scorecard(payload)
        self.assertIn("| Candidate Error Rate / Delta |", md)
        self.assertIn("| PASS |", md)

        # --print-json emits strictly valid JSON on stdout
        ns = types.SimpleNamespace(json_out=None, md_out=None, print_json=True)
        out_buf, err_buf = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = scv._emit_outputs(payload, ns)
        self.assertEqual(rc, 0)
        parsed = json.loads(out_buf.getvalue())
        self.assertEqual(parsed["verdict"], "GO")
        self.assertIn("[verdict]", err_buf.getvalue())

    def test_harness_resolve_binary_proc_rss_and_defaults(self):
        h = self.harness
        with self.assertRaises(FileNotFoundError):
            h.resolve_binary("/nonexistent/path/to/trajectdb-binary-xyz")
        # Real current process RSS via /proc/<pid>/status on Linux works even if `ps` is missing
        with mock.patch.object(subprocess, "check_output", side_effect=FileNotFoundError("no ps")):
            rss = h.sample_rss_mb(os.getpid())
            if Path(f"/proc/{os.getpid()}/status").is_file():
                self.assertIsNotNone(rss)
                self.assertGreater(rss, 0.0)


class TestBenchmarksAndChaosHardening(unittest.TestCase):
    def test_soak_and_chaos_sh_preserves_existing_soak_dir(self):
        with tempfile.TemporaryDirectory() as td:
            marker = Path(td) / "keep-me.txt"
            marker.write_text("important", encoding="utf-8")
            env = dict(os.environ, SOAK_DIR=td, TRAJECTDB_BIN="/nonexistent/bin")
            res = subprocess.run(
                ["bash", str(REPO_ROOT / "deploy/benchmarks/soak_and_chaos.sh")],
                capture_output=True,
                text=True,
                env=env,
            )
            self.assertNotEqual(res.returncode, 0)
            self.assertTrue(marker.is_file(), "soak_and_chaos.sh must never delete caller SOAK_DIR")

    def test_endurance_soak_verdict_fails_on_zero_queries_or_steady_errors(self):
        soak = _load_module("soak_hardening_mod", "deploy/benchmarks/accelerated_endurance_soak.py")
        events = [{"event": n, "status": "ok"} for n in soak.REQUIRED_CHAOS_EVENTS]
        checked = ("checked", {})
        with self.assertRaisesRegex(soak.SoakAuditError, "zero progress"):
            soak.build_verdict(events, ["ok"], checked, checked, True, queries_ok=0)
        with self.assertRaisesRegex(soak.SoakAuditError, "steady-state query errors"):
            soak.build_verdict(
                events,
                ["ok"],
                checked,
                checked,
                True,
                queries_ok=10,
                query_errors_by_phase={"steady": 1, "sigkill": 0, "rebalance": 0},
            )
        with self.assertRaisesRegex(soak.SoakAuditError, "steady-state write errors"):
            soak.build_verdict(
                events,
                ["ok"],
                checked,
                checked,
                True,
                queries_ok=10,
                write_errors_by_phase={"steady": 2, "sigkill": 0, "rebalance": 0},
            )
        checks, verdict, code = soak.build_verdict(
            events,
            ["ok"],
            checked,
            checked,
            True,
            queries_ok=10,
            query_errors_by_phase={"steady": 0, "sigkill": 3, "rebalance": 0},
            write_errors_by_phase={"steady": 0, "sigkill": 2, "rebalance": 0},
        )
        self.assertEqual(code, 0)
        self.assertIn("reader_queries_succeeded", checks)

        # Error is classified as 'steady' only when the phase was steady from start to end without transition
        self.assertEqual(soak.classify_error_phase("steady", 0, "steady", 0, "sigkill"), "steady")
        self.assertEqual(soak.classify_error_phase("sigkill", 1, "steady", 2, "sigkill"), "sigkill")
        self.assertEqual(soak.classify_error_phase("steady", 0, "rebalance", 1, "rebalance"), "rebalance")
        self.assertEqual(soak.classify_error_phase("steady", 0, "steady", 2, "sigkill"), "sigkill")

    def test_dryrun_scales_validation_sample_blending_and_q7_selects_user_id(self):
        dry = _load_module("dryrun_hardening_mod", "deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py")
        tiers = {"1x": (1, 1, 1), "10x": (2, 2, 2)}
        self.assertEqual(dry.parse_scales("1x,10x", tiers), ["1x", "10x"])
        with self.assertRaises(ValueError):
            dry.parse_scales("100X", tiers)
        with self.assertRaises(ValueError):
            dry.parse_scales("", tiers)

        attrs = {"project_id": "proj_0042", "customer": {"tier": "enterprise_vip"}}
        dry.blend_sample_attributes(
            attrs,
            {"attrs_string": {"project_id": "bad", "customer": "bad", "customer.tier": "bad", "custom_tag": "ok"}},
        )
        self.assertEqual(attrs["project_id"], "proj_0042")
        self.assertEqual(attrs["customer"], {"tier": "enterprise_vip"})
        self.assertEqual(attrs["custom_tag"], "ok")

        # Q7 validates rows contain exact_user_id, so its SELECT projection must include user_id
        dry_src = (REPO_ROOT / "deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py").read_text(encoding="utf-8")
        m = re.search(r'"Q7",\s*"[^"]+",\s*f"SELECT\s+(.+?)\s+FROM\s+spans\s+WHERE\s+user_id', dry_src, re.S)
        self.assertIsNotNone(m, "Q7 query definition not found")
        assert m is not None
        selected_cols = [c.strip() for c in m.group(1).split(",")]
        self.assertIn("user_id", selected_cols)

    def test_chaos_oracle_and_default_15s_rss_warmup(self):
        chaos = _load_module("chaos_hardening_mod", "deploy/chaos/chaos_soak_runner.py")
        default_args = chaos.parse_args([])
        self.assertEqual(default_args.rss_warmup_secs, 15.0)
        custom_args = chaos.parse_args(["--rss-warmup-secs", "120"])
        self.assertEqual(custom_args.rss_warmup_secs, 120.0)
        chaos_src = (REPO_ROOT / "deploy/chaos/chaos_soak_runner.py").read_text(encoding="utf-8")
        idx_load_ts = chaos_src.index("load_elapsed_secs = time.monotonic() - t_start")
        idx_join = chaos_src.index("stop_evt.set()\n        for t in workers:")
        idx_interrupted = chaos_src.index("was_interrupted = interrupted_signal[0] is not None and load_elapsed_secs < duration_secs")
        self.assertLess(idx_load_ts, idx_join)
        self.assertLess(idx_join, idx_interrupted)

        with tempfile.TemporaryDirectory() as td:
            oracle = chaos.ExternalWriteOracle(Path(td) / "oracle.db")
            try:
                oracle.record_acked_batch([("s1", "t2"), ("s2", "t2")])
                oracle.record_observed_spans([("s1", "t1"), ("s2", "t2")])
                res = oracle.audit_zero_loss()
                self.assertEqual(res["lost_acknowledged_spans"], 1)
                self.assertEqual(res["wrong_trace_spans"], 1)
            finally:
                oracle.close()

    def test_bench_v4_rss_mb_returns_none_on_failure(self):
        v4 = _load_module("v4_hardening_mod", "deploy/benchmarks/bench_v4_massive_scale.py")
        with mock.patch.object(subprocess, "check_output", side_effect=FileNotFoundError("no ps")):
            self.assertIsNone(v4.rss_mb(999999999))


if __name__ == "__main__":
    unittest.main()

