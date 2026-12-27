"""Unit regression tests for Helm, migration, sandbox verifier, soak, and benchmark hardening."""

from __future__ import annotations

import contextlib
import http.server
import importlib.util
import io
import json
import os
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import types
import threading
import time
import unittest
from datetime import date, datetime, timezone
from decimal import Decimal
from pathlib import Path
from unittest import mock
import uuid

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
CHART_DIR = REPO_ROOT / "deploy" / "helm" / "trajectdb"


def _load_module(name: str, rel_path: str):
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _helm_template(*extra_args: str) -> list[dict]:
    helm = shutil.which("helm")
    if not helm:
        raise unittest.SkipTest("helm not installed")
    res = subprocess.run(
        [helm, "template", "tdb", str(CHART_DIR), *extra_args],
        capture_output=True,
        text=True,
        check=True,
    )
    return [doc for doc in yaml.safe_load_all(res.stdout) if isinstance(doc, dict)]


class TestHelmAndManifestHardening(unittest.TestCase):
    def test_hpa_enabled_omits_replicas_for_coordinator_and_readers(self):
        docs = _helm_template(
            "--set", "coordinator.hpa.enabled=true",
            "--set", "readers.enabled=true",
            "--set", "readers.hpa.enabled=true",
        )
        coord = next(d for d in docs if d.get("kind") == "Deployment" and d["metadata"]["name"].endswith("-coordinator"))
        readers = next(d for d in docs if d.get("kind") == "StatefulSet" and d["metadata"]["name"].endswith("-readers"))
        self.assertNotIn("replicas", coord["spec"])
        self.assertNotIn("replicas", readers["spec"])

        docs_no_hpa = _helm_template(
            "--set", "coordinator.hpa.enabled=false",
            "--set", "readers.enabled=true",
            "--set", "readers.hpa.enabled=false",
        )
        coord2 = next(d for d in docs_no_hpa if d.get("kind") == "Deployment" and d["metadata"]["name"].endswith("-coordinator"))
        readers2 = next(d for d in docs_no_hpa if d.get("kind") == "StatefulSet" and d["metadata"]["name"].endswith("-readers"))
        self.assertIn("replicas", coord2["spec"])
        self.assertIn("replicas", readers2["spec"])

        raw_docs = list(yaml.safe_load_all((REPO_ROOT / "deploy/kubernetes/coordinator-deployment.yaml").read_text()))
        raw_coord = next(d for d in raw_docs if isinstance(d, dict) and d.get("kind") == "Deployment")
        self.assertNotIn("replicas", raw_coord["spec"])

    def test_multiraft_and_raft_pdb_quorum_defaults(self):
        docs = _helm_template(
            "--set", "shards.replicas=6",
            "--set", "multiRaft.enabled=true",
            "--set", "multiRaft.replicasPerShard=3",
            "--set", "raft.replicas=5",
        )
        shard_pdb = next(d for d in docs if d.get("kind") == "PodDisruptionBudget" and d["metadata"]["name"].endswith("-shard-pdb"))
        self.assertEqual(shard_pdb["spec"].get("maxUnavailable"), 1)
        self.assertNotIn("minAvailable", shard_pdb["spec"])

        raft_pdb = next(d for d in docs if d.get("kind") == "PodDisruptionBudget" and d["metadata"]["name"].endswith("-raft-pdb"))
        self.assertEqual(raft_pdb["spec"].get("minAvailable"), 3)

    def test_stateless_s3_uses_emptydir_without_pvc_templates(self):
        docs = _helm_template("--set", "statelessS3.enabled=true", "--set", "objectStore.bucket=test-bucket")
        shard_ss = next(d for d in docs if d.get("kind") == "StatefulSet" and d["metadata"]["name"].endswith("-shard"))
        self.assertNotIn("volumeClaimTemplates", shard_ss["spec"])
        vol_names = {v["name"]: v for v in shard_ss["spec"]["template"]["spec"]["volumes"]}
        self.assertIn("data", vol_names)
        self.assertIn("emptyDir", vol_names["data"])

    def test_backup_verify_alert_preserves_job_name_and_checks_latest_run(self):
        docs = _helm_template("--set", "monitoring.prometheusRule.enabled=true")
        pr = next(d for d in docs if d.get("kind") == "PrometheusRule")
        rules = [r for g in pr["spec"]["groups"] for r in g.get("rules", [])]
        alert = next(r for r in rules if r.get("alert") == "TrajectDbBackupVerifyJobFailed")
        self.assertNotIn("max(kube_job_status_failed", alert["expr"])
        self.assertIn("kube_job_status_start_time", alert["expr"])
        self.assertIn("on (namespace, job_name)", alert["expr"])

    def test_k8s_sandbox_readonly2_networkpolicy_and_cronjob_metrics_script(self):
        ch_xml = (REPO_ROOT / "deploy/k8s-sandbox/clickhouse-sandbox.yaml").read_text()
        self.assertIn("<readonly>2</readonly>", ch_xml)
        self.assertIn("<constraints>", ch_xml)

        ns_docs = list(yaml.safe_load_all((REPO_ROOT / "deploy/k8s-sandbox/namespace.yaml").read_text()))
        netpol = next(d for d in ns_docs if isinstance(d, dict) and d.get("kind") == "NetworkPolicy")
        egress_ports = [p["port"] for rule in netpol["spec"]["egress"] for p in rule.get("ports", [])]
        ingress_ports = [p["port"] for rule in netpol["spec"]["ingress"] for p in rule.get("ports", [])]
        self.assertIn(9091, egress_ports)
        self.assertIn(9091, ingress_ports)

        cj = list(yaml.safe_load_all((REPO_ROOT / "deploy/k8s-sandbox/shadow-diff-cronjob.yaml").read_text()))
        cron = next(d for d in cj if isinstance(d, dict) and d.get("kind") == "CronJob")
        script_sh = cron["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["args"][0]
        py_src = script_sh.split("<<'PY'\n", 1)[1].split("\nPY", 1)[0]
        py_src = "\n".join(line[18:] if line.startswith(" " * 18) else line for line in py_src.splitlines())

        with tempfile.TemporaryDirectory() as td:
            rep = Path(td) / "report.json"
            prom = Path(td) / "metrics.prom"
            rep.write_text(json.dumps({
                "parity_ok": False,
                "checks": {
                    "c1": {"ok": True},
                    "c2": {"ok": True},
                    "c3": {"ok": True},
                    "c4": {"ok": False},
                    "c5": {"ok": False},
                    "c6": {"ok": False},
                },
            }))
            env = dict(os.environ, PROMETHEUS_PUSHGATEWAY_URL="http://127.0.0.1:1")
            res = subprocess.run(
                [sys.executable, "-c", py_src, str(rep), str(prom), "2"],
                capture_output=True,
                text=True,
                env=env,
                check=True,
            )
            prom_txt = prom.read_text()
            self.assertIn('trajectdb_sandbox_shadow_diff_checks_total{namespace="trajectdb-sandbox"} 6', prom_txt)
            self.assertIn('trajectdb_sandbox_shadow_diff_passed_total{namespace="trajectdb-sandbox"} 3', prom_txt)
            self.assertIn('trajectdb_sandbox_shadow_diff_mismatches_total{namespace="trajectdb-sandbox"} 3', prom_txt)
            self.assertIn("WARNING: failed to push shadow-diff metrics", res.stderr)

    def test_k8s_72h_soak_job_traps_term_and_waits_for_python(self):
        docs = list(yaml.safe_load_all((REPO_ROOT / "deploy/chaos/k8s-72h-soak-job.yaml").read_text()))
        job = next(d for d in docs if isinstance(d, dict) and d.get("kind") == "Job")
        args_script = job["spec"]["template"]["spec"]["containers"][0]["args"][0]
        self.assertIn("PY_PID=$!", args_script)
        self.assertIn("kill -TERM", args_script)
        self.assertIn('wait "${PY_PID}"', args_script)


class TestMigrationHardening(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.mig = _load_module("mig_hardening_mod", "deploy/migration/clickhouse_to_trajectdb.py")

    def test_nel_inside_json_string_not_split(self):
        nel_line = json.dumps({"msg": "before\u0085after"}, ensure_ascii=False) + "\n"

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                self.send_response(200)
                self.end_headers()
                self.wfile.write(nel_line.encode("utf-8"))

            def log_message(self, *_a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            ch = self.mig.ClickHouseClient(f"http://127.0.0.1:{srv.server_port}", max_retries=1)
            rows = ch.query_json_each_row("SELECT 1")
            self.assertEqual(rows, [{"msg": "before\u0085after"}])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cutoff_ts_fails_closed_for_unknown_table(self):
        with self.assertRaises(ValueError):
            self.mig.cutoff_predicate_for_table("custom_no_known_ts", "2026-01-01 00:00:00.000000")
        with self.assertRaises(ValueError):
            self.mig.tdb_cutoff_predicate_for_table("custom_no_known_ts", "2026-01-01 00:00:00.000000")
        self.assertIn("`event_ts`", self.mig.cutoff_predicate_for_table("custom_no_known_ts", "2026-01-01 00:00:00.000000", "event_ts"))

    def test_error_status_values_shared_between_normalize_and_shadow_diff(self):
        self.assertIn("FAIL", self.mig.ERROR_STATUS_VALUES)
        self.assertEqual(self.mig.normalize_status("FAIL"), "ERROR")
        src = (REPO_ROOT / "deploy/migration/clickhouse_to_trajectdb.py").read_text()
        self.assertIn("for v in ERROR_STATUS_VALUES", src)

    def test_clickhouse_default_timeout_exceeds_max_execution_time_and_cancels_on_timeout(self):
        ch_default = self.mig.ClickHouseClient("http://127.0.0.1:8123", max_execution_time=60)
        self.assertGreater(ch_default.timeout_secs, 60.0)

        seen_bodies = []
        seen_qids = []

        class SlowHandler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("utf-8")
                seen_bodies.append(body)
                if "KILL QUERY" in body:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b"")
                    return
                if "query_id=" in self.path:
                    seen_qids.append(self.path.split("query_id=", 1)[1].split("&", 1)[0])
                if len(seen_qids) == 1:
                    time.sleep(0.35)
                try:
                    self.send_response(200)
                    self.end_headers()
                    self.wfile.write(b'{"ok":1}\n')
                except BrokenPipeError:
                    pass

            def log_message(self, *_a):
                pass

        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), SlowHandler)
        th = threading.Thread(target=srv.serve_forever, daemon=True)
        th.start()
        try:
            ch = self.mig.ClickHouseClient(
                f"http://127.0.0.1:{srv.server_port}",
                max_execution_time=60,
                timeout_secs=0.15,
                max_retries=2,
            )
            rows = ch.query_json_each_row("SELECT 1")
            self.assertEqual(rows, [{"ok": 1}])
            self.assertGreaterEqual(len(seen_qids), 2)
            self.assertTrue(any(f"KILL QUERY WHERE query_id = '{seen_qids[0]}'" in b for b in seen_bodies))
        finally:
            srv.shutdown()
            srv.server_close()

    def test_custom_table_with_duplicate_id_migrates_all_rows_and_detects_count_mismatch(self):
        mig = self.mig
        conn = sqlite3.connect(":memory:")
        conn.row_factory = sqlite3.Row
        conn.execute("CREATE TABLE history_tbl (id INT, updated_at INT, val TEXT)")
        data = [(1, 10, "a"), (1, 20, "b"), (1, 30, "c"), (2, 10, "d"), (2, 20, "e"), (2, 30, "f"), (2, 40, "g")]
        conn.executemany("INSERT INTO history_tbl VALUES (?, ?, ?)", data)
        conn.commit()

        class DupIdCH(mig.ClickHouseClient):
            def __init__(self, fake_extra_count: int = 0):
                super().__init__("http://127.0.0.1:8123")
                self.fake_extra_count = fake_extra_count

            def query_json_each_row(self, sql: str):
                if "FROM system.columns" in sql:
                    return [
                        {"name": "id", "type": "Int64", "default_kind": ""},
                        {"name": "updated_at", "type": "Int64", "default_kind": ""},
                        {"name": "val", "type": "String", "default_kind": ""},
                    ]
                if "FROM system.tables" in sql:
                    return [{"sorting_key": "id, updated_at"}]
                if "FROM system.parts" in sql:
                    cnt = conn.execute("SELECT COUNT(*) FROM history_tbl").fetchone()[0]
                    return [{"partition_key": "all", "total_rows": cnt}]
                if sql.strip().upper().startswith("SELECT COUNT()"):
                    cnt = conn.execute("SELECT COUNT(*) FROM history_tbl").fetchone()[0]
                    return [{"total_rows": cnt + self.fake_extra_count}]
                sqlite_sql = sql.replace(" FINAL", "").replace(" NULLS LAST", "")
                return [dict(r) for r in conn.execute(sqlite_sql).fetchall()]

        class FakeTDB(mig.TrajectDbClient):
            def __init__(self):
                super().__init__("http://127.0.0.1:4318")
                self.rows = []

            def insert_custom_rows_jsoneachrow(self, table: str, rows, idempotency_key: str = ""):
                self.rows.extend(rows)
                return ("", "ok")

        with tempfile.TemporaryDirectory() as td:
            j = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
            tdb = FakeTDB()
            rep = mig.run_migration(
                ch=DupIdCH(), tdb=tdb, journal=j, tables=["history_tbl"], batch_size=2, workers=1, resume=False
            )
            self.assertEqual(rep["status"], "ok")
            self.assertEqual(len(tdb.rows), 7)
            self.assertEqual([(r["id"], r["updated_at"], r["val"]) for r in tdb.rows], data)

            # Row count mismatch fails loudly
            j2 = mig.CheckpointJournal(Path(td) / "ckpt2.sqlite")
            with self.assertRaisesRegex(RuntimeError, "row-count verification failed"):
                mig.run_migration(
                    ch=DupIdCH(fake_extra_count=1), tdb=FakeTDB(), journal=j2, tables=["history_tbl"], batch_size=2, workers=1, resume=False
                )

            # Legacy plain-id cursor refused on resume
            j3 = mig.CheckpointJournal(Path(td) / "ckpt3.sqlite")
            j3.bind_or_verify_scope("default", "", resume=False)
            j3.upsert_partition("history_tbl", "all", 7, "in_progress")
            j3.record_batch("history_tbl", "all", 0, 2, "completed", "abc", "k1", last_ts="", last_id="1")
            with self.assertRaisesRegex(RuntimeError, "tie-safe JSON keyset cursor"):
                mig.run_migration(
                    ch=DupIdCH(), tdb=FakeTDB(), journal=j3, tables=["history_tbl"], batch_size=2, workers=1, resume=True
                )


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

    def test_unordered_large_int_and_float_multiset_and_special_types(self):
        scv = self.scv
        big1 = (1 << 53) + 1
        big2 = (1 << 53) + 2
        b = scv.QueryExecResult(ok=True, latency_ms=1.0, columns=["id", "x"], rows=[[big2, 1.000001], [big1, 2.0]], row_count=2)
        c = scv.QueryExecResult(ok=True, latency_ms=1.0, columns=["id", "x"], rows=[[big1, 2.0], [big2, 1.000002]], row_count=2)
        res = scv.compare_row_sets(b, c, ordered=False, float_tol=1e-4)
        self.assertTrue(res.passed)

        self.assertEqual(scv.normalize_cell(Decimal("12.5")), ("num", 12.5))
        self.assertEqual(scv.normalize_cell(date(2026, 1, 1)), ("str", "2026-01-01"))
        self.assertEqual(scv.normalize_cell(datetime(2026, 1, 1, tzinfo=timezone.utc))[0], "str")
        self.assertEqual(scv.normalize_cell(uuid.UUID(int=1)), ("str", "00000000-0000-0000-0000-000000000001"))
        self.assertEqual(scv.normalize_cell(b"abc"), ("str", "abc"))

    def test_jsonl_missing_sql_raises_and_error_delta_gate_and_print_json_stdout(self):
        scv = self.scv
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / "bad.jsonl"
            p.write_text('{"name": "missing_sql"}\n', encoding="utf-8")
            with self.assertRaisesRegex(ValueError, ":1:"):
                scv.load_workload_file(p)

        cards = [
            scv.QueryScorecard(
                query_id=f"Q{i}", name=f"Q{i}", category="c", ordered=True, iterations=50,
                parity_passed=(i != 0), match_mode="EXACT_HASH", baseline_hash="a", candidate_hash="a",
                baseline_rows=1, candidate_rows=1, baseline_p50_ms=1, baseline_p95_ms=1, baseline_p99_ms=1,
                candidate_p50_ms=1, candidate_p95_ms=1, candidate_p99_ms=1,
                speedup_p50=1, speedup_p95=1, speedup_p99=1, baseline_errors=0, candidate_errors=(1 if i == 0 else 0),
            )
            for i in range(12)
        ]
        tco = scv.compute_storage_and_tco(None, None, None, None, 10, 30, 5, 10, 0.023, 0.023, 8, 8, 0.05)
        payload = scv.build_scorecard_payload(
            mode="live", baseline_label="b", candidate_label="c", queries=cards,
            all_b_times=[1.0], all_c_times=[1.0], total_b_errors=0, total_c_errors=1,
            storage_tco=tco, float_tol=1e-4, min_parity_pct=90.0, max_error_delta_pct=5.0, min_p95_speedup=0.0,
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
            soak.build_verdict(events, ["ok"], checked, checked, True, queries_ok=10, query_errors_by_phase={"steady": 1, "sigkill": 0, "rebalance": 0})
        with self.assertRaisesRegex(soak.SoakAuditError, "steady-state write errors"):
            soak.build_verdict(events, ["ok"], checked, checked, True, queries_ok=10, write_errors_by_phase={"steady": 2, "sigkill": 0, "rebalance": 0})
        checks, verdict, code = soak.build_verdict(
            events, ["ok"], checked, checked, True,
            queries_ok=10,
            query_errors_by_phase={"steady": 0, "sigkill": 3, "rebalance": 0},
            write_errors_by_phase={"steady": 0, "sigkill": 2, "rebalance": 0},
        )
        self.assertEqual(code, 0)
        self.assertIn("reader_queries_succeeded", checks)

    def test_dryrun_scales_validation_and_sample_attribute_blending(self):
        dry = _load_module("dryrun_hardening_mod", "deploy/benchmarks/dryrun_prod_clickhouse_10x_100x.py")
        tiers = {"1x": (1, 1, 1), "10x": (2, 2, 2)}
        self.assertEqual(dry.parse_scales("1x,10x", tiers), ["1x", "10x"])
        with self.assertRaises(ValueError):
            dry.parse_scales("100X", tiers)
        with self.assertRaises(ValueError):
            dry.parse_scales("", tiers)

        attrs = {"project_id": "proj_0042", "customer": {"tier": "enterprise_vip"}}
        dry.blend_sample_attributes(attrs, {"attrs_string": {"project_id": "bad", "customer": "bad", "customer.tier": "bad", "custom_tag": "ok"}})
        self.assertEqual(attrs["project_id"], "proj_0042")
        self.assertEqual(attrs["customer"], {"tier": "enterprise_vip"})
        self.assertEqual(attrs["custom_tag"], "ok")

    def test_chaos_oracle_detects_wrong_trace_id(self):
        chaos = _load_module("chaos_hardening_mod", "deploy/chaos/chaos_soak_runner.py")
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
