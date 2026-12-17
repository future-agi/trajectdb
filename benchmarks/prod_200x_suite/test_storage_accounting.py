"""Regression tests for the 200x harness storage inputs (TRA-24).

Tiny deterministic fixtures drive `bench_200x_vs_clickhouse.py` with no targets, so no TrajectDB,
ClickHouse or object store is needed (stdlib only). Run from the repository root:

    python3 -m unittest benchmarks/prod_200x_suite/test_storage_accounting.py -v
"""
from __future__ import annotations

import json
import subprocess
import sys
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

sys.path.insert(0, str(Path(__file__).resolve().parent))

import bench_200x_vs_clickhouse as bench  # noqa: E402

_HARNESS = Path(__file__).resolve().with_name("bench_200x_vs_clickhouse.py")
_OVERRIDE_FLAGS = (
    "--traject-hot-bytes",
    "--traject-cold-gcs-bytes",
    "--traject-cold-local-bytes",
    "--ch-hot-bytes",
    "--ch-cold-gcs-bytes",
    "--ch-cold-local-bytes",
)


class StorageAccounting(unittest.TestCase):
    def setUp(self) -> None:
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.truth = {
            "dataset_meta": {
                "total_spans": 10,
                "scores_count": 2,
                "shards": 1,
                "total_raw_bytes": 1_000_000_000,
                "spans_raw_bytes": 900_000_000,
                "avg_span_raw_bytes": 90_000_000,
                "hierarchy_counts": {"orgs": 1, "workspaces": 1, "customers": 1, "projects": 1},
            }
        }
        # Both diagnostic whole-prefix keys (old and new name) must be ignored by the report.
        self.stats = {
            "cold_gcs_measured_bytes": 999_999_999,
            "diagnostic_prefix_du_bytes": 999_999_999,
            "tables": {
                table: {"storage": {"bytes_on_disk": size, "total_rows": 10 if table.startswith("spans") else 2}}
                for table, size in (
                    ("spans_hot", 70_000_000),
                    ("scores_hot", 10_000_000),
                    ("spans_cold_gcs", 60_000_000),
                    ("scores_cold_gcs", 11_000_000),
                )
            },
        }

    def run_report(self, *extra: str, fail: bool = False) -> dict:
        for filename, obj in (("gt.json", self.truth), ("ch.json", self.stats), ("bulk.json", {"compressed_bytes": 50_000_000})):
            (self.root / filename).write_text(json.dumps(obj), encoding="utf-8")
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                str(_HARNESS),
                "--targets",
                "",
                "--ground-truth",
                "gt.json",
                "--out-dir",
                ".",
                "--ch-load-stats",
                "ch.json",
                "--traject-bulk-report",
                "bulk.json",
                *extra,
            ],
            cwd=self.root,
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )
        if fail:
            self.assertNotEqual(proc.returncode, 0, proc.stdout)
            self.assertFalse((self.root / "public.md").exists())
            return {"stderr": proc.stderr}
        self.assertEqual(proc.returncode, 0, proc.stderr)
        return json.loads((self.root / "report_200x.json").read_text(encoding="utf-8"))

    def test_same_active_parts_metric_and_diagnostic_du_ignored(self) -> None:
        report = self.run_report()
        measured = report["tco"]["measured_storage"]
        self.assertEqual(measured["ch_hot"]["stored_gb"], 0.08)
        self.assertEqual(measured["ch_cold"]["stored_gb"], 0.071)
        self.assertEqual(report["cli_byte_overrides"], {})
        self.assertFalse(report["has_cli_byte_overrides"])
        for target in ("ch_hot", "ch_cold"):
            self.assertEqual(report["storage_sources"][target], bench.CH_ACTIVE_PARTS_SOURCE)
        self.assertEqual(
            report["storage_inputs"]["ch_cold"]["tables"],
            {"spans_cold_gcs": 60_000_000, "scores_cold_gcs": 11_000_000},
        )
        self.assertEqual(report["storage_inputs"]["traject_hot"]["stored_bytes"], 50_000_000)
        self.assertEqual(report["storage_sources"]["traject_hot"], bench.TRAJECT_BULK_REPORT_SOURCE)
        # The bulk report's local bytes are not an object-store size: no inventory, no cold size.
        self.assertNotIn("stored_bytes", report["storage_inputs"]["traject_cold"])
        self.assertNotIn("traject_cold", report["storage_sources"])
        self.assertIsNone(measured["traject_cold"]["compression_ratio"])

    def test_explicit_overrides_recorded_and_publication_refused(self) -> None:
        for flag in _OVERRIDE_FLAGS:
            key = flag[2:].replace("-", "_")
            report = self.run_report(flag, "123456789")
            self.assertEqual(report["cli_byte_overrides"], {key: 123456789})
            self.assertTrue(report["has_cli_byte_overrides"])
            refused = self.run_report(flag, "123456789", "--public-report", "public.md", fail=True)
            self.assertIn("override", refused["stderr"])
        # An explicit 0 is an override too.
        report = self.run_report("--ch-cold-local-bytes", "0")
        self.assertEqual(report["cli_byte_overrides"], {"ch_cold_local_bytes": 0})
        refused = self.run_report("--ch-cold-local-bytes", "0", "--public-report", "public.md", fail=True)
        self.assertIn("override", refused["stderr"])

    def test_cold_local_override_alone_is_not_a_stored_size(self) -> None:
        report = self.run_report("--traject-cold-local-bytes", "123456789")
        self.assertNotIn("stored_bytes", report["storage_inputs"]["traject_cold"])
        self.assertIsNone(report["tco"]["measured_storage"]["traject_cold"]["compression_ratio"])

    def test_negative_override_rejected_before_any_report(self) -> None:
        refused = self.run_report("--ch-hot-bytes", "-5", fail=True)
        self.assertIn("negative", refused["stderr"])
        self.assertFalse((self.root / "report_200x.json").exists())

    def test_missing_scores_or_row_mismatch_never_counted_as_full_load(self) -> None:
        del self.stats["tables"]["scores_hot"]
        self.stats["tables"]["scores_cold_gcs"]["storage"]["total_rows"] = 1
        report = self.run_report()
        for target, table in (("ch_hot", "scores_hot"), ("ch_cold", "scores_cold_gcs")):
            self.assertNotIn("stored_bytes", report["storage_inputs"][target])
            self.assertIn(table, report["storage_inputs"][target]["reason"])
            self.assertNotIn(target, report["storage_sources"])
            self.assertIsNone(report["tco"]["measured_storage"][target]["compression_ratio"])

    def test_cold_inventory_counts_each_object_once(self) -> None:
        inventory = self.root / "inventory.txt"
        row = "  42000000  2025-01-01T00:00:00Z  gs://fixture/shard_0/a\n"
        inventory.write_text(
            "gs://fixture/shard_0/:\n"
            + row
            + row.replace("42000000", "3000000").replace("/a", "/b")
            + "TOTAL: 2 objects, 45000000 bytes\n",
            encoding="utf-8",
        )
        report = self.run_report("--traject-cold-inventory", "inventory.txt")
        cold = report["storage_inputs"]["traject_cold"]
        self.assertEqual(cold["stored_bytes"], 45_000_000)
        self.assertEqual(cold["gcs_bytes"], 45_000_000)
        self.assertEqual(cold["local_ssd_bytes"], 0)
        self.assertEqual(cold["objects"], 2)
        self.assertEqual(report["storage_sources"]["traject_cold"], bench.TRAJECT_COLD_INVENTORY_SOURCE)

    def test_duplicate_inventory_object_fails_before_any_report(self) -> None:
        inventory = self.root / "inventory.txt"
        row = "  42000000  2025-01-01T00:00:00Z  gs://fixture/shard_0/a\n"
        inventory.write_text(row + row, encoding="utf-8")
        refused = self.run_report("--traject-cold-inventory", "inventory.txt", fail=True)
        self.assertIn("duplicate", refused["stderr"])
        self.assertFalse((self.root / "report_200x.json").exists())


class ColdInventoryParser(unittest.TestCase):
    def setUp(self) -> None:
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "inventory.txt"

    def test_unexpected_row_rejected(self) -> None:
        self.path.write_text("not-a-size  2025-01-01T00:00:00Z  gs://fixture/a\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unexpected row"):
            bench.cold_inventory(self.path)
        self.path.write_text("  42  2025-01-01T00:00:00Z  /local/file\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "unexpected row"):
            bench.cold_inventory(self.path)

    def test_empty_inventory_rejected(self) -> None:
        self.path.write_text("TOTAL: 0 objects, 0 bytes\n", encoding="utf-8")
        with self.assertRaisesRegex(ValueError, "empty"):
            bench.cold_inventory(self.path)


class PublicReportNeedsMeasuredStorage(unittest.TestCase):
    def test_target_without_stored_size_blocks_publication(self) -> None:
        report = {
            "cli_byte_overrides": {},
            "has_cli_byte_overrides": False,
            "targets": {"traject_hot": {}, "ch_hot": {}},
            "storage_inputs": {"traject_hot": {"stored_bytes": 5}, "ch_hot": {"reason": "scores_hot missing"}},
        }
        blocked = bench.public_report_blockers(report)
        self.assertEqual(len(blocked), 1)
        self.assertIn("ch_hot", blocked[0])
        report["storage_inputs"]["ch_hot"] = {"stored_bytes": 7}
        self.assertEqual(bench.public_report_blockers(report), [])


if __name__ == "__main__":
    unittest.main()
