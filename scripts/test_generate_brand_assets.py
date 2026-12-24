#!/usr/bin/env python3
"""The brand generator draws benchmark figures only from a committed report.

scripts/generate_brand_assets.py draws benchmark results only from a committed report (the GIF,
the architecture diagram and the hero's trace frame carry labelled illustrative figures):

- load_benchmark_data contains no numeric literal other than 0, 1 and 2;
- without --bench-json the script exits with status 2 and writes nothing;
- a report outside benchmarks/ is refused;
- a report that lacks a field a chart needs is refused instead of filled in;
- a stored size is drawn only when the report records the one source the 200x harness writes
  for that target, and a report with CLI byte overrides is refused;
- a report without provenance, or whose session the harness refused (public_report_blockers),
  is refused, and so is a stress run whose result-cache counter was unread or shows hits;
- a target with no stress run gets no stress row, and the stress heading and error line are
  read from the report;
- an untracked report, or one changed after its commit, is refused;
- a chart PNG that records a report sha256 must name a committed file with that hash;
- a chart PNG that records no report, and an architecture diagram without the generator's
  illustrative label, must be a legacy image pinned by sha256 in LEGACY_PNG_SHA256.

tests/e2e_brand_asset_figures.rs runs this file in CI. It needs only the standard library:
the generator imports Pillow only when it draws.
"""

import ast
import copy
import hashlib
import json
import os
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
ROOT = SCRIPTS.parent
GENERATOR = SCRIPTS / "generate_brand_assets.py"
sys.path.insert(0, str(SCRIPTS))

import generate_brand_assets as gba  # noqa: E402

CHART_PNGS = ("docs/assets/hero-banner.png", "docs/assets/benchmark-comparison.png")
ARCHITECTURE_PNG = "docs/assets/why-trajectdb-architecture.png"
# Images committed before the generator recorded, inside the PNG, which report its figures
# come from. All legacy Dec-14 PNGs have been regenerated with provenance/illustrative tEXt
# metadata or withdrawn and removed, so this map stays empty.
LEGACY_PNG_SHA256: dict[str, str] = {}
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"


def png_text_chunks(data: bytes) -> dict[str, str]:
    """tEXt keyword -> value for every tEXt chunk of a PNG."""
    if data[:8] != PNG_SIGNATURE:
        raise ValueError("not a PNG file")
    out: dict[str, str] = {}
    pos = 8
    while pos + 8 <= len(data):
        length, kind = struct.unpack(">I4s", data[pos:pos + 8])
        body = data[pos + 8:pos + 8 + length]
        if kind == b"tEXt":
            key, _, value = body.partition(b"\0")
            out[key.decode("latin-1")] = value.decode("latin-1")
        if kind == b"IEND":
            break
        pos += 12 + length
    return out


def png_chunk(kind: bytes, body: bytes) -> bytes:
    return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))


def target(parity: int = 24) -> dict:
    return {
        "parity_passed": parity,
        "parity_total": 24,
        "summary_latency": {"warm_p50_ms": 1.5, "warm_p95_ms": 3.25, "cold_p50_ms": 20.5},
        "cat_d_stress": {"qps": 150.4, "p50_ms": 7.5, "concurrency": 32, "error_rate_pct": 0.0,
                         "total_queries": 500, "error_queries": 0, "oom_count": 0,
                         "query_cache_hits_delta": {"total_cache_hits_delta": 0}},
    }


def report() -> dict:
    """A minimal report in the shape bench_200x_vs_clickhouse.py writes."""
    return {
        "schema_version": "200x_report_v1",
        "provenance": {"schema": "bench_result_v2"},
        "public_report_blockers": [],
        "dataset_meta": {"total_spans": 1000, "total_raw_bytes": 4_000_000_000, "shards": 2},
        "storage_sources": dict(gba.BENCH_STORAGE_SOURCES),
        "cli_byte_overrides": {},
        "has_cli_byte_overrides": False,
        "targets": {name: target() for name in ("traject_hot", "traject_cold", "ch_hot", "ch_cold")},
        "tco": {
            "pricing_model": {"gcs_standard_usd_per_gb_mo": 0.02, "ssd_pd_usd_per_gb_mo": 0.17},
            "measured_storage": {
                "traject_hot": {"stored_gb": 0.5, "compression_ratio": 8.0},
                "traject_cold": {"stored_gb": 0.4, "compression_ratio": 10.0},
                "ch_hot": {"stored_gb": 0.8, "compression_ratio": 5.0},
                "ch_cold": {"stored_gb": 0.9, "compression_ratio": 4.44},
            },
            "linear_scaling_curve": [
                {"scale": "1x (Baseline)", "status": "Measured", "raw_gb": 10.95},
                {"scale": "200x (This Run)", "status": "Measured", "raw_gb": 4.0},
                {"scale": "10 TB Raw", "status": "Linearly Projected", "raw_gb": 10_000.0},
            ],
            "tco_projections": [
                {
                    "tier": "10 TB Raw (~360M Spans)",
                    "engines": {
                        "ch_hot": {"storage_cost_usd_mo": 340.0},
                        "ch_cold": {"storage_cost_usd_mo": 45.0},
                        "traject_cold": {"storage_cost_usd_mo": 20.0},
                    },
                }
            ],
        },
    }


class LoaderTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "report_200x.json"

    def load(self, data):
        self.path.write_text(json.dumps(data), encoding="utf-8")
        return gba.load_benchmark_data(self.path)

    def test_load_benchmark_data_has_no_numeric_literal(self):
        tree = ast.parse(GENERATOR.read_text(encoding="utf-8"))
        func = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "load_benchmark_data")
        literals = sorted({
            repr(node.value) for node in ast.walk(func)
            if isinstance(node, ast.Constant) and isinstance(node.value, (int, float))
            and not isinstance(node.value, bool) and node.value not in (0, 1, 2)
        })
        self.assertEqual(literals, [], "load_benchmark_data must read every figure from the report")

    def test_figures_come_from_the_report(self):
        data = self.load(report())
        self.assertEqual(data["hero_kpis"][1], ("150 QPS", "Cold GCS 32-worker stress", "7.5 ms P50 · 0.00% errors"))
        self.assertEqual(data["hero_kpis"][2][0], "96/96")
        self.assertEqual((data["parity_ok"], data["parity_tot"]), (96, 96))
        self.assertIn("1,000 spans", data["subtitle"])
        self.assertIn("4.0 GB raw JSON", data["subtitle"])
        self.assertIn("$0.17/GB-mo", data["tco_note"])
        self.assertIn("$0.02/GB-mo", data["tco_note"])
        self.assertEqual(data["scaling_curve"][0], {
            "label": "200×", "raw_gb": 4.0, "traject_gb": 0.4, "ch_gb": 0.9, "measured": True})
        self.assertEqual(data["callout_value"], "2.25×")
        self.assertEqual(data["latency_rows"][0], ("Traject Hot SSD", 1.5, 3.25, 20.5, True))
        self.assertEqual(data["stress_heading"], "32-worker concurrent stress (500 mixed queries)")
        self.assertEqual(gba.stress_proof_line(data), "0.00% errors (0 of 2,000 stress queries) · 0 OOMs")

    def test_stress_heading_and_error_line_follow_the_report(self):
        data = report()
        data["targets"]["ch_hot"]["cat_d_stress"].update(concurrency=16, error_queries=20, oom_count=None)
        loaded = self.load(data)
        self.assertEqual(loaded["stress_heading"], "Concurrent stress (worker and query counts differ by target)")
        # 20 errors of 2,000 queries; one run recorded no OOM count, so none is drawn.
        self.assertEqual(gba.stress_proof_line(loaded), "1.00% errors (20 of 2,000 stress queries)")

    def test_target_without_a_stress_run_gets_no_row(self):
        data = report()
        del data["targets"]["ch_cold"]["cat_d_stress"]
        loaded = self.load(data)
        self.assertEqual([row[0] for row in loaded["cat_d_rows"]],
                         ["Traject Hot SSD", "Traject Cold GCS", "ClickHouse Hot"])
        self.assertTrue(all(row[1] > 0 and row[2] > 0 for row in loaded["cat_d_rows"]))
        self.assertIsNone(loaded["cold_qps_ratio"])
        self.assertEqual(loaded["stress_total"], 1500)

    def test_stress_run_without_a_read_counter_or_with_hits_is_refused(self):
        data = report()
        data["targets"]["traject_hot"]["cat_d_stress"]["query_cache_hits_delta"] = None
        with self.assertRaises(SystemExit) as refused:
            self.load(data)
        self.assertIn("targets.traject_hot.cat_d_stress has no read result-cache counter", str(refused.exception))
        data = report()
        data["targets"]["ch_cold"]["cat_d_stress"]["query_cache_hits_delta"] = {"total_cache_hits_delta": 1999}
        with self.assertRaises(SystemExit) as refused:
            self.load(data)
        self.assertIn("1999 result-cache hits", str(refused.exception))
        data = report()
        del data["targets"]["ch_hot"]["cat_d_stress"]["total_queries"]
        with self.assertRaises(SystemExit) as refused:
            self.load(data)
        self.assertIn("total_queries", str(refused.exception))

    def test_refused_or_unchecked_session_is_refused(self):
        data = report()
        data["public_report_blockers"] = ["cold protocols differ within the cold tier"]
        with self.assertRaises(SystemExit) as refused:
            self.load(data)
        self.assertIn("refused to publish this session: cold protocols differ", str(refused.exception))
        data = report()
        del data["public_report_blockers"]
        with self.assertRaises(SystemExit) as refused:
            self.load(data)
        self.assertIn("records no public_report_blockers", str(refused.exception))
        data = report()
        del data["provenance"]
        with self.assertRaises(SystemExit) as refused:
            self.load(data)
        self.assertIn("no provenance block", str(refused.exception))

    def test_missing_field_is_refused_not_filled_in(self):
        for path in (
            ("dataset_meta", "total_spans"),
            ("dataset_meta", "total_raw_bytes"),
            ("dataset_meta", "shards"),
            ("tco", "pricing_model", "ssd_pd_usd_per_gb_mo"),
            ("targets", "traject_cold", "cat_d_stress", "qps"),
            ("targets", "traject_cold", "cat_d_stress", "concurrency"),
            ("targets", "traject_cold", "cat_d_stress", "error_rate_pct"),
            ("targets", "ch_hot", "summary_latency", "warm_p50_ms"),
        ):
            with self.subTest(path=".".join(path)):
                data = copy.deepcopy(report())
                parent = data
                for key in path[:-1]:
                    parent = parent[key]
                del parent[path[-1]]
                with self.assertRaises(SystemExit) as refused:
                    self.load(data)
                self.assertIn(path[-1], str(refused.exception))

    def test_report_without_storage_or_latency_is_refused(self):
        data = report()
        data["tco"]["measured_storage"] = {}
        with self.assertRaises(SystemExit):
            self.load(data)
        data = report()
        for result in data["targets"].values():
            del result["summary_latency"]
        with self.assertRaises(SystemExit):
            self.load(data)

    def test_stored_size_needs_its_recorded_source(self):
        data = report()
        del data["storage_sources"]["traject_hot"]
        with self.assertRaises(SystemExit) as refused:
            self.load(data)
        self.assertIn("traject_hot", str(refused.exception))
        data = report()
        data["storage_sources"]["ch_cold"] = "cli_override:--ch-cold-gcs-bytes"
        with self.assertRaises(SystemExit) as refused:
            self.load(data)
        self.assertIn("ch_cold", str(refused.exception))

    def test_byte_overrides_are_refused(self):
        data = report()
        data["cli_byte_overrides"] = {"ch_cold_gcs_bytes": 1}
        data["has_cli_byte_overrides"] = True
        with self.assertRaises(SystemExit) as refused:
            self.load(data)
        self.assertIn("the report uses CLI byte overrides", str(refused.exception))

    def test_report_outside_benchmarks_is_refused(self):
        self.path.write_text(json.dumps(report()), encoding="utf-8")
        with self.assertRaises(SystemExit) as refused:
            gba.resolve_bench_json(self.path)
        self.assertIn("under benchmarks/", str(refused.exception))


class CommandLineTests(unittest.TestCase):
    def run_generator(self, *args):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        out = Path(tmp.name) / "assets"
        done = subprocess.run(
            [sys.executable, str(GENERATOR), "--out-dir", str(out), "--skip-gif", "--skip-badges", *args],
            cwd=ROOT, capture_output=True, text=True, timeout=120, check=False,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        written = sorted(p.name for p in out.rglob("*")) if out.exists() else []
        return done, written

    def test_without_bench_json_exits_2_and_writes_nothing(self):
        done, written = self.run_generator()
        self.assertEqual(done.returncode, 2, done.stderr)
        self.assertIn("--bench-json", done.stderr)
        self.assertEqual(written, [])

    def test_uncommitted_report_is_refused_before_drawing(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "report_200x.json"
        path.write_text(json.dumps(report()), encoding="utf-8")
        done, written = self.run_generator("--bench-json", str(path))
        self.assertNotEqual(done.returncode, 0, done.stdout)
        self.assertIn("under benchmarks/", done.stderr)
        self.assertEqual(written, [])

    def test_untracked_or_modified_report_is_refused(self):
        # resolve_bench_json's git checks, in a scratch repository: an untracked report and a
        # report changed after its commit are both refused; the committed bytes are accepted.
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)

        def git(*args):
            subprocess.run(
                ["git", "-C", str(root), "-c", "user.name=test", "-c", "user.email=test@example.invalid",
                 "-c", "commit.gpgsign=false", *args],
                check=True, capture_output=True, timeout=60,
            )

        git("init", "-q")
        path = root / "benchmarks" / "x.json"
        path.parent.mkdir()
        path.write_text(json.dumps(report()), encoding="utf-8")
        with self.assertRaises(SystemExit) as refused:
            gba.resolve_bench_json(path, repo_root=root)
        self.assertIn("is not tracked by git", str(refused.exception))
        git("add", "benchmarks/x.json")
        git("commit", "-q", "-m", "report")
        rel, sha256 = gba.resolve_bench_json(path, repo_root=root)
        self.assertEqual(rel, "benchmarks/x.json")
        self.assertEqual(sha256, hashlib.sha256(path.read_bytes()).hexdigest())
        path.write_text(json.dumps(report()) + "\n", encoding="utf-8")
        with self.assertRaises(SystemExit) as refused:
            gba.resolve_bench_json(path, repo_root=root)
        self.assertIn("has uncommitted changes", str(refused.exception))


class ChartProvenanceTests(unittest.TestCase):
    def test_png_text_parser_reads_the_artifact_chunks(self):
        sha = "ab" * 32
        png = (PNG_SIGNATURE
               + png_chunk(b"tEXt", gba.PNG_ARTIFACT_PATH_KEY.encode() + b"\0benchmarks/x.json")
               + png_chunk(b"tEXt", gba.PNG_ARTIFACT_SHA256_KEY.encode() + b"\0" + sha.encode())
               + png_chunk(b"IEND", b""))
        self.assertEqual(png_text_chunks(png), {
            gba.PNG_ARTIFACT_PATH_KEY: "benchmarks/x.json",
            gba.PNG_ARTIFACT_SHA256_KEY: sha,
        })

    def assert_pinned_legacy_image(self, rel, data):
        """`rel` is an image drawn before the generator recorded its source, unchanged since."""
        self.assertIn(rel, LEGACY_PNG_SHA256,
                      f"{rel} records no source and is not a pinned legacy image: regenerate it with "
                      "scripts/generate_brand_assets.py")
        pinned = LEGACY_PNG_SHA256[rel]
        self.assertIsNotNone(pinned, f"{rel}: legacy image not pinned; set LEGACY_PNG_SHA256[{rel!r}] "
                                     f"to the sha256 of the committed file (shasum -a 256 {rel})")
        self.assertEqual(hashlib.sha256(data).hexdigest(), pinned,
                         f"{rel} changed but records no source: regenerate it with "
                         "scripts/generate_brand_assets.py instead")

    def test_chart_pngs_name_a_committed_report_with_their_hash(self):
        # Every chart regenerated from a report names it, and the hash must match the committed
        # bytes. A chart without that chunk must be a pinned legacy image, byte for byte. When a
        # chart PNG has been withdrawn and removed, it must have no legacy pin and must not be
        # embedded in README.md or any i18n/README.*.md translation.
        readmes = [ROOT / "README.md", *sorted((ROOT / "i18n").glob("README.*.md"))]
        for rel in CHART_PNGS:
            with self.subTest(png=rel):
                target_path = ROOT / rel
                if not target_path.exists():
                    self.assertNotIn(rel, LEGACY_PNG_SHA256, f"{rel} is gone: remove its legacy pin")
                    fname = target_path.name
                    for readme in readmes:
                        self.assertNotIn(
                            fname,
                            readme.read_text(encoding="utf-8"),
                            f"{readme.relative_to(ROOT)} still references removed chart {rel}",
                        )
                    continue
                data = target_path.read_bytes()
                chunks = png_text_chunks(data)
                if gba.PNG_ARTIFACT_SHA256_KEY not in chunks:
                    self.assertNotIn(gba.PNG_ARTIFACT_PATH_KEY, chunks)
                    self.assert_pinned_legacy_image(rel, data)
                    continue
                self.assertNotIn(rel, LEGACY_PNG_SHA256, f"{rel} now records its report: remove its legacy pin")
                artifact = chunks.get(gba.PNG_ARTIFACT_PATH_KEY, "")
                self.assertTrue(artifact.startswith("benchmarks/"), artifact)
                path = ROOT / artifact
                self.assertTrue(path.is_file(), f"{rel} names {artifact}, which is not committed")
                self.assertEqual(hashlib.sha256(path.read_bytes()).hexdigest(),
                                 chunks[gba.PNG_ARTIFACT_SHA256_KEY],
                                 f"{rel} was drawn from a different version of {artifact}")

    def test_architecture_diagram_is_the_generators_or_a_pinned_legacy_image(self):
        # The generator labels the diagram's figures as illustrations; an older diagram may
        # show withdrawn benchmark figures, so it must be the pinned legacy file.
        data = (ROOT / ARCHITECTURE_PNG).read_bytes()
        chunks = png_text_chunks(data)
        if chunks.get(gba.PNG_FIGURES_KEY) == gba.PNG_FIGURES_ILLUSTRATIVE:
            self.assertNotIn(ARCHITECTURE_PNG, LEGACY_PNG_SHA256,
                             f"{ARCHITECTURE_PNG} is now generated: remove its legacy pin")
            return
        self.assert_pinned_legacy_image(ARCHITECTURE_PNG, data)

    def test_legacy_pins_name_existing_unregenerated_images(self):
        self.assertTrue(set(LEGACY_PNG_SHA256) <= {*CHART_PNGS, ARCHITECTURE_PNG}, LEGACY_PNG_SHA256)
        for rel in LEGACY_PNG_SHA256:
            with self.subTest(png=rel):
                self.assertTrue((ROOT / rel).is_file(), f"{rel} is gone: remove its legacy pin")

    def test_architecture_diagram_is_written_with_its_label(self):
        # Drawing needs Pillow, which this test does not import: check the call instead.
        tree = ast.parse(GENERATOR.read_text(encoding="utf-8"))
        func = next(node for node in tree.body
                    if isinstance(node, ast.FunctionDef) and node.name == "render_architecture_diagram")
        names = {node.id for node in ast.walk(func) if isinstance(node, ast.Name)}
        self.assertTrue({"save_crisp_png", "PNG_FIGURES_KEY", "PNG_FIGURES_ILLUSTRATIVE"} <= names, names)
        png = (PNG_SIGNATURE
               + png_chunk(b"tEXt", gba.PNG_FIGURES_KEY.encode() + b"\0" + gba.PNG_FIGURES_ILLUSTRATIVE.encode())
               + png_chunk(b"IEND", b""))
        self.assertEqual(png_text_chunks(png), {gba.PNG_FIGURES_KEY: gba.PNG_FIGURES_ILLUSTRATIVE})


if __name__ == "__main__":
    unittest.main()
