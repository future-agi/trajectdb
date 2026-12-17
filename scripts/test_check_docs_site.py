"""Unit tests for the benchmark table and ClickHouse multiplier checks in check_docs_site.py
(TRA-178, TRA-412).

They need only the standard library and the committed benchmark artifacts. The tables below are
copies of pages as published at 4da7aedb6bca and 4be763b166c1; each check must report them.
tests/tra178_412_bench_table_checks.rs runs this file under cargo nextest.
"""

import os
from pathlib import Path
import re
import tempfile
import unittest

import check_docs_site as site

ROOT = Path(__file__).resolve().parents[1]
README = Path("README.md")
SUMMARY = site.RESULTS_SUMMARY
CLICKBENCH = "benchmarks/clickbench/gcp_100m_n2d_standard_32.json"
MULTI_AGENT = "benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json"

# README.md:157-163 at 4da7aedb6bca. The Multi-Agent row has no label of its own; the header
# calls its columns cold, while the artifact records `caches_dropped: []` for both engines.
README_4DA7AED = """\
All rows below ran on one `GCP n2d-standard-32` host (32 vCPU AMD EPYC 7B13, 125 GiB RAM, Local SSD) with SQL result caching disabled (`query_cache_hits = 0`) and Linux OS page caches dropped before cold trials. See [benchmark results](docs/benchmarks/results-summary.md) and [methodology](docs/benchmarks/methodology.md) for full details and reproduction commands.

| Workload and artifact | Comparator (same VM) | Exact parity | TrajectDB cold / hot | Comparator cold / hot |
| --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 | **43 / 43 PASS** | 55.29 s / 6.06 s sum (10.03 GiB) | 84.40 s / 11.58 s sum (18.10 GiB) |
| [TPC-H SF10 (22Q)](benchmarks/tpch/gcp_sf10_n2d_standard_32.json) | DuckDB 2.0.1 | **22 / 22 PASS** | 19.00 s / 1.12 s sum (2.01 GiB) | 26.90 s / 1.77 s sum (2.62 GiB) |
| [Multi-Agent 1M Hot SSD (24Q)](benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json) | ClickHouse 26.12 | **24 / 24 PASS** | 7.14 ms / 2.88 ms P50 | 12.96 ms / 13.44 ms P50 |
| [64-Client Soak](benchmarks/soak/gcp_soak_64_n2d_standard_32.json) / [Cluster](benchmarks/cluster/gcp_multinode_n2d_standard_32.json) | Standalone operational runs | `0` errors, exact | 643.4 QPS soak / 3,532.3 QPS cluster | Uncached (`0` cache hits) |
"""

# docs/benchmarks/results-summary.md:5-13 at 4da7aedb6bca, with the same header problem.
SUMMARY_4DA7AED = """\
All runs below executed on the same Linux virtual machine (`GCP n2d-standard-32`, 32 vCPUs AMD EPYC 7B13, 125 GiB RAM, Local SSD) with SQL result caching disabled (`query_cache_hits = 0`) and Linux OS page caches dropped (`echo 3 > /proc/sys/vm/drop_caches`) before cold trials. Every figure links to its committed JSON artifact.

| Suite and artifact | Scale and comparator | Result cache | Exact parity | TrajectDB cold / hot | Comparator cold / hot | Storage (TrajectDB vs comparator) |
| --- | --- | --- | --- | --- | --- | --- |
| **[ClickBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/clickbench/gcp_100m_n2d_standard_32.json)** | 99,997,497 rows (43 queries) vs same-VM DuckDB 2.0.1 | Off (`0` hits) | **43 / 43 PASS** (`34` exact, `8` tie-break, `1` unordered limit) | 55.286 s sum / 6.063 s sum (507.5 / 36.4 ms geomean) | 84.404 s sum / 11.577 s sum (848.8 / 63.5 ms geomean) | 10.03 GiB vs 18.10 GiB |
| **[TPC-H SF10](https://github.com/future-agi/trajectdb/blob/main/benchmarks/tpch/gcp_sf10_n2d_standard_32.json)** | SF10 (~86.6M rows, 22 queries; Q11 `FRACTION = 1e-5`) vs same-VM DuckDB 2.0.1 | Off (`0` hits) | **22 / 22 PASS** (`max_rel_err <= 3.41e-15`) | 19.004 s sum / 1.122 s sum (644.0 / 36.7 ms geomean) | 26.902 s sum / 1.773 s sum (924.5 / 68.8 ms geomean) | 2.01 GiB vs 2.62 GiB |
| **[Multi-Agent 1M Hot SSD](https://github.com/future-agi/trajectdb/blob/main/benchmarks/prod_200x_suite/gcp_1m_hot_n2d_standard_32.json)** | 1,000,000 spans + 200,000 scores (4 shards, 24 queries, `--compact-payloads`) vs same-VM ClickHouse 26.12 | Off (`0` hits, nonce bypass) | **24 / 24 PASS** (both engines) | 7.14 ms / 2.88 ms P50 (22.14 / 7.23 ms P95) | 12.96 ms / 13.44 ms P50 (64.48 / 39.79 ms P95) | 3.315 GB vs 0.117 GB (`system.parts` `active = 1`) |
| **[64-Client Soak](https://github.com/future-agi/trajectdb/blob/main/benchmarks/soak/gcp_soak_64_n2d_standard_32.json)** | 64 concurrent readers + 2 writers + live compactor (15.1 s, 480k final event rows) | Off | `exact_consistency_verified = true`, `0` errors | 643.4 QPS (`9,745` queries), 34.69 ms P50 / 519.93 ms P99 | Standalone operational soak | 24 live compactions |
| **[Multi-Process Cluster](https://github.com/future-agi/trajectdb/blob/main/benchmarks/cluster/gcp_multinode_n2d_standard_32.json)** | 2 shards + coordinator, 32 clients, 50,000 spans (15.0 s) | Off (`0` coord hits) | Exact scatter-gather (`50,000` spans), `0` errors | 3,532.3 scatter-gather QPS (`53,025` queries), 8.83 ms P50 / 13.59 ms P99 | Standalone cluster soak | 2 local shards |
"""

# The ClickBench rows of README.md:162-164 and results-summary.md:7-9 at 4be763b166c1, with
# rounded and unit-converted figures.
README_ROUNDED = """\
| Workload and artifact | Comparator | Cache drop | Result check | TrajectDB (latency · storage · load/ingest) | Comparator (latency · storage · load/ingest) |
| --- | --- | --- | --- | --- | --- |
| [ClickBench 100M (43Q)](benchmarks/clickbench/gcp_100m_n2d_standard_32.json) | DuckDB 2.0.1 (same VM) | Yes (OS caches dropped) | **43 / 43 PASS** vs DuckDB: `34` exact; `8` tie-break and `1` unordered-`LIMIT` matches where the SQL leaves row order open | 55.29 s / 6.06 s cold/hot sum · 10.03 GiB · load not captured (`null`) | 84.40 s / 11.58 s cold/hot sum · 18.10 GiB · 79.76 s load |
"""
SUMMARY_ROUNDED = """\
| Suite and artifact | Scale and comparator | Cache policy | Result check | TrajectDB latency | Comparator latency | Storage and load/ingest (TrajectDB vs comparator) |
| --- | --- | --- | --- | --- | --- | --- |
| **[ClickBench](https://github.com/future-agi/trajectdb/blob/main/benchmarks/clickbench/gcp_100m_n2d_standard_32.json)** | 99,997,497 rows (43 queries) vs same-VM DuckDB 2.0.1 | TrajectDB result cache off (`0` TrajectDB hits; DuckDB hit count not recorded); **OS caches dropped** before cold trials | **43 / 43 PASS** vs DuckDB: `34` exact; `8` tie-break and `1` unordered-`LIMIT` matches where the SQL leaves row order open | Cold 55.286 s / hot 6.063 s sum (507.5 / 36.4 ms geomean) | Cold 84.404 s / hot 11.577 s sum (848.8 / 63.5 ms geomean) | 10.03 GiB vs 18.10 GiB · load not captured (`null`) vs 79.76 s |
"""


def header_error(page, header_line, row_line):
    return (f"{page}:{header_line}: {MULTI_AGENT} records no cache drop, but the header of the "
            f"table holding it (row {row_line}) labels a column cold")


def setUpModule():
    # The checks read pages and artifacts by repository-relative path.
    os.chdir(ROOT)


class CacheDropLabelTests(unittest.TestCase):
    def test_artifact_records_no_cache_drop(self):
        self.assertTrue(site.records_no_cache_drop(MULTI_AGENT))
        self.assertFalse(site.records_no_cache_drop(CLICKBENCH))

    def test_4da7aed_readme_header_is_reported(self):
        errors = list(site.cache_drop_label_errors(README, README_4DA7AED))
        self.assertEqual(errors, [header_error(README, 3, 7)])

    def test_4da7aed_results_summary_header_is_reported(self):
        errors = list(site.cache_drop_label_errors(SUMMARY, SUMMARY_4DA7AED))
        self.assertEqual(errors, [header_error(SUMMARY, 3, 7)])

    def test_cold_header_without_a_no_drop_row_passes(self):
        table = "\n".join(line for line in README_4DA7AED.splitlines() if MULTI_AGENT not in line)
        self.assertEqual(list(site.cache_drop_label_errors(README, table)), [])

    def test_row_label_is_reported_in_any_case(self):
        table = (
            "| Workload and artifact | Cache drop | Latency |\n"
            "| --- | --- | --- |\n"
            f"| [Multi-Agent 1M Hot SSD (24Q)]({MULTI_AGENT}) | yes | 7.14 ms / 2.88 ms P50 |\n"
        )
        self.assertEqual(
            list(site.cache_drop_label_errors(README, table)),
            [f"README.md:3: {MULTI_AGENT} records no cache drop; do not label the row cold or Yes"],
        )

    def test_current_pages_pass(self):
        for page in (README, SUMMARY):
            self.assertIn(MULTI_AGENT, page.read_text(), f"{page} no longer links the Multi-Agent artifact")
        self.assertEqual(list(site.check_cache_drop_labels()), [])


class SameVmFigureTests(unittest.TestCase):
    def test_rounded_readme_row_is_reported(self):
        errors = list(site.check_same_vm_benchmarks({README: README_ROUNDED}))
        for missing in ("TrajectDB missing '55,285.713 ms / 6,063.107 ms cold/hot sum'",
                        "TrajectDB missing '10,772,371,913 bytes'",
                        "comparator missing '84,404.384 ms / 11,576.59 ms cold/hot sum'",
                        "comparator missing '19,433,271,296 bytes'",
                        "comparator missing '79.759 s load'"):
            self.assertIn(f"README.md:3: {CLICKBENCH} {missing}", errors)

    def test_rounded_results_summary_row_is_reported(self):
        errors = list(site.check_same_vm_benchmarks({SUMMARY: SUMMARY_ROUNDED}))
        for figure in ("55285.713", "6063.107", "10772371913", "84404.384", "11576.59",
                       "19433271296", "79.759"):
            self.assertIn(f"{SUMMARY}:3: {CLICKBENCH} figure {figure} is not quoted as the artifact records it",
                          errors)

    def test_current_pages_pass(self):
        self.assertEqual(list(site.check_same_vm_benchmarks()), [])


MULTIPLIER_ERROR = "state what the ClickHouse multiplier measures and link its artifact"


class ClickHouseMultiplierTests(unittest.TestCase):
    def test_bare_multiplier_is_reported(self):
        for prose in ("TrajectDB is 10x faster than ClickHouse.",
                      "**138.6× faster cold P95 than ClickHouse**",
                      "about 2.5 X Faster Than clickhouse on A1"):
            with self.subTest(prose=prose):
                self.assertEqual(list(site.bare_multiplier_errors("page.md:4", prose)),
                                 [f"page.md:4: {MULTIPLIER_ERROR}"])

    def test_scoped_figures_pass(self):
        for prose in ("a 1.94× per-query cold median speedup over ClickHouse across all 24 queries",
                      "lower first-run latency than ClickHouse on 18 of 24 queries",
                      "ClickHouse answered 10x more queries"):
            with self.subTest(prose=prose):
                self.assertEqual(list(site.bare_multiplier_errors("page.md:4", prose)), [])

    def test_docs_prose_is_reported_but_not_code_or_readme(self):
        # Inline code and tagged examples may quote the phrase; the README keeps its own wording.
        text = ("TrajectDB is 10x faster than ClickHouse.\n"
                "Do not write `10x faster than ClickHouse`.\n"
                "<!-- illustrative -->\n"
                "```text\n"
                "10x faster than ClickHouse\n"
                "```\n")
        page = Path("docs/page.md")
        with tempfile.TemporaryDirectory() as tmp:
            os.chdir(tmp)
            try:
                page.parent.mkdir()
                page.write_text(text)
                README.write_text(text)
                page_errors = list(site.check_page(page))
                readme_errors = list(site.check_page(README))
            finally:
                os.chdir(ROOT)
        self.assertEqual(page_errors, [f"{page}:1: {MULTIPLIER_ERROR}"])
        self.assertEqual(readme_errors, [])

    def test_readme_section1_benchmark_methodology_disclosures(self):
        text = README.read_text()
        for required in (
            "untagged pre-release/master server build",
            "2.01×",
            "3.45×",
            "30.04×",
            "1.84×",
            "2.31×",
            "6.92×",
            "`A2`",
            "`C4`",
            "`A5`",
            "`A6`",
        ):
            self.assertIn(required, text)

    def test_current_docs_pages_pass(self):
        # Walk every page as check_page does: skip fenced examples, inline code and link targets.
        for page in sorted(Path("docs").rglob("*.md")):
            fence = None
            for lineno, line in enumerate(page.read_text().splitlines(), 1):
                if fence:
                    if line.strip() == fence:
                        fence = None
                    continue
                if opening := site.FENCE.match(line):
                    fence = opening[1]
                    continue
                prose = re.sub(r"`[^`]*`|\]\([^)]+\)", "", line)
                self.assertEqual(list(site.bare_multiplier_errors(f"{page}:{lineno}", prose)), [])


if __name__ == "__main__":
    unittest.main()
