"""1B scorecard Parity cells must match the committed JSON statuses.

The committed 1M verification record (verification_1m_2026-12-12.json) must also agree
with itself and with the committed oracle_1m.json.

Run from the repository root:

    python3 -m unittest benchmarks/searchbench/test_scorecard_parity_cells.py -v
"""
from collections import Counter
import hashlib
import json
import re
import statistics
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent

SCORECARDS = {
    "SCORECARD_1B_GCP_VS_DATADOG.md": "gcp_1b_gcs_c4a_standard_16.json",
    "SCORECARD_1B_GCP_V2_INVENTIONS.md": "gcp_1b_gcs_v2_inventions_c4a_standard_16.json",
    "SCORECARD_1B_GCP_V3_FINAL.md": "gcp_1b_gcs_v3_c4a_standard_16.json",
}

# The per-query section heading, and a row of its table: the row starts with the
# query id and ends with the Parity cell.
SECTION_RE = re.compile(r"^## \d+\. (Complete|Full) Per-Query 1B Table")
ROW_RE = re.compile(r"^\| (Q\d\d) \|.*\| ([^|]+?) \|$")


def per_query_section(text):
    lines = []
    inside = False
    for line in text.splitlines():
        if line.startswith("## "):
            inside = bool(SECTION_RE.match(line))
            continue
        if inside:
            lines.append(line)
    return lines

# Acceptance check 2: these claims may appear only if every claimed query has a
# non-NO_ORACLE status in the cited JSON, which is not the case for any 1B run.
# The external oracle exists at 1M only (oracle_1m.json: 70 DuckDB + 22 Python),
# so the scorecards must not describe the 1B results as DuckDB-verified either.
FORBIDDEN = re.compile(
    r"BIT-EXACT \(bounds\)|92/92 verified across|programmatically cross-checked|Bit-for-Bit 1B Result Parity"
    r"|70/70`? DuckDB|DuckDB-2\.0\.1-verified|independently verified on the exact same"
    r"|DuckDB 2\.0\.1 Ground Truth|Result Parity Verification|92/92 bit-for-bit parity"
    r"|DuckDB-verified|matches DuckDB"
)

# The parity_verification text in each 1B JSON must not claim a match that its per-query
# statuses (all NO_ORACLE) do not back: no EXACT_MATCH or bit-exact wording, and no oracle named.
JSON_FORBIDDEN = re.compile(
    r"EXACT_MATCH|bit-for-bit|bit-exact|DuckDB-2\.0\.1-verified|DuckDB 2\.0\.1 directly|0 rows off",
    re.IGNORECASE,
)

# The Datadog BYOC, ClickHouse, OpenSearch and DuckDB 1B figures are published AWS
# references on different hardware, so no scorecard may call the comparison head-to-head.
HEAD_TO_HEAD = re.compile(r"(?i)head-to-head")


class ScorecardParityCells(unittest.TestCase):
    def test_every_parity_cell_equals_json_status(self):
        for md_name, json_name in SCORECARDS.items():
            with self.subTest(scorecard=md_name):
                statuses = {
                    qid: ent["status"]
                    for qid, ent in json.loads((ROOT / json_name).read_text(encoding="utf-8"))["results"].items()
                }
                cells = {}
                for line in per_query_section((ROOT / md_name).read_text(encoding="utf-8")):
                    m = ROW_RE.match(line)
                    if m:
                        self.assertNotIn(m.group(1), cells, f"{md_name}: duplicate row for {m.group(1)}")
                        cells[m.group(1)] = m.group(2).strip()
                self.assertEqual(sorted(cells), sorted(statuses), f"{md_name}: query ids differ from {json_name}")
                for qid, cell in cells.items():
                    self.assertEqual(cell, statuses[qid], f"{md_name} {qid}: Parity cell vs {json_name} status")

    def test_no_unbacked_parity_claims(self):
        for md_name in SCORECARDS:
            text = (ROOT / md_name).read_text(encoding="utf-8")
            hits = [line for line in text.splitlines() if FORBIDDEN.search(line)]
            self.assertEqual(hits, [], f"{md_name}: unbacked parity claim")

    def test_published_references_are_not_head_to_head(self):
        for md_name in SCORECARDS:
            text = (ROOT / md_name).read_text(encoding="utf-8")
            hits = [line for line in text.splitlines() if HEAD_TO_HEAD.search(line)]
            self.assertEqual(hits, [], f"{md_name}: published reference called head-to-head")

    def test_json_parity_text_matches_no_oracle_statuses(self):
        for json_name in sorted(set(SCORECARDS.values())):
            with self.subTest(json=json_name):
                report = json.loads((ROOT / json_name).read_text(encoding="utf-8"))
                statuses = {ent["status"] for ent in report["results"].values()}
                # If a 1B oracle run is committed, this test and the parity text must change with it.
                self.assertEqual(statuses, {"NO_ORACLE"}, f"{json_name}: per-query statuses")
                block = report["parity_verification"]
                self.assertTrue(
                    block["oracle"].startswith("None"),
                    f"{json_name}: parity_verification.oracle must say no oracle was run: {block['oracle']!r}",
                )
                texts = {"oracle": block["oracle"], "evidence_status": block["evidence_status"]}
                texts.update({f"breakdown.{key}": text for key, text in block["breakdown"].items()})
                for key, text in texts.items():
                    self.assertNotRegex(text, JSON_FORBIDDEN, f"{json_name}: parity_verification.{key}")
                for key, text in block["breakdown"].items():
                    self.assertIn("NO_ORACLE", text, f"{json_name}: parity_verification.breakdown.{key}")


class LocalVerificationRecord(unittest.TestCase):
    def test_local_1m_verification_record(self):
        run = json.loads((ROOT / "verification_1m_2026-12-12.json").read_text(encoding="utf-8"))
        rows = run["per_query"]
        self.assertEqual([r[0] for r in rows], [f"Q{i:02d}" for i in range(1, 93)])
        # The record's harness revision labelled sampled and shape-only results OK.
        self.assertEqual(Counter(r[1] for r in rows), {"EXACT_MATCH": 55, "OK": 37})
        self.assertEqual(run["http"]["fixture_comparisons"], 1)
        self.assertEqual(run["http"]["benchmark_config"]["query_cache_hits_observed"], 0)
        cold = run["cold_object_store"]
        saved = cold["saved_oracle"]
        source = cold["source_comparison"]
        self.assertEqual(saved["oracle_sha256"], hashlib.sha256((ROOT / "oracle_1m.json").read_bytes()).hexdigest())
        self.assertEqual(saved["results_sha256"], source["results_sha256"])
        self.assertEqual(run["inputs"]["sha256"], source["fixture_sha256"])
        self.assertEqual((source["queries_checked"], source["queries_matched"]), (92, 92))
        self.assertEqual(saved["coverage_by_query"], {"complete": 55, "sampled": 29, "shape_only": 8})
        for check in (saved, source):
            self.assertFalse(check["discrepancies"])
            for counts in check["checks"].values():
                self.assertGreater(counts["checked"], 0)
                self.assertEqual(counts["matched"], counts["checked"])
        timing = run["timing_ms"]
        self.assertAlmostEqual(timing["http_query_geomean"], statistics.geometric_mean(r[3] for r in rows), places=2)
        self.assertAlmostEqual(timing["cold_query_excluding_mount_geomean"],
                               statistics.geometric_mean(r[4] for r in rows), places=2)
        self.assertAlmostEqual(timing["cold_mount_mean"], statistics.mean(r[5] for r in rows), places=2)
        self.assertAlmostEqual(timing["cold_query_including_mount_geomean_from_rounded_pairs"],
                               statistics.geometric_mean(r[4] + r[5] for r in rows), places=2)


if __name__ == "__main__":
    unittest.main()
