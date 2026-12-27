"""Check the Cohere scorecard, and the README/docs lines that cite it, against the archived JSON.

TRA-82: the Qdrant and LanceDB blocks in the archived JSON come from harnesses that are not in this
repository, so no Markdown page may publish them or a speedup ratio over them. Every figure on a
README or docs line that cites the Cohere scorecard or artifact, and every figure on the Cohere
docs page, must be a TrajectDB value from the artifact. No README or docs line may say 'Sub-ms
Hybrid', or pair the embedded 9,738 QPS figure with a SQL, RLS, LWW or GDPR claim.

CI runs this file from tests/e2e_cohere_scorecard.rs. Run it by hand with
`python3 benchmarks/ann/test_cohere_scorecard.py`.
"""
import json
import re
import unittest
from pathlib import Path

ANN_DIR = Path(__file__).resolve().parent
REPO_ROOT = ANN_DIR.parents[1]
ARTIFACT = ANN_DIR / "gcp_cohere_1m_c4a_standard_16.json"
SCORECARD = ANN_DIR / "SCORECARD_COHERE_1M_GCP.md"
ANN_PAGE = REPO_ROOT / "docs" / "benchmarks" / "ann.md"
REFERENCE_BLOCKS = ("qdrant_v1_20_3", "lancedb_0_42_1")
# A README or docs line that contains one of these names cites the Cohere scorecard or artifact.
CITES_COHERE = ("SCORECARD_COHERE_1M_GCP", "gcp_cohere_1m_c4a_standard_16")
# A figure starts a token, so P50, c4a, v1.12.0 and names such as gcp_cohere_1m are not figures.
FIGURE = re.compile(r"(?<![\w.])\d[\d,]*(?:\.\d+)?")
DATE = re.compile(r"\b\d{4}-\d{2}-\d{2}\b")
LINK_TARGET = re.compile(r"\]\([^)]*\)")
FENCE = re.compile(r"^\s*(`{3,}|~{3,})")
# Acceptance items 1 and 3: the 9,738 QPS sweep calls the `.tivf` index directly, with no SQL, RLS,
# LWW or GDPR path, and the artifact's SQL hybrid median is 40.95 ms, not sub-millisecond.
EMBEDDED_QPS = re.compile(r"9,?738")
SQL_PATH_CLAIM = re.compile(r"SQL-Native|\bRLS\b|\bLWW\b|\bGDPR\b|Sub-ms", re.I)
SUB_MS_HYBRID = re.compile(r"Sub-ms Hybrid", re.I)


def markdown_pages():
    """The files that acceptance check 4 greps: README.md, docs/ and benchmarks/ann/*.md."""
    return [
        REPO_ROOT / "README.md",
        *sorted((REPO_ROOT / "docs").rglob("*.md")),
        *sorted(ANN_DIR.glob("*.md")),
    ]


def prose_lines(text):
    """Yield (line number, line) for every line outside fenced code blocks."""
    fence = None
    for lineno, line in enumerate(text.splitlines(), 1):
        if fence:
            if line.strip() == fence:
                fence = None
            continue
        opening = FENCE.match(line)
        if opening:
            fence = opening.group(1)
            continue
        yield lineno, line


def figures(line):
    """Number tokens in a line, ignoring link targets and dates, with thousands separators dropped."""
    prose = DATE.sub("", LINK_TARGET.sub("]", line))
    return [token.rstrip(",").replace(",", "") for token in FIGURE.findall(prose)]


def pairing_errors(rel, text):
    """Lines of one README or docs page that pair the embedded 9,738 QPS figure with a SQL claim.

    `rel` is the page path relative to the repository root. Every page is checked, README.md
    included; a filter on `rel` here would hide the README rows this check exists for.
    """
    return [
        f"{rel}:{lineno}: pairs the embedded index throughput with a SQL, RLS, LWW, GDPR or Sub-ms claim"
        for lineno, line in enumerate(text.splitlines(), 1)
        if EMBEDDED_QPS.search(line) and SQL_PATH_CLAIM.search(line)
    ]


def numeric_leaves(value):
    if isinstance(value, bool):
        return
    if isinstance(value, (int, float)):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from numeric_leaves(item)
    elif isinstance(value, list):
        for item in value:
            yield from numeric_leaves(item)


def trajectdb_renderings(data):
    """Every way a page may print a number from the artifact, leaving out the reference blocks."""
    known = set()
    for key, block in data.items():
        if key in REFERENCE_BLOCKS:
            continue
        for number in numeric_leaves(block):
            known.add(str(number))
            for digits in range(5):
                known.add(f"{number:.{digits}f}")
    return known


class Scorecard(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(ARTIFACT.read_text(encoding="utf-8"))
        cls.scorecard = SCORECARD.read_text(encoding="utf-8")
        cls.ann_page = ANN_PAGE.read_text(encoding="utf-8")

    def reference_ratios(self):
        """Peak-QPS ratios over the reference engines that the scorecard used to publish."""
        exact = next(row for row in self.data["trajectdb"]["modes"] if row["mode"] == "tiv2_b4_exact")
        tj = {row["nprobe"]: row for row in exact["sweep"]}
        qd = {row["hnsw_ef"]: row for row in self.data["qdrant_v1_20_3"]["sweep"]}
        lance = {(config["index_type"], row["nprobes"], row["refine_factor"]): row
                 for config in self.data["lancedb_0_42_1"]["configs"] for row in config["sweep"]}
        comparisons = [
            (tj[48], qd[64]),
            (tj[48], lance["IVF_HNSW_SQ", 96, 10]),
            (tj[64], lance["IVF_PQ", 128, 20]),
            (tj[96], qd[128]),
            (tj[96], qd[256]),
        ]
        return [f"{a['peak_qps'] / b['peak_qps']:.3g}x" for a, b in comparisons]

    def test_no_reference_engine_comparison_is_published(self):
        ratios = self.reference_ratios()
        # The ratio derivation must still reproduce the figure the acceptance grep names.
        self.assertIn("5.08x", ratios)
        for page in markdown_pages():
            text = page.read_text(encoding="utf-8")
            rel = page.relative_to(REPO_ROOT)
            # Acceptance check 4: grep -rn 'LanceDB\|5.08x' README.md docs/ benchmarks/ann/*.md
            for needle in ("LanceDB", "5.08x"):
                self.assertNotIn(needle, text, f"{rel} still publishes {needle}")
        for name, text in (("SCORECARD_COHERE_1M_GCP.md", self.scorecard), ("docs/benchmarks/ann.md", self.ann_page)):
            for needle in ("Qdrant", "Lance", *ratios):
                self.assertNotIn(needle, text, f"{name} still compares against a reference engine: {needle}")
        self.assertNotIn("19.4x", self.scorecard)
        self.assertNotIn("9.41x", self.scorecard)

    def test_embedded_throughput_is_not_sold_as_sql(self):
        # Acceptance items 1 and 3, over README.md and every docs page.
        readme_lines = 0
        for page in [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs").rglob("*.md"))]:
            rel = page.relative_to(REPO_ROOT)
            text = page.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), 1):
                self.assertIsNone(
                    SUB_MS_HYBRID.search(line),
                    f"{rel}:{lineno}: the artifact's SQL hybrid median is not sub-millisecond",
                )
                if EMBEDDED_QPS.search(line) and rel == Path("README.md"):
                    readme_lines += 1
            self.assertEqual(pairing_errors(rel, text), [])
        self.assertGreater(readme_lines, 0, "README.md no longer quotes 9,738; the pairing check reads no README line")

    def test_pairing_check_reports_the_published_rows(self):
        # README.md:76 and grand-slam-scorecards.md:15 at 8391143878dd, and the correction.
        published = (
            "| **[VectorDBBench Cohere 1M](benchmarks/ann/SCORECARD_COHERE_1M_GCP.md)** | `1,000,000 × 768d` "
            "| **`9,738 QPS @ 0.958 Recall@10`** (`.tivf` FWHT + `vdotq_s32`) | Dedicated Vector DBs "
            "| **SQL-Native + RLS/LWW/GDPR** |",
            "| **VectorDBBench (Cohere 768-d)** | **1M vectors** | **9,738 QPS @ 0.958 Recall@10** "
            "(`.tivf` Block-256 FWHT) | Dedicated Vector DBs | **Sub-ms Hybrid Vector + SQL** |",
        )
        for line in published:
            self.assertTrue(EMBEDDED_QPS.search(line) and SQL_PATH_CLAIM.search(line), line)
        # Through the helper the page walk uses, with the README path: a filter that skipped
        # README.md (as the docs-only walk once did) returns nothing here.
        readme_row, grand_slam_row = published
        error = "pairs the embedded index throughput with a SQL, RLS, LWW, GDPR or Sub-ms claim"
        self.assertEqual(pairing_errors(Path("README.md"), readme_row), [f"README.md:1: {error}"])
        grand_slam = Path("docs/benchmarks/grand-slam-scorecards.md")
        self.assertEqual(pairing_errors(grand_slam, grand_slam_row), [f"{grand_slam}:1: {error}"])
        corrected = ("| **`9,738 QPS @ 0.958 Recall@10`** | None *(TrajectDB-only scorecard)* "
                     "| **Embedded in-process index throughput** *(SQL path not used)* |")
        self.assertIsNone(SQL_PATH_CLAIM.search(corrected))
        self.assertEqual(pairing_errors(Path("README.md"), corrected), [])

    def test_reference_blocks_stay_marked_unreproducible(self):
        self.assertIn("TrajectDB-only", self.scorecard)
        self.assertIn("cannot be reproduced from this repository", self.scorecard)
        for block in REFERENCE_BLOCKS:
            self.assertIn("cannot be reproduced from this repository", self.data[block]["provenance"])
        for engine in self.data["environment"]["reference_engines"]:
            self.assertIn("cannot be reproduced from this repository", engine)

    def test_cited_figures_come_from_the_artifact(self):
        known = trajectdb_renderings(self.data)
        ratios = self.reference_ratios()
        checked = 0
        for page in [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "docs").rglob("*.md"))]:
            rel = page.relative_to(REPO_ROOT)
            whole_page = page == ANN_PAGE
            for lineno, line in prose_lines(page.read_text(encoding="utf-8")):
                if not whole_page and not any(marker in line for marker in CITES_COHERE):
                    continue
                for ratio in ratios:
                    self.assertNotIn(ratio, line, f"{rel}:{lineno}: cites a reference-engine ratio")
                for figure in figures(line):
                    checked += 1
                    self.assertIn(
                        figure, known,
                        f"{rel}:{lineno}: {figure} is not a TrajectDB value in {ARTIFACT.name}",
                    )
        self.assertGreater(
            checked, 0,
            "no README or docs line quotes a Cohere figure; if the citations moved, update CITES_COHERE",
        )


if __name__ == "__main__":
    unittest.main()
