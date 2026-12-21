"""Unit tests for DDL grammar and README state checks in scripts/check_sql_reference.py."""

from pathlib import Path
import tempfile
import unittest

import check_sql_reference as sql_ref

VALID_ROLLUP = {
    "columns": [
        "model",
        "count",
        "sum_cost_usd",
        "quantiles_duration_ms_p50",
        "quantiles_duration_ms_p95",
        "uniq_trace_id",
    ],
    "rows": [
        {
            "model": "gpt-4o",
            "count": 2,
            "sum_cost_usd": 0.04,
            "quantiles_duration_ms_p50": 100.0,
            "quantiles_duration_ms_p95": 300.0,
            "uniq_trace_id": 2,
        }
    ],
}
VALID_VIEWS = {"rows": [{"name": "hourly_model_stats"}]}
VALID_POLICIES = {
    "rows": [
        {
            "tenant_id": "eu_enterprise",
            "home_region": "eu-west-1",
            "authorized_regions": ["eu-central-1"],
            "mode": "STRICT",
        }
    ]
}


def make_query_fn(rollup=None, views=None, policies=None):
    def fake_query(_url, sql):
        if "FROM rollup(" in sql:
            return rollup if rollup is not None else VALID_ROLLUP
        if sql.startswith("SHOW ROLLUP VIEWS"):
            return views if views is not None else VALID_VIEWS
        if sql.startswith("SHOW GEO RESIDENCY POLICIES"):
            return policies if policies is not None else VALID_POLICIES
        raise AssertionError(f"unexpected SQL: {sql}")
    return fake_query


class BannedDdlSyntaxTests(unittest.TestCase):
    def test_current_repo_docs_pass(self):
        sql_ref.check_banned_ddl_syntax()

    def test_rejected_ddl_syntax_is_reported(self):
        samples = [
            ("bucket_ms(", "CREATE ROLLUP VIEW v GROUP BY model, bucket_ms(60000);"),
            ("AGGREGATES", "CREATE ROLLUP VIEW v BUCKET 1h GROUP BY model AGGREGATES COUNT(*);"),
            ("SET GEO RESIDENCY POLICY FOR", "SET GEO RESIDENCY POLICY FOR \x27t\x27 REGION \x27eu\x27 MODE STRICT;"),
            ("DROP GEO RESIDENCY POLICY FOR", "DROP GEO RESIDENCY POLICY FOR \x27t\x27;"),
            ("REGIONS (...)", "SET GEO RESIDENCY POLICY \x27t\x27 REGIONS (\x27eu-west-1\x27) STRICT;"),
        ]
        for label, sql in samples:
            with self.subTest(label=label):
                with tempfile.TemporaryDirectory() as tmp:
                    md = Path(tmp) / "sample.md"
                    md.write_text(sql + "\n")
                    with self.assertRaises(ValueError) as ctx:
                        sql_ref.check_banned_ddl_syntax([md])
                    self.assertIn(label, str(ctx.exception))


class ReadmeRollupStateTests(unittest.TestCase):
    def test_valid_state_passes(self):
        sql_ref._assert_readme_state("http://127.0.0.1:0", query_fn=make_query_fn())

    def test_missing_quantiles_or_uniq_columns_fail(self):
        bad_rollup = {
            "columns": ["model", "count", "sum_cost_usd"],
            "rows": VALID_ROLLUP["rows"],
        }
        with self.assertRaises(ValueError):
            sql_ref._assert_readme_state("http://127.0.0.1:0", query_fn=make_query_fn(rollup=bad_rollup))

    def test_missing_residency_policy_fails(self):
        with self.assertRaises(ValueError):
            sql_ref._assert_readme_state(
                "http://127.0.0.1:0",
                query_fn=make_query_fn(policies={"rows": []}),
            )


if __name__ == "__main__":
    unittest.main()
