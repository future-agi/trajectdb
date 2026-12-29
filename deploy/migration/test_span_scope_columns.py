#!/usr/bin/env python3
"""The scope columns of a ClickHouse span row decide the scope of the migrated span."""

import importlib.util
import json
import sys
import unittest
from pathlib import Path

MIGRATE_PY = Path(__file__).resolve().parent / "clickhouse_to_trajectdb.py"


def _load():
    name = "mig_scope_mod"
    if name not in sys.modules:
        spec = importlib.util.spec_from_file_location(name, MIGRATE_PY)
        sys.modules[name] = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(sys.modules[name])
    return sys.modules[name]


mig = _load()
# The source columns whose text values end up in the `attributes` of the migrated span.
NESTED_COLUMNS = ("attributes", "attributes_extra", "resource_attrs", "metadata", "attrs_string")
UNSET_UUID = "00000000-0000-0000-0000-000000000000"


def row(**extra):
    return {"id": "a" * 16, "trace_id": "b" * 32, "start_time": "2026-01-01 00:00:00", **extra}


class TestSpanScopeColumns(unittest.TestCase):
    def test_column_wins_over_a_nested_key_in_every_map(self):
        for column in ("project_id", "org_id", "workspace_id"):
            for nested_column in NESTED_COLUMNS:
                for as_text in (True, False):
                    with self.subTest(column=column, nested=nested_column, as_text=as_text):
                        nested = {column: "B", "team": "x"}
                        span = mig.map_clickhouse_span(
                            row(**{column: "A", nested_column: json.dumps(nested) if as_text else nested})
                        )
                        self.assertEqual(span[column], "A")
                        self.assertEqual(span["attributes"][column], "A")
                        # The value of the application is kept under a name that decides nothing.
                        self.assertEqual(span["attributes"][f"nested_{column}"], "B")
                        self.assertEqual(span["attributes"]["team"], "x")

    def test_column_wins_over_a_nested_number_or_flag(self):
        # `True == 1` and `42.0 == 42` in Python, but they are not the same scope for the server.
        for value, nested in (
            (1, {"metadata": '{"project_id": true}'}),
            (1, {"attrs_bool": {"project_id": 1}}),
            (42, {"metadata": '{"project_id": 42.0}'}),
            (42, {"attrs_number": {"project_id": 7}}),
            ("A", {"attrs_number": {"project_id": 7}}),
        ):
            with self.subTest(value=value, nested=nested):
                attributes = mig.map_clickhouse_span(row(project_id=value, **nested))["attributes"]
                self.assertEqual((type(attributes["project_id"]), attributes["project_id"]), (type(value), value))
                self.assertIn("nested_project_id", attributes)

    def test_aliases_of_the_columns_win_too_and_the_first_filled_column_counts(self):
        nested = json.dumps({"project_id": "B", "org_id": "C"})
        span = mig.map_clickhouse_span(row(tracer_project_id="A", organization_id="O", metadata=nested))
        self.assertEqual((span["project_id"], span["attributes"]["project_id"]), ("A", "A"))
        self.assertEqual((span["org_id"], span["attributes"]["org_id"]), ("O", "O"))

        span = mig.map_clickhouse_span(row(project_id="A", tracer_project_id="T", metadata=nested))
        self.assertEqual((span["project_id"], span["attributes"]["project_id"]), ("A", "A"))
        for unset in ("", None, UNSET_UUID):
            with self.subTest(unset=unset):
                span = mig.map_clickhouse_span(row(project_id=unset, tracer_project_id="T", metadata=nested))
                self.assertEqual((span["project_id"], span["attributes"]["project_id"]), ("T", "T"))
        span = mig.map_clickhouse_span(row(project_id=UNSET_UUID))
        self.assertEqual((span["project_id"], span["attributes"]), (UNSET_UUID, {"project_id": UNSET_UUID}))

    def test_nested_key_still_fills_a_missing_or_empty_column(self):
        # A UUID column that is not Nullable reads as zeros when it was never set.
        for extra in ({}, {"project_id": ""}, {"project_id": None}, {"project_id": UNSET_UUID}):
            with self.subTest(extra=extra):
                span = mig.map_clickhouse_span(row(metadata='{"project_id": "B"}', **extra))
                self.assertEqual(span["attributes"]["project_id"], "B")
                self.assertNotIn("nested_project_id", span["attributes"])

    def test_equal_values_and_rows_without_nested_scope_map_as_before(self):
        span = mig.map_clickhouse_span(row(project_id="A", metadata='{"project_id": "A", "k": 1}'))
        self.assertEqual(span["attributes"], {"project_id": "A", "k": 1})
        span = mig.map_clickhouse_span(row(project_id=42, attrs_number={"project_id": 42.0}))
        self.assertEqual(span["attributes"], {"project_id": 42})
        span = mig.map_clickhouse_span(row(project_id="A"))
        self.assertEqual(span["attributes"], {"project_id": "A"})

    def test_a_kept_value_never_replaces_another_attribute(self):
        nested = json.dumps({"project_id": "B", "nested_project_id": "mine"})
        attributes = mig.map_clickhouse_span(row(project_id="A", metadata=nested))["attributes"]
        self.assertEqual(
            attributes, {"project_id": "A", "nested_project_id": "mine", "nested_nested_project_id": "B"}
        )

    def test_other_promoted_columns_keep_the_nested_value(self):
        span = mig.map_clickhouse_span(row(environment="prod", metadata='{"environment": "dev"}'))
        self.assertEqual((span["environment"], span["attributes"]["environment"]), ("prod", "dev"))


if __name__ == "__main__":
    unittest.main()
