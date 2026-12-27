#!/usr/bin/env python3
"""Unit tests for tie-preserving, NULL-safe custom-table pagination in clickhouse_to_trajectdb.py."""

import importlib.util
import json
import random
import re
import sqlite3
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

MIGRATE_PY = Path(__file__).resolve().parent / "clickhouse_to_trajectdb.py"
spec = importlib.util.spec_from_file_location("clickhouse_to_trajectdb", MIGRATE_PY)
assert spec and spec.loader
mig = importlib.util.module_from_spec(spec)
sys.modules["clickhouse_to_trajectdb"] = mig
spec.loader.exec_module(mig)


DEFAULT_TIE_SHUFFLE_SEED = 20261214


class SqliteMockClickHouse(mig.ClickHouseClient):
    """ClickHouseClient backed by an in-memory SQLite table executing the real generated SQL.

    Like ClickHouse, it returns rows that are equal on every ORDER BY expression in an arbitrary
    order that changes from query to query: each page query gets `, tie_rand()` appended to its
    ORDER BY before LIMIT/OFFSET (seeded, so runs are reproducible). Pass
    `tie_shuffle_seed=None` to get SQLite's stable insertion order for ties instead.
    """

    def __init__(
        self,
        table: str,
        columns: Sequence[Tuple[str, str]],
        sorting_key: str,
        rows: Sequence[Dict[str, Any]],
        tie_shuffle_seed: Optional[int] = DEFAULT_TIE_SHUFFLE_SEED,
        ch_types: Optional[Dict[str, str]] = None,
        extra_ch_columns: Sequence[Tuple[str, str, str]] = (),
        columns_unavailable: bool = False,
    ) -> None:
        super().__init__(base_url="http://127.0.0.1:8123", database="default")
        self.table = table
        self.col_names = [c for c, _ in columns]
        # `system.columns` view: (name, ClickHouse type, default_kind). `extra_ch_columns` lists
        # columns ClickHouse reports but `SELECT *` does not return (MATERIALIZED / ALIAS); they
        # do not exist in SQLite, so any generated SQL that names them fails loudly.
        overrides = ch_types or {}
        self.ch_columns: List[Tuple[str, str, str]] = [
            (c, overrides.get(c, t), "") for c, t in columns
        ] + list(extra_ch_columns)
        self.columns_unavailable = columns_unavailable
        self.sorting_key = sorting_key
        self.tie_shuffle_seed = tie_shuffle_seed
        self.queries: List[str] = []
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self._tie_rng = random.Random(tie_shuffle_seed if tie_shuffle_seed is not None else 0)
        self.conn.create_function("tie_rand", 0, self._tie_rng.random)
        self.conn.create_function("toString", 1, lambda v: None if v is None else str(v))
        cols_ddl = ", ".join(f"`{c}` {t}" for c, t in columns)
        self.conn.execute(f"CREATE TABLE `{table}` ({cols_ddl})")
        placeholders = ", ".join("?" for _ in self.col_names)
        col_list = ", ".join(f"`{c}`" for c in self.col_names)
        self.conn.executemany(
            f"INSERT INTO `{table}` ({col_list}) VALUES ({placeholders})",
            [[r.get(c) for c in self.col_names] for r in rows],
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def page_queries(self) -> List[str]:
        return [q for q in self.queries if q.startswith("SELECT * FROM")]

    def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
        self.queries.append(sql)
        if "FROM system.columns" in sql:
            if self.columns_unavailable:
                raise RuntimeError("ClickHouse HTTP 516: system.columns not readable")
            return [
                {"name": n, "type": t, "default_kind": k} for n, t, k in self.ch_columns
            ]
        if "FROM system.tables" in sql:
            return [{"sorting_key": self.sorting_key}]
        if "FROM system.parts" in sql:
            cnt = self.conn.execute(f"SELECT COUNT(*) FROM `{self.table}`").fetchone()[0]
            return [{"partition_key": "all", "total_rows": cnt}]
        # Strip ClickHouse-only `FINAL` modifier and execute directly in SQLite
        sqlite_sql = re.sub(r"\bFINAL\b", "", sql)
        sqlite_sql = sqlite_sql.replace("count()", "COUNT(*)")
        if self.tie_shuffle_seed is not None and " ORDER BY " in sqlite_sql:
            # Ties on every ORDER BY term come back in a fresh random order per query.
            sqlite_sql = re.sub(r"( LIMIT \d+)", r", tie_rand()\1", sqlite_sql, count=1)
        cur = self.conn.execute(sqlite_sql)
        return [dict(row) for row in cur.fetchall()]


class RecordingTrajectDb(mig.TrajectDbClient):
    """Records all custom-table rows inserted via format_jsoneachrow_insert."""

    def __init__(self, fail_on_call: int = -1) -> None:
        super().__init__(base_url="http://127.0.0.1:4318")
        self.batches: List[List[Dict[str, Any]]] = []
        self.rows: List[Dict[str, Any]] = []
        self.fail_on_call = fail_on_call
        self._calls = 0

    def insert_custom_rows_jsoneachrow(
        self,
        table: str,
        rows: Sequence[Dict[str, Any]],
        idempotency_key: str,
    ) -> Tuple[str, str]:
        self._calls += 1
        if self._calls == self.fail_on_call:
            raise RuntimeError("injected transient failure")
        copied = [dict(r) for r in rows]
        self.batches.append(copied)
        self.rows.extend(copied)
        return ("", "ok")


class TestCustomTableTiePreservingPagination(unittest.TestCase):
    def test_1500_tied_rows_across_batch_boundary_zero_skips_zero_dups(self):
        """1,500 rows sharing identical (tenant_id, ts) with batch_size=1000 must all migrate."""
        input_rows = [
            {"tenant_id": "acme", "ts": 1700000000, "seq": i}
            for i in range(1500)
        ]
        ch = SqliteMockClickHouse(
            table="traces",
            columns=[("tenant_id", "TEXT"), ("ts", "INTEGER"), ("seq", "INTEGER")],
            sorting_key="tenant_id, ts",
            rows=input_rows,
        )
        tdb = RecordingTrajectDb()
        try:
            with tempfile.TemporaryDirectory() as td:
                journal = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
                try:
                    report = mig.run_migration(
                        ch=ch,
                        tdb=tdb,
                        journal=journal,
                        tables=["traces"],
                        batch_size=1000,
                        workers=1,
                        resume=False,
                    )
                finally:
                    journal.close()
        finally:
            ch.close()

        self.assertEqual(report["rows_migrated"], 1500)
        self.assertEqual(len(tdb.rows), 1500)
        self.assertEqual([r["seq"] for r in tdb.rows], list(range(1500)))
        self.assertEqual([len(b) for b in tdb.batches], [1000, 500])

    def test_2500_tied_rows_spanning_three_batches_with_neighbors(self):
        """Ties spanning 3 consecutive batches with rows before and after migrate cleanly."""
        input_rows: List[Dict[str, Any]] = []
        seq = 0
        for _ in range(150):
            input_rows.append({"tenant_id": "a", "ts": 10, "seq": seq})
            seq += 1
        for _ in range(2500):
            input_rows.append({"tenant_id": "b", "ts": 20, "seq": seq})
            seq += 1
        for _ in range(200):
            input_rows.append({"tenant_id": "c", "ts": 30, "seq": seq})
            seq += 1

        ch = SqliteMockClickHouse(
            table="traces",
            columns=[("tenant_id", "TEXT"), ("ts", "INTEGER"), ("seq", "INTEGER")],
            sorting_key="tenant_id, ts",
            rows=input_rows,
        )
        tdb = RecordingTrajectDb()
        try:
            with tempfile.TemporaryDirectory() as td:
                journal = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
                try:
                    report = mig.run_migration(
                        ch=ch,
                        tdb=tdb,
                        journal=journal,
                        tables=["traces"],
                        batch_size=1000,
                        workers=1,
                        resume=False,
                    )
                finally:
                    journal.close()
        finally:
            ch.close()

        self.assertEqual(report["rows_migrated"], 2850)
        self.assertEqual(len(tdb.rows), 2850)
        self.assertEqual(sorted(r["seq"] for r in tdb.rows), list(range(2850)))

    def test_null_values_and_null_ties_in_sorting_key(self):
        """NULL values in sorting key columns (including ties across batch boundaries) migrate cleanly."""
        input_rows: List[Dict[str, Any]] = []
        seq = 0
        # Non-null keys, partial-null keys, and all-null keys with ties across batch_size=7
        groups = [
            ("a", 1, 4),
            ("a", None, 9),
            ("b", 5, 3),
            (None, 2, 10),
            (None, None, 11),
        ]
        for tenant, ts, count in groups:
            for _ in range(count):
                input_rows.append({"tenant_id": tenant, "ts": ts, "seq": seq})
                seq += 1

        ch = SqliteMockClickHouse(
            table="traces",
            columns=[("tenant_id", "TEXT"), ("ts", "INTEGER"), ("seq", "INTEGER")],
            sorting_key="tenant_id, ts",
            rows=input_rows,
        )
        tdb = RecordingTrajectDb()
        try:
            with tempfile.TemporaryDirectory() as td:
                journal = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
                try:
                    report = mig.run_migration(
                        ch=ch,
                        tdb=tdb,
                        journal=journal,
                        tables=["traces"],
                        batch_size=7,
                        workers=1,
                        resume=False,
                    )
                finally:
                    journal.close()
        finally:
            ch.close()

        self.assertEqual(report["rows_migrated"], seq)
        self.assertEqual(len(tdb.rows), seq)
        self.assertEqual(sorted(r["seq"] for r in tdb.rows), list(range(seq)))

    def test_expression_sorting_key_partial_identifier_ties(self):
        """Sorting key with expression term `tenant_id, toDate(ts)` ties on tenant_id without loss."""
        input_rows = [
            {"tenant_id": "acme", "ts": f"2026-01-{(i % 28) + 1:02d}", "seq": i}
            for i in range(1500)
        ]
        ch = SqliteMockClickHouse(
            table="traces",
            columns=[("tenant_id", "TEXT"), ("ts", "TEXT"), ("seq", "INTEGER")],
            sorting_key="tenant_id, toDate(ts)",
            rows=input_rows,
        )
        tdb = RecordingTrajectDb()
        try:
            with tempfile.TemporaryDirectory() as td:
                journal = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
                try:
                    report = mig.run_migration(
                        ch=ch,
                        tdb=tdb,
                        journal=journal,
                        tables=["traces"],
                        batch_size=1000,
                        workers=1,
                        resume=False,
                    )
                finally:
                    journal.close()
        finally:
            ch.close()

        self.assertEqual(report["rows_migrated"], 1500)
        self.assertEqual(sorted(r["seq"] for r in tdb.rows), list(range(1500)))

    def test_resume_mid_tie_preserves_exact_tie_skip(self):
        """Crashing after batch 1 of 1,500 tied rows and resuming migrates the remaining 500 cleanly."""
        input_rows = [
            {"tenant_id": "acme", "ts": 1700000000, "seq": i}
            for i in range(1500)
        ]
        ch = SqliteMockClickHouse(
            table="traces",
            columns=[("tenant_id", "TEXT"), ("ts", "INTEGER"), ("seq", "INTEGER")],
            sorting_key="tenant_id, ts",
            rows=input_rows,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                ckpt_path = Path(td) / "ckpt.sqlite"

                # Run 1: fail on batch 2
                tdb1 = RecordingTrajectDb(fail_on_call=2)
                j1 = mig.CheckpointJournal(ckpt_path)
                try:
                    with self.assertRaises(RuntimeError):
                        mig.run_migration(
                            ch=ch,
                            tdb=tdb1,
                            journal=j1,
                            tables=["traces"],
                            batch_size=1000,
                            workers=1,
                            resume=False,
                        )
                finally:
                    j1.close()
                self.assertEqual(len(tdb1.rows), 1000)

                # Run 2: resume from checkpoint
                tdb2 = RecordingTrajectDb()
                j2 = mig.CheckpointJournal(ckpt_path)
                try:
                    report2 = mig.run_migration(
                        ch=ch,
                        tdb=tdb2,
                        journal=j2,
                        tables=["traces"],
                        batch_size=1000,
                        workers=1,
                        resume=True,
                    )
                finally:
                    j2.close()
                self.assertEqual(report2["rows_skipped"], 1000)
                self.assertEqual(report2["rows_migrated"], 500)
                combined = [r["seq"] for r in tdb1.rows] + [r["seq"] for r in tdb2.rows]
                self.assertEqual(combined, list(range(1500)))
        finally:
            ch.close()


def run_custom_migration(
    ch: SqliteMockClickHouse, batch_size: int
) -> Tuple[Dict[str, Any], RecordingTrajectDb]:
    tdb = RecordingTrajectDb()
    with tempfile.TemporaryDirectory() as td:
        journal = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
        try:
            report = mig.run_migration(
                ch=ch,
                tdb=tdb,
                journal=journal,
                tables=[ch.table],
                batch_size=batch_size,
                workers=1,
                resume=False,
            )
        finally:
            journal.close()
    return report, tdb


class TestCustomTableTotalOrderUnderTieReordering(unittest.TestCase):
    """ClickHouse returns rows that tie on every ORDER BY expression in an arbitrary order that can
    change between queries (TRA-410 ops-1). The page order must be total, so `>=` plus
    `OFFSET tie_skip` neither skips unsent rows nor resends sent ones."""

    def test_mock_reorders_keyset_ties_between_identical_queries(self):
        """Guard against a vacuous mock: ties on a partial ORDER BY really do change order."""
        rows = [{"tenant_id": "acme", "ts": 1, "seq": i} for i in range(200)]
        ch = SqliteMockClickHouse(
            table="traces",
            columns=[("tenant_id", "TEXT"), ("ts", "INTEGER"), ("seq", "INTEGER")],
            sorting_key="tenant_id",
            rows=rows,
            tie_shuffle_seed=5,
        )
        try:
            kwargs: Dict[str, Any] = {
                "table": "traces",
                "partition_mode": "all",
                "partition_key": "all",
                "batch_size": 200,
                "custom_order_cols": ["tenant_id"],
            }
            first = [r["seq"] for r in ch.fetch_batch_keyset(**kwargs)]
            second = [r["seq"] for r in ch.fetch_batch_keyset(**kwargs)]
        finally:
            ch.close()
        self.assertEqual(sorted(first), list(range(200)))
        self.assertEqual(sorted(second), list(range(200)))
        self.assertNotEqual(first, second, "mock must reorder keyset ties per query")

    def test_expression_sorting_key_ties_reordered_per_query_no_skips_no_dups(self):
        """ORDER BY (tenant_id, toDate(ts)) keys only on tenant_id; 1,500 ties, batch 1,000."""
        input_rows = [
            {
                "tenant_id": "acme",
                "ts": f"2026-01-{(i % 28) + 1:02d} 00:{(i // 60) % 60:02d}:{i % 60:02d}",
                "seq": i,
            }
            for i in range(1500)
        ]
        for seed in (1, 2, 3):
            with self.subTest(seed=seed):
                ch = SqliteMockClickHouse(
                    table="traces",
                    columns=[("tenant_id", "TEXT"), ("ts", "TEXT"), ("seq", "INTEGER")],
                    sorting_key="tenant_id, toDate(ts)",
                    rows=input_rows,
                    tie_shuffle_seed=seed,
                )
                try:
                    report, tdb = run_custom_migration(ch, batch_size=1000)
                    page_sql = ch.page_queries()
                finally:
                    ch.close()
                self.assertEqual(report["rows_migrated"], 1500)
                self.assertEqual(sorted(r["seq"] for r in tdb.rows), list(range(1500)))
                self.assertTrue(page_sql)
                for q in page_sql:
                    self.assertIn(
                        "ORDER BY `tenant_id` ASC NULLS LAST, `ts` ASC NULLS LAST, "
                        "`seq` ASC NULLS LAST",
                        q,
                    )

    def test_small_tie_groups_crossing_batch_boundaries_under_reordering(self):
        """Tie groups smaller than the batch that straddle a page boundary are exposed too."""
        input_rows: List[Dict[str, Any]] = []
        seq = 0
        for g, size in enumerate([3, 9, 1, 11, 6, 2, 8, 5]):
            for _ in range(size):
                input_rows.append({"tenant_id": f"t{g}", "ts": 100 + (seq % 4), "seq": seq})
                seq += 1
        for seed in (11, 12, 13, 14):
            with self.subTest(seed=seed):
                ch = SqliteMockClickHouse(
                    table="traces",
                    columns=[("tenant_id", "TEXT"), ("ts", "INTEGER"), ("seq", "INTEGER")],
                    sorting_key="tenant_id",
                    rows=input_rows,
                    tie_shuffle_seed=seed,
                )
                try:
                    report, tdb = run_custom_migration(ch, batch_size=7)
                finally:
                    ch.close()
                self.assertEqual(report["rows_migrated"], seq)
                self.assertEqual(sorted(r["seq"] for r in tdb.rows), list(range(seq)))

    def test_rows_equal_in_every_column_migrate_with_exact_multiplicity(self):
        """Rows that still tie on the total order are identical, so any order is the same data."""
        input_rows: List[Dict[str, Any]] = []
        for tenant, val, copies in [("a", "x", 5), ("a", "y", 4), ("b", "x", 7), ("b", None, 3)]:
            input_rows.extend({"tenant_id": tenant, "val": val} for _ in range(copies))
        expected = Counter((r["tenant_id"], r["val"]) for r in input_rows)
        for seed in (21, 22, 23):
            with self.subTest(seed=seed):
                ch = SqliteMockClickHouse(
                    table="traces",
                    columns=[("tenant_id", "TEXT"), ("val", "TEXT")],
                    sorting_key="tenant_id",
                    rows=input_rows,
                    tie_shuffle_seed=seed,
                )
                try:
                    report, tdb = run_custom_migration(ch, batch_size=3)
                finally:
                    ch.close()
                self.assertEqual(report["rows_migrated"], len(input_rows))
                self.assertEqual(Counter((r["tenant_id"], r["val"]) for r in tdb.rows), expected)

    def test_non_comparable_and_float_columns_are_ordered_by_text_form(self):
        """Map/JSON/AggregateFunction-like and Float tiebreaks use `toString(col)` in ORDER BY."""
        input_rows = [
            {"tenant_id": "acme", "attrs": json.dumps({"k": i}), "score": i % 5}
            for i in range(40)
        ]
        for seed in (31, 32):
            with self.subTest(seed=seed):
                ch = SqliteMockClickHouse(
                    table="traces",
                    columns=[("tenant_id", "TEXT"), ("attrs", "TEXT"), ("score", "INTEGER")],
                    sorting_key="tenant_id",
                    rows=input_rows,
                    tie_shuffle_seed=seed,
                    ch_types={"attrs": "Map(String, String)", "score": "Float64"},
                )
                try:
                    report, tdb = run_custom_migration(ch, batch_size=7)
                    page_sql = ch.page_queries()
                finally:
                    ch.close()
                self.assertEqual(report["rows_migrated"], 40)
                self.assertEqual(
                    sorted(r["attrs"] for r in tdb.rows), sorted(r["attrs"] for r in input_rows)
                )
                self.assertTrue(page_sql)
                for q in page_sql:
                    self.assertIn(
                        "ORDER BY `tenant_id` ASC NULLS LAST, toString(`attrs`) ASC NULLS LAST, "
                        "toString(`score`) ASC NULLS LAST",
                        q,
                    )

    def test_materialized_sorting_key_column_is_never_a_cursor_or_tiebreak_column(self):
        """`SELECT *` omits MATERIALIZED columns, so a cursor on one would read None from rows."""
        input_rows = [{"tenant_id": f"t{i % 3}", "ts": 1000 + i, "seq": i} for i in range(50)]
        ch = SqliteMockClickHouse(
            table="traces",
            columns=[("tenant_id", "TEXT"), ("ts", "INTEGER"), ("seq", "INTEGER")],
            sorting_key="tenant_id, day, ts",
            rows=input_rows,
            extra_ch_columns=[("day", "Date", "MATERIALIZED")],
        )
        try:
            report, tdb = run_custom_migration(ch, batch_size=7)
            page_sql = ch.page_queries()
        finally:
            ch.close()
        self.assertEqual(report["rows_migrated"], 50)
        self.assertEqual(sorted(r["seq"] for r in tdb.rows), list(range(50)))
        self.assertTrue(page_sql)
        for q in page_sql:
            self.assertNotIn("`day`", q)
            self.assertIn(
                "ORDER BY `tenant_id` ASC NULLS LAST, `ts` ASC NULLS LAST, `seq` ASC NULLS LAST",
                q,
            )

    def test_missing_column_list_fails_closed_before_any_page_or_insert(self):
        """Without system.columns no total order can be built: refuse instead of paging."""
        ch = SqliteMockClickHouse(
            table="traces",
            columns=[("tenant_id", "TEXT"), ("ts", "INTEGER"), ("seq", "INTEGER")],
            sorting_key="tenant_id, ts",
            rows=[{"tenant_id": "acme", "ts": 1, "seq": i} for i in range(10)],
            columns_unavailable=True,
        )
        tdb = RecordingTrajectDb()
        try:
            with tempfile.TemporaryDirectory() as td:
                journal = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
                try:
                    with self.assertRaises(RuntimeError):
                        mig.run_migration(
                            ch=ch,
                            tdb=tdb,
                            journal=journal,
                            tables=["traces"],
                            batch_size=4,
                            workers=1,
                            resume=False,
                        )
                finally:
                    journal.close()
            page_sql = ch.page_queries()
        finally:
            ch.close()
        self.assertEqual(tdb.rows, [])
        self.assertEqual(page_sql, [])

    def test_unquotable_tiebreak_column_fails_closed_before_any_page(self):
        """Special characters like hyphens, backticks, and backslashes are quoted cleanly; control chars fail closed."""
        self.assertEqual(
            mig._render_tiebreak_order_term("user-agent", "String"),
            "`user-agent` ASC NULLS LAST",
        )
        self.assertEqual(
            mig._render_tiebreak_order_term("odd`name", "String"),
            "`odd\\`name` ASC NULLS LAST",
        )
        self.assertEqual(
            mig._render_tiebreak_order_term("a\\b", "String"),
            "`a\\\\b` ASC NULLS LAST",
        )
        ch = SqliteMockClickHouse(
            table="traces",
            columns=[("tenant_id", "TEXT"), ("seq", "INTEGER")],
            sorting_key="tenant_id",
            rows=[{"tenant_id": "acme", "seq": i} for i in range(10)],
            extra_ch_columns=[("bad\x00name", "String", "")],
        )
        tdb = RecordingTrajectDb()
        try:
            with tempfile.TemporaryDirectory() as td:
                journal = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
                try:
                    with self.assertRaises(ValueError):
                        mig.run_migration(
                            ch=ch,
                            tdb=tdb,
                            journal=journal,
                            tables=["traces"],
                            batch_size=4,
                            workers=1,
                            resume=False,
                        )
                finally:
                    journal.close()
            page_sql = ch.page_queries()
        finally:
            ch.close()
        self.assertEqual(tdb.rows, [])
        self.assertEqual(page_sql, [])


if __name__ == "__main__":
    unittest.main()
