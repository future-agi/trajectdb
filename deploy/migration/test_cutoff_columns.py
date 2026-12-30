#!/usr/bin/env python3
"""--cutoff-ts uses a time column that the source table has, or stops before the first write."""

import contextlib
import io
import re
import sqlite3
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_migration_hardening as fakes  # noqa: E402

mig = fakes.mig
SCHEMA = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "clickhouse_v2_schema_40"
CUTOFF = "2026-01-02T00:00:00Z"
BEFORE, AFTER = "2026-01-01 00:00:00.000000", "2026-01-03 00:00:00.000000"


def schema_columns():
    """{table: column names} from the CREATE TABLE statements of the source schema."""
    tables = {}
    for path in sorted(SCHEMA.glob("*.sql")):
        sql = re.sub(r"--[^\n]*", "", path.read_text(encoding="utf-8"))
        for found in re.finditer(r"CREATE TABLE IF NOT EXISTS\s+`?(\w+)`?[^(;]*\(", sql):
            depth, start, columns = 1, found.end(), []
            for end in range(start, len(sql)):
                depth += {"(": 1, ")": -1}.get(sql[end], 0)
                if depth == 0 or (depth == 1 and sql[end] == ","):
                    columns += re.findall(r"^\s*`?(\w+)`?\s", sql[start:end])[:1]
                    start = end + 1
                if depth == 0:
                    break
            tables.setdefault(found.group(1), columns)
    return tables


def source(table, column, extra=()):
    """A ClickHouse stand-in with one row before and one after the cutoff in `column`."""
    defs = [("id", "TEXT", "String"), (column, "TEXT", "DateTime64(6, 'UTC')"), *extra]
    return fakes._SqliteCustomCH(table, defs, "id", [("a", BEFORE), ("b", AFTER)])


class _CountingTDB(fakes._FakeCustomTDB):
    """Also answers the grouped and filtered queries of the shadow comparison with the stored rows."""

    def query_sql(self, sql):
        rows = super().query_sql(sql)
        return rows or [dict(r) for r in self.rows]


class TestCutoffColumns(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.checkpoint = Path(temp.name) / "checkpoint.sqlite"

    def _migrate(self, ch, tdb, tables, resume=False, **kwargs):
        journal = mig.CheckpointJournal(self.checkpoint)
        try:
            return mig.run_migration(
                ch=ch, tdb=tdb, journal=journal, tables=tables, batch_size=10, workers=1, resume=resume, **kwargs
            )
        finally:
            journal.close()

    def test_default_cutoff_columns_exist_in_the_source_schema(self):
        schema = schema_columns()
        checked = sorted(set(schema) & set(mig.TABLE_TS_COLUMNS))
        for table in ("spans", "traces", "trajectory_items", "end_user_id_remap", "trace_session_id_remap"):
            self.assertIn(table, checked)
        for table in checked:
            with self.subTest(table=table):
                self.assertIn(mig.TABLE_TS_COLUMNS[table], schema[table])

    def test_cutoff_backfill_and_shadow_diff_of_traces_and_items(self):
        for table, column in (
            ("traces", "created_at"), ("trajectory_items", "persisted_at"),
            ("end_user_id_remap", "version"), ("trace_session_id_remap", "version"),
        ):
            with self.subTest(table=table):
                self.checkpoint.unlink(missing_ok=True)
                ch, tdb = source(table, column), _CountingTDB()
                self.addCleanup(ch.close)
                self._migrate(ch, tdb, [table], cutoff_ts=CUTOFF)
                self.assertEqual([r["id"] for r in tdb.rows], ["a"])
                report = mig.run_shadow_diff(ch=ch, tdb=tdb, tables=[table], cutoff_ts=CUTOFF)
                self.assertTrue(report["parity_ok"], report)

    def test_missing_cutoff_column_is_refused_before_any_write(self):
        def progress():
            with contextlib.closing(sqlite3.connect(self.checkpoint)) as con:
                return con.execute("SELECT * FROM checkpoints ORDER BY 1, 2, 3").fetchall()

        ch, tdb = source("events", "seen_at"), fakes._FakeCustomTDB()
        self.addCleanup(ch.close)
        self._migrate(ch, tdb, ["events"])
        written, saved = len(tdb.rows), progress()
        self.assertGreater(written, 0)
        self.assertTrue(saved)
        run = {"tables": ["spans", "events"], "cutoff_ts": CUTOFF, "cutoff_ts_col": "created_at"}
        reason = r"'spans'|'events'"
        for label, call in (
            ("backfill", lambda: self._migrate(ch, tdb, **run)),
            ("shadow diff", lambda: mig.run_shadow_diff(ch=ch, tdb=tdb, **run)),
        ):
            with self.subTest(label):
                with self.assertRaisesRegex(ValueError, reason) as caught:
                    call()
                self.assertIn("no column 'created_at'", str(caught.exception))
                self.assertIn("--cutoff-ts-col", str(caught.exception))
                self.assertEqual(len(tdb.rows), written)
                self.assertEqual(progress(), saved)
        with self.subTest("command line"):
            for mode in ([], ["--shadow-diff"]):
                with mock.patch.object(mig, "ClickHouseClient", return_value=ch), mock.patch.object(
                    mig, "TrajectDbClient", return_value=tdb
                ), contextlib.redirect_stdout(io.StringIO()), self.assertLogs(mig.LOG, "ERROR") as logged:
                    code = mig.main([
                        *mode, "--ch-url", "http://127.0.0.1:1", "--tdb-url", "http://127.0.0.1:1", "--tables", "spans,events", "--cutoff-ts", CUTOFF, "--cutoff-ts-col", "created_at",
                        "--checkpoint-db", str(self.checkpoint),
                    ])
                self.assertEqual(code, 1, logged.output)
                self.assertIn("--cutoff-ts-col", str(logged.output))
            self.assertEqual(progress(), saved)
        with self.subTest("a server that hides its columns behaves as before"):
            with mock.patch.object(ch, "get_table_columns", return_value=[]):
                mig.check_cutoff_columns(ch, ["events"], "created_at")


if __name__ == "__main__":
    unittest.main()
