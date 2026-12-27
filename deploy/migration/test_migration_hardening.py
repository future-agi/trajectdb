#!/usr/bin/env python3
"""Unit regression tests for ClickHouse migration hardening and compatibility."""

from __future__ import annotations

import contextlib
import http.server
import importlib.util
import io
import json
import sqlite3
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[2]
MIGRATE_PY = Path(__file__).resolve().parent / "clickhouse_to_trajectdb.py"


def _load_migrator():
    name = "mig_hardening_mod"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, MIGRATE_PY)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


mig = _load_migrator()


class _FakeCustomTDB(mig.TrajectDbClient):
    def __init__(self) -> None:
        super().__init__("http://127.0.0.1:4318")
        self.rows: List[Dict[str, Any]] = []
        self.batches: List[List[Dict[str, Any]]] = []

    def insert_custom_rows_jsoneachrow(
        self, table: str, rows: Sequence[Dict[str, Any]], idempotency_key: str = ""
    ) -> Tuple[str, str]:
        copied = [dict(r) for r in rows]
        self.batches.append(copied)
        self.rows.extend(copied)
        return ("", "ok")


class _SqliteCustomCH(mig.ClickHouseClient):
    """In-memory SQLite-backed ClickHouse mock for custom table pagination, resume, and live-write tests."""

    def __init__(
        self,
        table: str,
        col_defs: Sequence[Tuple[str, str, str]],
        sorting_key: str,
        initial_rows: Sequence[Tuple[Any, ...]],
        *,
        on_count_hook=None,
    ) -> None:
        super().__init__("http://127.0.0.1:8123")
        self.table = table
        self.col_defs = list(col_defs)
        self.sorting_key = sorting_key
        self.on_count_hook = on_count_hook
        self.queries: List[str] = []
        self.count_calls = 0
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        ddl_cols = ", ".join(f"`{name}` {sql_ty}" for name, sql_ty, _ in self.col_defs)
        self.conn.execute(f"CREATE TABLE `{table}` ({ddl_cols})")
        self.insert_rows(initial_rows)

    def insert_rows(self, rows: Sequence[Tuple[Any, ...]]) -> None:
        if not rows:
            return
        placeholders = ", ".join("?" for _ in self.col_defs)
        self.conn.executemany(
            f"INSERT INTO `{self.table}` VALUES ({placeholders})",
            list(rows),
        )
        self.conn.commit()

    def close(self) -> None:
        self.conn.close()

    def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
        self.queries.append(sql)
        if "FROM system.columns" in sql:
            return [
                {"name": name, "type": ch_ty, "default_kind": ""}
                for name, _, ch_ty in self.col_defs
            ]
        if "FROM system.tables" in sql:
            return [{"sorting_key": self.sorting_key}]
        if "FROM system.parts" in sql:
            cnt = self.conn.execute(f"SELECT COUNT(*) FROM `{self.table}`").fetchone()[0]
            return [{"partition_key": "all", "total_rows": cnt}]
        if sql.strip().upper().startswith("SELECT COUNT()"):
            self.count_calls += 1
            if self.on_count_hook is not None:
                self.on_count_hook(self.count_calls, self)
            cnt = self.conn.execute(f"SELECT COUNT(*) FROM `{self.table}`").fetchone()[0]
            return [{"total_rows": cnt}]
        sqlite_sql = sql.replace(" FINAL", "").replace(" NULLS LAST", "")
        return [dict(r) for r in self.conn.execute(sqlite_sql).fetchall()]


class TestMigrationHardening(unittest.TestCase):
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
            ch = mig.ClickHouseClient(f"http://127.0.0.1:{srv.server_port}", max_retries=1)
            rows = ch.query_json_each_row("SELECT 1")
            self.assertEqual(rows, [{"msg": "before\u0085after"}])
        finally:
            srv.shutdown()
            srv.server_close()

    def test_cutoff_ts_fails_closed_for_unknown_table(self):
        with self.assertRaises(ValueError):
            mig.cutoff_predicate_for_table("custom_no_known_ts", "2026-01-01 00:00:00.000000")
        with self.assertRaises(ValueError):
            mig.tdb_cutoff_predicate_for_table("custom_no_known_ts", "2026-01-01 00:00:00.000000")
        self.assertIn(
            "`event_ts`",
            mig.cutoff_predicate_for_table("custom_no_known_ts", "2026-01-01 00:00:00.000000", "event_ts"),
        )

    def test_error_status_values_shared_between_normalize_and_shadow_diff(self):
        self.assertIn("FAIL", mig.ERROR_STATUS_VALUES)
        self.assertEqual(mig.normalize_status("FAIL"), "ERROR")
        src = MIGRATE_PY.read_text(encoding="utf-8")
        self.assertIn("for v in ERROR_STATUS_VALUES", src)

    def test_clickhouse_client_never_sends_readonly1_and_works_with_readonly2_users(self):
        """A ClickHouse user with profile readonly=2 rejects readonly=1 (and may reject any readonly param)."""
        seen_readonly_params: List[Optional[str]] = []

        class Readonly2SameValueAllowed(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                params = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                ro = params.get("readonly", [None])[0]
                seen_readonly_params.append(ro)
                if ro == "1":
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(
                        b"Code: 164. DB::Exception: Cannot modify 'readonly' setting in readonly mode. (READONLY)"
                    )
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":1}\n')

            def log_message(self, *_a):
                pass

        srv1 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Readonly2SameValueAllowed)
        th1 = threading.Thread(target=srv1.serve_forever, daemon=True)
        th1.start()
        try:
            ch = mig.ClickHouseClient(f"http://127.0.0.1:{srv1.server_port}", max_retries=1)
            rows = ch.query_json_each_row("SELECT 1 AS ok")
            self.assertEqual(rows, [{"ok": 1}])
            self.assertEqual(seen_readonly_params, ["2"])
            self.assertNotIn("1", seen_readonly_params)
        finally:
            srv1.shutdown()
            srv1.server_close()

        # Also verify strict readonly=2 server that rejects *any* readonly query parameter with Code 164
        strict_seen: List[Optional[str]] = []

        class Readonly2StrictNoParam(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                _ = self.rfile.read(int(self.headers.get("Content-Length", "0")))
                params = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)
                ro = params.get("readonly", [None])[0]
                strict_seen.append(ro)
                if ro is not None:
                    self.send_response(403)
                    self.end_headers()
                    self.wfile.write(
                        b"Code: 164. DB::Exception: Cannot modify 'readonly' setting in readonly mode. (READONLY)"
                    )
                    return
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b'{"ok":2}\n')

            def log_message(self, *_a):
                pass

        srv2 = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Readonly2StrictNoParam)
        th2 = threading.Thread(target=srv2.serve_forever, daemon=True)
        th2.start()
        try:
            ch2 = mig.ClickHouseClient(f"http://127.0.0.1:{srv2.server_port}", max_retries=1)
            self.assertEqual(ch2.query_json_each_row("SELECT 2 AS ok"), [{"ok": 2}])
            # Subsequent queries remember to omit readonly without an extra round trip
            self.assertEqual(ch2.query_json_each_row("SELECT 2 AS ok"), [{"ok": 2}])
            self.assertEqual(strict_seen, ["2", None, None])
        finally:
            srv2.shutdown()
            srv2.server_close()

    def test_clickhouse_default_timeout_exceeds_max_execution_time_and_cancels_on_timeout(self):
        ch_default = mig.ClickHouseClient("http://127.0.0.1:8123", max_execution_time=60)
        self.assertGreater(ch_default.timeout_secs, 60.0)

        seen_bodies: List[str] = []
        seen_qids: List[str] = []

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
            ch = mig.ClickHouseClient(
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

    def test_custom_table_with_duplicate_id_migrates_all_rows(self):
        data = [(1, 10, "a"), (1, 20, "b"), (1, 30, "c"), (2, 10, "d"), (2, 20, "e"), (2, 30, "f"), (2, 40, "g")]
        ch = _SqliteCustomCH(
            "history_tbl",
            [("id", "INT", "Int64"), ("updated_at", "INT", "Int64"), ("val", "TEXT", "String")],
            "id, updated_at",
            data,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
                try:
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch, tdb=tdb, journal=j, tables=["history_tbl"], batch_size=2, workers=1, resume=False
                    )
                    self.assertEqual(rep["status"], "ok")
                    self.assertEqual(rep["incomplete_partitions"], [])
                    self.assertEqual(len(tdb.rows), 7)
                    self.assertEqual([(r["id"], r["updated_at"], r["val"]) for r in tdb.rows], data)
                finally:
                    j.close()
        finally:
            ch.close()

    def test_live_source_count_mismatch_rereads_once_then_completes_including_resume(self):
        """When new rows arrive mid-scan (including under --resume), re-read from start once and complete if settled."""
        initial = [(1, 10, "a"), (2, 20, "b"), (3, 30, "c"), (4, 40, "d")]

        def add_row_on_first_count(call_no: int, mock_ch: _SqliteCustomCH) -> None:
            if call_no == 1:
                # Simulate a live write arriving before the end-of-partition count check (even with an earlier key)
                mock_ch.insert_rows([(0, 5, "late_early")])

        ch = _SqliteCustomCH(
            "live_events",
            [("id", "INT", "Int64"), ("updated_at", "INT", "Int64"), ("val", "TEXT", "String")],
            "id, updated_at",
            initial,
            on_count_hook=add_row_on_first_count,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                ckpt = Path(td) / "ckpt_resume.sqlite"
                j = mig.CheckpointJournal(ckpt)
                try:
                    # Pre-seed batch 0 as completed so this exercises the `--resume` path too
                    j.bind_or_verify_scope("default", "", resume=False)
                    j.upsert_partition("live_events", "all", 4, "in_progress")
                    j.record_batch(
                        "live_events",
                        "all",
                        0,
                        2,
                        "completed",
                        "sha0",
                        "chmig:live_events:all:0:sha0",
                        last_ts="",
                        last_id=json.dumps({"k": [2, 20], "s": 1}, separators=(",", ":")),
                    )
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch, tdb=tdb, journal=j, tables=["live_events"], batch_size=2, workers=1, resume=True
                    )
                    self.assertEqual(rep["status"], "ok")
                    self.assertEqual(rep["incomplete_partitions"], [])
                    self.assertEqual(ch.count_calls, 2)
                    self.assertTrue(j.is_partition_completed("live_events", "all"))
                    # The re-read from start fetched all 5 rows cleanly
                    self.assertEqual(rep["rows_migrated"], 5)
                    self.assertIn((0, 5, "late_early"), [(r["id"], r["updated_at"], r["val"]) for r in tdb.rows])
                finally:
                    j.close()
        finally:
            ch.close()

    def test_live_source_continuous_writes_rereads_once_then_reports_incomplete_without_hard_fail(self):
        """If rows keep arriving during the re-read too, report status='incomplete' (exit 2) and never hard-fail."""
        initial = [(1, 10, "a"), (2, 20, "b"), (3, 30, "c")]

        def keep_adding_rows(call_no: int, mock_ch: _SqliteCustomCH) -> None:
            mock_ch.insert_rows([(100 + call_no, 100 + call_no, f"live_{call_no}")])

        ch = _SqliteCustomCH(
            "active_tbl",
            [("id", "INT", "Int64"), ("updated_at", "INT", "Int64"), ("val", "TEXT", "String")],
            "id, updated_at",
            initial,
            on_count_hook=keep_adding_rows,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                ckpt = Path(td) / "ckpt_active.sqlite"
                j = mig.CheckpointJournal(ckpt)
                try:
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch, tdb=tdb, journal=j, tables=["active_tbl"], batch_size=2, workers=1, resume=False
                    )
                    # Exactly one re-read (2 count checks total), no RuntimeError raised
                    self.assertEqual(ch.count_calls, 2)
                    self.assertEqual(rep["status"], "incomplete")
                    self.assertEqual(len(rep["incomplete_partitions"]), 1)
                    inc = rep["incomplete_partitions"][0]
                    self.assertEqual(inc["table"], "active_tbl")
                    self.assertEqual(inc["partition_key"], "all")
                    self.assertEqual(inc["migrated_rows"], 4)
                    self.assertEqual(inc["expected_final_rows"], 5)
                    self.assertEqual(j.get_partition_status("active_tbl", "all"), "incomplete")
                    self.assertFalse(j.is_partition_completed("active_tbl", "all"))

                    # Once source writes stop, a subsequent --resume re-reads from start and finishes cleanly
                    ch.on_count_hook = None
                    tdb2 = _FakeCustomTDB()
                    rep2 = mig.run_migration(
                        ch=ch, tdb=tdb2, journal=j, tables=["active_tbl"], batch_size=2, workers=1, resume=True
                    )
                    self.assertEqual(rep2["status"], "ok")
                    self.assertEqual(rep2["incomplete_partitions"], [])
                    self.assertEqual(rep2["rows_migrated"], 5)
                    self.assertTrue(j.is_partition_completed("active_tbl", "all"))
                finally:
                    j.close()

            # Verify CLI main() exits with code 2 when report["status"] == "incomplete"
            with tempfile.TemporaryDirectory() as td:
                out_json = Path(td) / "rep.json"
                with (
                    mock.patch.object(
                        mig,
                        "run_migration",
                        return_value={"status": "incomplete", "left_out_live": 0, "incomplete_partitions": [{"table": "active_tbl"}]},
                    ),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    rc = mig.main(
                        [
                            "--ch-url", "http://127.0.0.1:8123",
                            "--tdb-url", "http://127.0.0.1:4318",
                            "--checkpoint-db", str(Path(td) / "c.sqlite"),
                            "--tables", "active_tbl",
                            "--output-json", str(out_json),
                        ]
                    )
                    self.assertEqual(rc, 2)
        finally:
            ch.close()

    def test_resume_v1132_unique_id_cursor_continues_once_with_id_gt_then_composite(self):
        """A v1.13.2 plain 'id' checkpoint on a table with unique non-NULL IDs resumes via id > cursor once."""
        for col_sql, col_ch, data, legacy_cursor, expected_rest in [
            (
                "INT",
                "Int64",
                [(1, "a"), (2, "b"), (3, "c"), (4, "d"), (5, "e")],
                "2",
                [(3, "c"), (4, "d"), (5, "e")],
            ),
            (
                "TEXT",
                "String",
                [("id_01", "a"), ("id_02", "b"), ("id_03", "c"), ("id_04", "d"), ("id_05", "e")],
                "id_02",
                [("id_03", "c"), ("id_04", "d"), ("id_05", "e")],
            ),
        ]:
            with self.subTest(col_ch=col_ch):
                ch = _SqliteCustomCH(
                    "v1132_unique_tbl",
                    [("id", col_sql, col_ch), ("val", "TEXT", "String")],
                    "id",
                    data,
                )
                try:
                    with tempfile.TemporaryDirectory() as td:
                        j = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
                        try:
                            j.bind_or_verify_scope("default", "", resume=False)
                            j.upsert_partition("v1132_unique_tbl", "all", len(data), "in_progress")
                            j.record_batch(
                                "v1132_unique_tbl",
                                "all",
                                0,
                                2,
                                "completed",
                                "sha0",
                                "chmig:v1132_unique_tbl:all:0:sha0",
                                last_ts="",
                                last_id=legacy_cursor,
                            )
                            tdb = _FakeCustomTDB()
                            rep = mig.run_migration(
                                ch=ch,
                                tdb=tdb,
                                journal=j,
                                tables=["v1132_unique_tbl"],
                                batch_size=2,
                                workers=1,
                                resume=True,
                            )
                            self.assertEqual(rep["status"], "ok")
                            self.assertEqual(rep["rows_skipped"], 2)
                            self.assertEqual(rep["rows_migrated"], 3)
                            self.assertEqual([(r["id"], r["val"]) for r in tdb.rows], expected_rest)
                            page_queries = [q for q in ch.queries if q.startswith("SELECT * FROM")]
                            self.assertEqual(len(page_queries), 2)
                            # First resumed fetch uses plain `id` > cursor once (no OFFSET)
                            self.assertIn("`id` > ", page_queries[0])
                            self.assertNotIn("OFFSET", page_queries[0])
                            # Second fetch has transitioned to tie-safe composite keyset (`>=` + OFFSET)
                            self.assertIn("`id` >=", page_queries[1])
                            self.assertIn("OFFSET 1", page_queries[1])
                            # Saved cursor on resumed batch is now JSON keyset format
                            b2 = j.get_batch("v1132_unique_tbl", "all", 2)
                            assert b2 is not None
                            parsed = json.loads(b2[4])
                            self.assertIn("k", parsed)
                            self.assertIn("s", parsed)
                        finally:
                            j.close()
                finally:
                    ch.close()

    def test_resume_v1132_non_unique_or_null_id_refuses_and_advises_emptying_partition(self):
        """A v1.13.2 plain 'id' cursor with duplicate or NULL IDs refuses and says to empty the partition first."""
        for label, data in [
            ("duplicate_ids", [(1, 10, "a"), (1, 20, "b"), (2, 10, "c")]),
            ("null_id", [(1, 10, "a"), (2, 20, "b"), (None, 30, "c")]),
        ]:
            with self.subTest(case=label):
                ch = _SqliteCustomCH(
                    "history_tbl",
                    [("id", "INT", "Int64"), ("updated_at", "INT", "Int64"), ("val", "TEXT", "String")],
                    "id, updated_at",
                    data,
                )
                try:
                    with tempfile.TemporaryDirectory() as td:
                        j = mig.CheckpointJournal(Path(td) / "ckpt.sqlite")
                        try:
                            j.bind_or_verify_scope("default", "", resume=False)
                            j.upsert_partition("history_tbl", "all", len(data), "in_progress")
                            j.record_batch(
                                "history_tbl",
                                "all",
                                0,
                                2,
                                "completed",
                                "abc",
                                "k1",
                                last_ts="",
                                last_id="1",
                            )
                            tdb = _FakeCustomTDB()
                            with self.assertRaises(RuntimeError) as ctx:
                                mig.run_migration(
                                    ch=ch,
                                    tdb=tdb,
                                    journal=j,
                                    tables=["history_tbl"],
                                    batch_size=2,
                                    workers=1,
                                    resume=True,
                                )
                            msg = str(ctx.exception).lower()
                            self.assertIn("empty this partition", msg)
                            self.assertIn("duplicate rows", msg)
                            self.assertEqual(tdb.rows, [])
                        finally:
                            j.close()
                finally:
                    ch.close()


if __name__ == "__main__":
    unittest.main()

