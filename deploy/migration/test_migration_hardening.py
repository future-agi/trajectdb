#!/usr/bin/env python3
"""Unit regression tests for ClickHouse migration hardening and compatibility."""

from __future__ import annotations

import contextlib
import http.server
import importlib.util
import io
import json
import re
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
    """Plain MergeTree target mock: appends every insert, and supports COUNT(*) SQL queries."""

    def __init__(self) -> None:
        super().__init__("http://127.0.0.1:4318")
        self.rows: List[Dict[str, Any]] = []
        self.batches: List[List[Dict[str, Any]]] = []
        self.sql_queries: List[str] = []

    def insert_custom_rows_jsoneachrow(
        self, table: str, rows: Sequence[Dict[str, Any]], idempotency_key: str = ""
    ) -> Tuple[str, str]:
        copied = [dict(r) for r in rows]
        self.batches.append(copied)
        self.rows.extend(copied)
        return ("", "ok")

    def query_sql(self, sql: str) -> List[Dict[str, Any]]:
        self.sql_queries.append(sql)
        if "SELECT COUNT(*)" in sql.upper():
            # Optional simple partition filter `toYYYYMM(col) = YYYYMM` or `col = val` for multi-partition tests
            m_ym = re.search(r"toYYYYMM\((\w+)\)\s*=\s*(\d{6})", sql)
            if m_ym:
                col, ym = m_ym.group(1), m_ym.group(2)
                cnt = sum(
                    1
                    for r in self.rows
                    if str(r.get(col) or "").replace("-", "")[:6] == ym
                )
                return [{"total_rows": cnt}]
            return [{"total_rows": len(self.rows)}]
        return []


class _FakeScoresTDB(mig.TrajectDbClient):
    """In-memory TrajectDB scores target keyed by score_id (models LWW upsert by id)."""

    def __init__(self) -> None:
        super().__init__("http://127.0.0.1:4318")
        self.scores_by_id: Dict[str, Dict[str, Any]] = {}
        self.posted_batches: List[List[Dict[str, Any]]] = []

    def put_scores_batch(
        self, scores: List[Dict[str, Any]], idempotency_key: str = ""
    ) -> Dict[str, Any]:
        copied = [dict(s) for s in scores]
        self.posted_batches.append(copied)
        for s in copied:
            sid = str(s.get("score_id") or "")
            self.scores_by_id[sid] = s
        return {"ok": True}

    def query_sql(self, sql: str) -> List[Dict[str, Any]]:
        return []


class _SqliteCustomCH(mig.ClickHouseClient):
    """In-memory SQLite-backed ClickHouse mock for custom/scores pagination, resume, and live-write tests."""

    def __init__(
        self,
        table: str,
        col_defs: Sequence[Tuple[str, str, str]],
        sorting_key: str,
        initial_rows: Sequence[Tuple[Any, ...]],
        *,
        on_count_hook=None,
        on_page_hook=None,
        after_page_hook=None,
        partition_key_expr: str = "",
        partition_col: str = "",
    ) -> None:
        super().__init__("http://127.0.0.1:8123")
        self.table = table
        self.col_defs = list(col_defs)
        self.sorting_key = sorting_key
        self.on_count_hook = on_count_hook
        self.on_page_hook = on_page_hook
        self.after_page_hook = after_page_hook
        self.partition_key_expr = partition_key_expr
        self.partition_col = partition_col
        self.queries: List[str] = []
        self.count_calls = 0
        self.page_calls = 0
        self.conn = sqlite3.connect(":memory:")
        self.conn.row_factory = sqlite3.Row
        self.conn.create_function("toDateTime64", 3, lambda lit, _prec, _tz: str(lit))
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

    def execute_mutation(self, sql: str, params: Sequence[Any] = ()) -> None:
        self.conn.execute(sql, list(params))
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
            if "partition_key" in sql:
                return [{"partition_key": self.partition_key_expr}]
            return [{"sorting_key": self.sorting_key}]
        if "FROM system.parts" in sql:
            if self.partition_col:
                rows = self.conn.execute(
                    f"SELECT substr(replace(`{self.partition_col}`, '-', ''), 1, 6) AS partition_key, "
                    f"COUNT(*) AS total_rows FROM `{self.table}` GROUP BY partition_key ORDER BY partition_key ASC"
                ).fetchall()
                return [dict(r) for r in rows]
            cnt = self.conn.execute(f"SELECT COUNT(*) FROM `{self.table}`").fetchone()[0]
            return [{"partition_key": "all", "total_rows": cnt}]
        sqlite_sql = sql.replace(" FINAL", "")
        if self.partition_col:
            sqlite_sql = re.sub(
                r"_partition_id = '(\d{6})'",
                rf"substr(replace(`{self.partition_col}`, '-', ''), 1, 6) = '\1'",
                sqlite_sql,
            )
        if sql.strip().upper().startswith("SELECT COUNT()"):
            sqlite_sql = re.sub(r"\bcount\(\)", "COUNT(*)", sqlite_sql, flags=re.IGNORECASE)
            if "AS cursor_key_rows" in sql:
                cnt = self.conn.execute(sqlite_sql).fetchone()[0]
                return [{"cursor_key_rows": cnt}]
            self.count_calls += 1
            if self.on_count_hook is not None:
                self.on_count_hook(self.count_calls, self)
            cnt = self.conn.execute(sqlite_sql).fetchone()[0]
            return [{"total_rows": cnt}]
        if sql.startswith("SELECT * FROM"):
            self.page_calls += 1
            if self.on_page_hook is not None:
                self.on_page_hook(self.page_calls, self)
            out_rows = [dict(r) for r in self.conn.execute(sqlite_sql).fetchall()]
            if self.after_page_hook is not None:
                self.after_page_hook(self.page_calls, self)
            return out_rows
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

    def test_custom_table_never_auto_rereads_on_late_insert_or_delete_and_requires_empty_target_on_resume(self):
        """Plain MergeTree custom tables never auto-reread; compare exact rows in one target across resume."""
        for label, mutate_fn, expected_after_mutate in [
            (
                "late_row_below_cursor",
                lambda mock_ch: mock_ch.insert_rows([(0, 5, "late_early")]),
                [(0, 5, "late_early"), (1, 10, "a"), (2, 20, "b"), (3, 30, "c"), (4, 40, "d")],
            ),
            (
                "deleted_row_mid_scan",
                lambda mock_ch: mock_ch.execute_mutation("DELETE FROM `live_events` WHERE id = 1"),
                [(2, 20, "b"), (3, 30, "c"), (4, 40, "d")],
            ),
        ]:
            with self.subTest(case=label):
                initial = [(1, 10, "a"), (2, 20, "b"), (3, 30, "c"), (4, 40, "d")]

                def on_first_count(call_no: int, mock_ch: _SqliteCustomCH) -> None:
                    if call_no == 1:
                        mutate_fn(mock_ch)

                ch = _SqliteCustomCH(
                    "live_events",
                    [("id", "INT", "Int64"), ("updated_at", "INT", "Int64"), ("val", "TEXT", "String")],
                    "id, updated_at",
                    initial,
                    on_count_hook=on_first_count,
                )
                try:
                    with tempfile.TemporaryDirectory() as td:
                        ckpt = Path(td) / "ckpt_custom.sqlite"
                        j = mig.CheckpointJournal(ckpt)
                        try:
                            # ONE AND THE SAME target across all runs!
                            tdb = _FakeCustomTDB()
                            with self.assertLogs("clickhouse_to_trajectdb", level="WARNING") as cm:
                                rep = mig.run_migration(
                                    ch=ch, tdb=tdb, journal=j, tables=["live_events"], batch_size=2, workers=1, resume=False
                                )
                            # Never auto-reread: exactly 1 count check, marked incomplete, zero doubled rows!
                            self.assertEqual(ch.count_calls, 1)
                            self.assertEqual(rep["status"], "incomplete")
                            self.assertEqual(len(rep["incomplete_partitions"]), 1)
                            inc = rep["incomplete_partitions"][0]
                            self.assertEqual(inc["migrated_rows"], 4)
                            self.assertEqual(inc["expected_final_rows"], len(expected_after_mutate))
                            self.assertEqual(j.get_partition_status("live_events", "all"), "incomplete")
                            self.assertEqual(len(tdb.rows), 4)
                            warn_text = "\n".join(cm.output).lower()
                            self.assertIn("empty this partition", warn_text)

                            # --resume WITHOUT emptying target refuses and leaves target untouched!
                            ch.on_count_hook = None
                            rep_refused = mig.run_migration(
                                ch=ch, tdb=tdb, journal=j, tables=["live_events"], batch_size=2, workers=1, resume=True
                            )
                            self.assertEqual(rep_refused["status"], "incomplete")
                            self.assertEqual(rep_refused["rows_migrated"], 0)
                            self.assertEqual(len(tdb.rows), 4)

                            # Empty the target partition on the SAME target, then --resume succeeds with EXACT rows!
                            tdb.rows.clear()
                            rep_ok = mig.run_migration(
                                ch=ch, tdb=tdb, journal=j, tables=["live_events"], batch_size=2, workers=1, resume=True
                            )
                            self.assertEqual(rep_ok["status"], "ok")
                            self.assertEqual(rep_ok["incomplete_partitions"], [])
                            self.assertTrue(j.is_partition_completed("live_events", "all"))
                            self.assertEqual(
                                [(r["id"], r["updated_at"], r["val"]) for r in tdb.rows],
                                expected_after_mutate,
                            )
                        finally:
                            j.close()
                finally:
                    ch.close()

    def test_custom_multi_partition_resume_checks_only_incomplete_partition_in_same_target(self):
        """Emptying only the incomplete partition in a multi-partition custom table lets --resume finish cleanly."""
        initial = [
            (1, "2026-01-10", "p1_a"),
            (2, "2026-01-11", "p1_b"),
            (3, "2026-02-10", "p2_a"),
            (4, "2026-02-11", "p2_b"),
        ]

        def mutate_p2_on_count(call_no: int, mock_ch: _SqliteCustomCH) -> None:
            if call_no == 2:
                mock_ch.insert_rows([(5, "2026-02-12", "p2_c")])

        ch = _SqliteCustomCH(
            "part_events",
            [("id", "INT", "Int64"), ("day", "TEXT", "Date"), ("val", "TEXT", "String")],
            "id",
            initial,
            on_count_hook=mutate_p2_on_count,
            partition_key_expr="toYYYYMM(day)",
            partition_col="day",
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_mp.sqlite")
                try:
                    tdb = _FakeCustomTDB()
                    rep1 = mig.run_migration(
                        ch=ch, tdb=tdb, journal=j, tables=["part_events"], batch_size=2, workers=1, resume=False
                    )
                    self.assertEqual(rep1["status"], "incomplete")
                    self.assertTrue(j.is_partition_completed("part_events", "202601"))
                    self.assertEqual(j.get_partition_status("part_events", "202602"), "incomplete")

                    # Without emptying 202602, --resume refuses
                    ch.on_count_hook = None
                    rep2 = mig.run_migration(
                        ch=ch, tdb=tdb, journal=j, tables=["part_events"], batch_size=2, workers=1, resume=True
                    )
                    self.assertEqual(rep2["status"], "incomplete")
                    self.assertEqual(len(tdb.rows), 4)

                    # Empty ONLY partition 202602 in the SAME target (keeping 202601 intact)
                    tdb.rows = [r for r in tdb.rows if not str(r["day"]).startswith("2026-02")]
                    rep3 = mig.run_migration(
                        ch=ch, tdb=tdb, journal=j, tables=["part_events"], batch_size=2, workers=1, resume=True
                    )
                    self.assertEqual(rep3["status"], "ok")
                    self.assertEqual(
                        sorted((r["id"], r["day"], r["val"]) for r in tdb.rows),
                        [
                            (1, "2026-01-10", "p1_a"),
                            (2, "2026-01-11", "p1_b"),
                            (3, "2026-02-10", "p2_a"),
                            (4, "2026-02-11", "p2_b"),
                            (5, "2026-02-12", "p2_c"),
                        ],
                    )
                finally:
                    j.close()
        finally:
            ch.close()

    def test_scores_rereads_once_then_completes_or_marks_incomplete_with_fixed_advice(self):
        """Scores keep the single automatic re-read (written by id); persistent mismatch exits 2 with valid advice."""
        initial = [
            ("s1", "00000000000000000000000000000001", "acc", 0.9, "EVAL", "2026-01-01T00:00:00Z"),
            ("s2", "00000000000000000000000000000001", "acc", 0.8, "EVAL", "2026-01-01T00:00:01Z"),
            ("s3", "00000000000000000000000000000001", "acc", 0.7, "EVAL", "2026-01-01T00:00:02Z"),
        ]
        cols = [
            ("id", "TEXT", "String"),
            ("trace_id", "TEXT", "String"),
            ("name", "TEXT", "String"),
            ("output_float", "REAL", "Float64"),
            ("source", "TEXT", "String"),
            ("created_at", "TEXT", "DateTime64(3, 'UTC')"),
        ]

        # 1. Late score arrives once -> re-read settles cleanly on ONE AND THE SAME target!
        def add_one_score(call_no: int, mock_ch: _SqliteCustomCH) -> None:
            if call_no == 1:
                mock_ch.insert_rows([("s0", "00000000000000000000000000000001", "acc", 1.0, "EVAL", "2026-01-01T00:00:00Z")])

        ch = _SqliteCustomCH("scores", cols, "id", initial, on_count_hook=add_one_score)
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_scores.sqlite")
                try:
                    tdb = _FakeScoresTDB()
                    rep = mig.run_migration(
                        ch=ch, tdb=tdb, journal=j, tables=["scores"], batch_size=2, workers=1, resume=False
                    )
                    self.assertEqual(rep["status"], "ok")
                    self.assertEqual(ch.count_calls, 2)
                    self.assertEqual(sorted(tdb.scores_by_id.keys()), ["s0", "s1", "s2", "s3"])
                finally:
                    j.close()
        finally:
            ch.close()

        # 2. Continuous writes on scores -> re-reads once, marks incomplete, advises pausing writes (NOT --cutoff-ts + --resume)
        def keep_adding_scores(call_no: int, mock_ch: _SqliteCustomCH) -> None:
            mock_ch.insert_rows([(f"s_live_{call_no}", "00000000000000000000000000000001", "acc", 0.5, "EVAL", "2026-01-01T00:00:05Z")])

        ch2 = _SqliteCustomCH("scores", cols, "id", initial, on_count_hook=keep_adding_scores)
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_scores2.sqlite")
                try:
                    tdb = _FakeScoresTDB()
                    with self.assertLogs("clickhouse_to_trajectdb", level="WARNING") as cm:
                        rep = mig.run_migration(
                            ch=ch2, tdb=tdb, journal=j, tables=["scores"], batch_size=2, workers=1, resume=False
                        )
                    self.assertEqual(ch2.count_calls, 2)
                    self.assertEqual(rep["status"], "incomplete")
                    msg = "\n".join(cm.output)
                    self.assertIn("Pause the writes, then re-run with --resume", msg)
                    self.assertIn("requires a new --checkpoint-db and an empty target", msg)
                    self.assertIn("repeated id", msg)
                    self.assertNotIn("or pass --cutoff-ts, then re-run with --resume", msg)

                    # Once writes stop, --resume re-reads and finishes with exact rows on SAME target
                    ch2.on_count_hook = None
                    rep2 = mig.run_migration(
                        ch=ch2, tdb=tdb, journal=j, tables=["scores"], batch_size=2, workers=1, resume=True
                    )
                    self.assertEqual(rep2["status"], "ok")
                    self.assertEqual(
                        sorted(tdb.scores_by_id.keys()),
                        ["s1", "s2", "s3", "s_live_1", "s_live_2"],
                    )
                finally:
                    j.close()

            # Verify CLI main() exits with code 2 when report["status"] == "incomplete"
            with tempfile.TemporaryDirectory() as td:
                out_json = Path(td) / "rep.json"
                with (
                    mock.patch.object(
                        mig,
                        "run_migration",
                        return_value={"status": "incomplete", "left_out_live": 0, "incomplete_partitions": [{"table": "scores"}]},
                    ),
                    contextlib.redirect_stdout(io.StringIO()),
                ):
                    rc = mig.main(
                        [
                            "--ch-url", "http://127.0.0.1:8123",
                            "--tdb-url", "http://127.0.0.1:4318",
                            "--checkpoint-db", str(Path(td) / "c.sqlite"),
                            "--tables", "scores",
                            "--output-json", str(out_json),
                        ]
                    )
                    self.assertEqual(rc, 2)
        finally:
            ch2.close()

    def test_scores_repeated_id_at_page_border_marks_incomplete_and_names_cause(self):
        """Repeated score id at a page border stays incomplete and reports that cause."""
        cols = [
            ("id", "TEXT", "String"),
            ("trace_id", "TEXT", "String"),
            ("name", "TEXT", "String"),
            ("output_float", "REAL", "Float64"),
            ("source", "TEXT", "String"),
            ("created_at", "TEXT", "DateTime64(3, 'UTC')"),
        ]
        # Page 1 (size 2) gets s1, s2; page 2 queries id > 's2' and misses the second s2 -> 3 != 4!
        data = [
            ("s1", "00000000000000000000000000000001", "acc", 0.9, "EVAL", "2026-01-01T00:00:00Z"),
            ("s2", "00000000000000000000000000000001", "acc", 0.8, "EVAL", "2026-01-01T00:00:01Z"),
            ("s2", "00000000000000000000000000000001", "acc", 0.85, "EVAL", "2026-01-01T00:00:02Z"),
            ("s3", "00000000000000000000000000000001", "acc", 0.7, "EVAL", "2026-01-01T00:00:03Z"),
        ]
        ch = _SqliteCustomCH("scores", cols, "id", data)
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_dup_score.sqlite")
                try:
                    tdb = _FakeScoresTDB()
                    with self.assertLogs("clickhouse_to_trajectdb", level="WARNING") as cm:
                        rep = mig.run_migration(
                            ch=ch, tdb=tdb, journal=j, tables=["scores"], batch_size=2, workers=1, resume=False
                        )
                    self.assertEqual(rep["status"], "incomplete")
                    self.assertEqual(rep["incomplete_partitions"][0]["migrated_rows"], 3)
                    self.assertEqual(rep["incomplete_partitions"][0]["expected_final_rows"], 4)
                    self.assertIn("repeated id", "\n".join(cm.output).lower())
                finally:
                    j.close()
        finally:
            ch.close()

    def test_legacy_v1132_human_ratings_not_reset_on_count_mismatch_or_incomplete_resume(self):
        """Never reset or re-read scores/annotations partitions holding completed legacy 'chmig:' batches."""
        cols = [
            ("id", "TEXT", "String"),
            ("trace_id", "TEXT", "String"),
            ("name", "TEXT", "String"),
            ("output_str", "TEXT", "String"),
            ("source", "TEXT", "String"),
            ("created_at", "TEXT", "DateTime64(3, 'UTC')"),
        ]
        data = [
            ("h1", "00000000000000000000000000000001", "quality", "good", "HUMAN", "2026-01-01T00:00:00Z"),
            ("h2", "00000000000000000000000000000001", "quality", "ok", "HUMAN", "2026-01-01T00:00:01Z"),
            ("h3", "00000000000000000000000000000001", "quality", "great", "HUMAN", "2026-01-01T00:00:02Z"),
        ]

        def add_late_score(call_no: int, mock_ch: _SqliteCustomCH) -> None:
            if call_no == 1:
                mock_ch.insert_rows([("h0", "00000000000000000000000000000001", "quality", "late", "HUMAN", "2026-01-01T00:00:00Z")])

        ch = _SqliteCustomCH("annotations", cols, "id", data, on_count_hook=add_late_score)
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_legacy_ann.sqlite")
                try:
                    # Seed a v1.13.2 completed legacy batch 0 (h1, h2 were sent as ann_ rows)
                    j.bind_or_verify_scope("default", "", resume=False)
                    j.upsert_partition("annotations", "all", 3, "in_progress")
                    j.record_batch(
                        "annotations",
                        "all",
                        0,
                        2,
                        "completed",
                        "sha0",
                        "chmig:annotations:all:0:sha0",
                        last_ts="",
                        last_id="h2",
                    )
                    tdb = _FakeScoresTDB()
                    # Run 1 (--resume): migrates h3, count mismatches (3 vs 4) -> MUST NOT reset!
                    with self.assertLogs("clickhouse_to_trajectdb", level="WARNING") as cm1:
                        rep1 = mig.run_migration(
                            ch=ch, tdb=tdb, journal=j, tables=["annotations"], batch_size=2, workers=1, resume=True
                        )
                    self.assertEqual(rep1["status"], "incomplete")
                    self.assertEqual(rep1["legacy_batches"], 1)
                    self.assertEqual(j.count_legacy_completed_batches("annotations", "all"), 1)
                    self.assertEqual(j.get_partition_status("annotations", "all"), "incomplete")
                    # h1 and h2 were NOT re-sent under their own IDs beside legacy ann_ rows!
                    self.assertEqual(sorted(tdb.scores_by_id.keys()), ["h3"])
                    logs1 = "\n".join(cm1.output)
                    self.assertIn("ann_", logs1)
                    self.assertIn("chmig:", logs1)

                    # Run 2 (--resume of incomplete partition): Reset site 1 MUST ALSO keep legacy records and not resend!
                    ch.on_count_hook = None
                    with self.assertLogs("clickhouse_to_trajectdb", level="WARNING") as cm2:
                        rep2 = mig.run_migration(
                            ch=ch, tdb=tdb, journal=j, tables=["annotations"], batch_size=2, workers=1, resume=True
                        )
                    self.assertEqual(rep2["status"], "incomplete")
                    self.assertEqual(rep2["legacy_batches"], 1)
                    self.assertEqual(rep2["rows_migrated"], 0)
                    self.assertEqual(j.count_legacy_completed_batches("annotations", "all"), 1)
                    self.assertEqual(sorted(tdb.scores_by_id.keys()), ["h3"])
                    self.assertIn("ann_", "\n".join(cm2.output))
                finally:
                    j.close()
        finally:
            ch.close()

    def test_cursor_row_deleted_before_next_page_never_skips_next_row_including_resume(self):
        """Deleting the last row of page 1 before page 2 never skips row 3 (unique id and non-unique, plus --resume)."""
        # Case A: Table with unique non-NULL `id` (uses `id > cursor`, no OFFSET)
        initial_unique = [(1, "a"), (2, "b"), (3, "c"), (4, "d"), (5, "e")]

        def delete_row2_before_page2(page_no: int, mock_ch: _SqliteCustomCH) -> None:
            if page_no == 2:
                mock_ch.execute_mutation("DELETE FROM `unique_tbl` WHERE id = 2")

        ch_u = _SqliteCustomCH(
            "unique_tbl",
            [("id", "INT", "Int64"), ("val", "TEXT", "String")],
            "id",
            initial_unique,
            on_page_hook=delete_row2_before_page2,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_u.sqlite")
                try:
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch_u, tdb=tdb, journal=j, tables=["unique_tbl"], batch_size=2, workers=1, resume=False
                    )
                    # Row 3 MUST be present (migrated 1,2,3,4,5 vs FINAL count 4 -> incomplete, NOT silently 4!)
                    self.assertEqual([r["id"] for r in tdb.rows], [1, 2, 3, 4, 5])
                    self.assertEqual(rep["status"], "incomplete")
                    self.assertEqual(rep["incomplete_partitions"][0]["migrated_rows"], 5)
                    self.assertEqual(rep["incomplete_partitions"][0]["expected_final_rows"], 4)
                    page_sql = [q for q in ch_u.queries if q.startswith("SELECT * FROM")]
                    self.assertTrue(any("`id` > 2" in q for q in page_sql), page_sql)
                    self.assertTrue(all("OFFSET" not in q for q in page_sql), page_sql)
                finally:
                    j.close()
        finally:
            ch_u.close()

        # Case B: Table with unique `id` across `--resume` (row 2 deleted between run 1 and --resume)
        ch_ur = _SqliteCustomCH(
            "unique_resume_tbl",
            [("id", "INT", "Int64"), ("val", "TEXT", "String")],
            "id",
            initial_unique,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                ckpt = Path(td) / "ckpt_ur.sqlite"
                j = mig.CheckpointJournal(ckpt)
                try:
                    j.bind_or_verify_scope("default", "", resume=False)
                    j.upsert_partition("unique_resume_tbl", "all", 5, "in_progress")
                    j.record_batch(
                        "unique_resume_tbl", "all", 0, 2, "completed", "sha0", "k0", last_ts="", last_id="2"
                    )
                    ch_ur.execute_mutation("DELETE FROM `unique_resume_tbl` WHERE id = 2")
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch_ur, tdb=tdb, journal=j, tables=["unique_resume_tbl"], batch_size=2, workers=1, resume=True
                    )
                    self.assertEqual([r["id"] for r in tdb.rows], [3, 4, 5])
                    self.assertEqual(rep["status"], "incomplete")
                finally:
                    j.close()
        finally:
            ch_ur.close()

        # Case C: Table WITHOUT unique `id` (composite keyset) — row at cursor deleted before page 2!
        initial_non_unique = [(1, 10, "a"), (1, 20, "b"), (2, 10, "c"), (3, 10, "d"), (4, 10, "e")]

        def delete_cursor_row_after_page1(page_no: int, mock_ch: _SqliteCustomCH) -> None:
            if page_no == 1:
                mock_ch.execute_mutation("DELETE FROM `dup_tbl` WHERE id = 1 AND updated_at = 20")

        ch_nu = _SqliteCustomCH(
            "dup_tbl",
            [("id", "INT", "Int64"), ("updated_at", "INT", "Int64"), ("val", "TEXT", "String")],
            "id, updated_at",
            initial_non_unique,
            after_page_hook=delete_cursor_row_after_page1,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_nu.sqlite")
                try:
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch_nu, tdb=tdb, journal=j, tables=["dup_tbl"], batch_size=2, workers=1, resume=False
                    )
                    # Row (2, 10, "c") MUST NOT be skipped!
                    self.assertEqual([(r["id"], r["updated_at"], r["val"]) for r in tdb.rows], initial_non_unique)
                    self.assertEqual(rep["status"], "incomplete")
                    page_sql = [q for q in ch_nu.queries if q.startswith("SELECT * FROM")]
                    # Page 2 saw cursor row deleted (count 0 < tie_skip 1) -> fallback LIMIT 3 without OFFSET;
                    # Page 3 saw cursor row present (count 1 >= tie_skip 1) -> fast LIMIT 2 OFFSET 1.
                    self.assertIn("LIMIT 3", page_sql[1])
                    self.assertNotIn("OFFSET", page_sql[1])
                    self.assertIn("LIMIT 2 OFFSET 1", page_sql[2])
                finally:
                    j.close()
        finally:
            ch_nu.close()

        # Case D: Table WITHOUT unique `id` across `--resume` (cursor row deleted before --resume)
        ch_nur = _SqliteCustomCH(
            "dup_resume_tbl",
            [("id", "INT", "Int64"), ("updated_at", "INT", "Int64"), ("val", "TEXT", "String")],
            "id, updated_at",
            initial_non_unique,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_nur.sqlite")
                try:
                    j.bind_or_verify_scope("default", "", resume=False)
                    j.upsert_partition("dup_resume_tbl", "all", 5, "in_progress")
                    j.record_batch(
                        "dup_resume_tbl",
                        "all",
                        0,
                        2,
                        "completed",
                        "sha0",
                        "k0",
                        last_ts="",
                        last_id=json.dumps({"k": [1, 20], "s": 1}, separators=(",", ":")),
                    )
                    ch_nur.execute_mutation("DELETE FROM `dup_resume_tbl` WHERE id = 1 AND updated_at = 20")
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch_nur, tdb=tdb, journal=j, tables=["dup_resume_tbl"], batch_size=2, workers=1, resume=True
                    )
                    self.assertEqual(
                        [(r["id"], r["updated_at"], r["val"]) for r in tdb.rows],
                        [(2, 10, "c"), (3, 10, "d"), (4, 10, "e")],
                    )
                    self.assertEqual(rep["status"], "incomplete")
                finally:
                    j.close()
        finally:
            ch_nur.close()

    def test_resume_v1132_unique_id_cursor_pages_with_id_gt_and_no_offset(self):
        """A v1.13.2 plain 'id' checkpoint on a table with unique non-NULL IDs pages with `id` > cursor (no OFFSET)."""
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
                            for q in page_queries:
                                self.assertIn("`id` > ", q)
                                self.assertNotIn("OFFSET", q)
                        finally:
                            j.close()
                finally:
                    ch.close()

    def test_old_checkpoint_advice_raises_value_error_and_upfront_cutoff_check(self):
        """Old checkpoint raises ValueError with whole-table advice; cutoff columns are validated before first query."""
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
                            with self.assertRaises(ValueError) as ctx:
                                mig.run_migration(
                                    ch=ch,
                                    tdb=tdb,
                                    journal=j,
                                    tables=["history_tbl"],
                                    batch_size=2,
                                    workers=1,
                                    resume=True,
                                )
                            msg = str(ctx.exception)
                            self.assertIn("Empty the whole target table", msg)
                            self.assertIn("--tables history_tbl", msg)
                            self.assertIn("new --checkpoint-db", msg)
                            self.assertIn("old checkpoint file for the other tables", msg)
                            self.assertEqual(tdb.rows, [])
                        finally:
                            j.close()
                finally:
                    ch.close()

        # Upfront cutoff column check across ALL tables BEFORE the first ClickHouse/TrajectDB query!
        class NoQueryCH(mig.ClickHouseClient):
            def __init__(self):
                super().__init__("http://127.0.0.1:8123")
                self.called = 0

            def query_json_each_row(self, sql: str) -> List[Dict[str, Any]]:
                self.called += 1
                raise AssertionError(f"Should not query ClickHouse before cutoff validation: {sql}")

        ch_nq = NoQueryCH()
        tdb_nq = _FakeCustomTDB()
        with tempfile.TemporaryDirectory() as td:
            j = mig.CheckpointJournal(Path(td) / "ckpt_cut.sqlite")
            try:
                with self.assertRaises(ValueError):
                    mig.run_migration(
                        ch=ch_nq,
                        tdb=tdb_nq,
                        journal=j,
                        tables=["spans", "unknown_custom_no_ts"],
                        batch_size=10,
                        workers=1,
                        resume=False,
                        cutoff_ts="2026-01-01T00:00:00Z",
                    )
                self.assertEqual(ch_nq.called, 0)
            finally:
                j.close()

        with self.assertRaises(ValueError):
            mig.run_shadow_diff(
                ch=ch_nq,
                tdb=tdb_nq,
                tables=["spans", "unknown_custom_no_ts"],
                cutoff_ts="2026-01-01T00:00:00Z",
            )
        self.assertEqual(ch_nq.called, 0)

        # CLI main() returns clean exit code 1 (no traceback) on ValueError in --shadow-diff too
        with (
            mock.patch.object(mig, "run_shadow_diff", side_effect=ValueError("bad shadow config")),
            contextlib.redirect_stdout(io.StringIO()),
        ):
            rc = mig.main(
                [
                    "--ch-url", "http://127.0.0.1:8123",
                    "--tdb-url", "http://127.0.0.1:4318",
                    "--tables", "spans",
                    "--shadow-diff",
                ]
            )
            self.assertEqual(rc, 1)

    def test_column_like_user_agent_migrates_new_and_resumed_v1132(self):
        """Tables with `id` and columns like `user-agent` migrate cleanly on new and resumed v1.13.2 runs."""
        self.assertEqual(mig._quote_ch_ident("user-agent"), "`user-agent`")
        self.assertEqual(mig._quote_ch_ident("a`b"), "`a\\`b`")
        self.assertEqual(mig._quote_ch_ident("a\\b"), "`a\\\\b`")
        self.assertEqual(mig._quote_ch_ident("a\\`b"), "`a\\\\\\`b`")

        # 1. New run with unique id + user-agent column
        data_unique = [(1, "curl/8.0"), (2, "Mozilla/5.0"), (3, "python-urllib/3.12")]
        ch1 = _SqliteCustomCH(
            "http_logs",
            [("id", "INT", "Int64"), ("user-agent", "TEXT", "String")],
            "id",
            data_unique,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_ua1.sqlite")
                try:
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch1, tdb=tdb, journal=j, tables=["http_logs"], batch_size=2, workers=1, resume=False
                    )
                    self.assertEqual(rep["status"], "ok")
                    self.assertEqual([(r["id"], r["user-agent"]) for r in tdb.rows], data_unique)
                finally:
                    j.close()
        finally:
            ch1.close()

        # 2. New run with duplicate id + user-agent column (exercises tiebreak quoting in ORDER BY!)
        data_dup = [(1, "curl/8.0"), (1, "Mozilla/5.0"), (2, "python-urllib/3.12")]
        ch2 = _SqliteCustomCH(
            "http_logs_dup",
            [("id", "INT", "Int64"), ("user-agent", "TEXT", "String")],
            "id",
            data_dup,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_ua2.sqlite")
                try:
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch2, tdb=tdb, journal=j, tables=["http_logs_dup"], batch_size=2, workers=1, resume=False
                    )
                    self.assertEqual(rep["status"], "ok")
                    self.assertEqual([(r["id"], r["user-agent"]) for r in tdb.rows], sorted(data_dup))
                    page_sql = [q for q in ch2.queries if q.startswith("SELECT * FROM")]
                    self.assertTrue(any("`user-agent`" in q for q in page_sql), page_sql)
                finally:
                    j.close()
        finally:
            ch2.close()

        # 3. Resumed v1.13.2 run (plain id cursor) with user-agent column
        ch3 = _SqliteCustomCH(
            "http_logs_v1132",
            [("id", "INT", "Int64"), ("user-agent", "TEXT", "String")],
            "id",
            data_unique,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_ua3.sqlite")
                try:
                    j.bind_or_verify_scope("default", "", resume=False)
                    j.upsert_partition("http_logs_v1132", "all", 3, "in_progress")
                    j.record_batch(
                        "http_logs_v1132",
                        "all",
                        0,
                        1,
                        "completed",
                        "sha0",
                        "chmig:http_logs_v1132:all:0:sha0",
                        last_ts="",
                        last_id="1",
                    )
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch3, tdb=tdb, journal=j, tables=["http_logs_v1132"], batch_size=2, workers=1, resume=True
                    )
                    self.assertEqual(rep["status"], "ok")
                    self.assertEqual(rep["rows_skipped"], 1)
                    self.assertEqual([(r["id"], r["user-agent"]) for r in tdb.rows], data_unique[1:])
                finally:
                    j.close()
        finally:
            ch3.close()

    def test_incomplete_custom_partition_resume_uses_run_mark_against_idempotent_target(self):
        """Stand-in target remembering Idempotency-Keys across DELETE stores all rows on incomplete --resume."""

        class _IdempotentCustomTDB(_FakeCustomTDB):
            def __init__(self, fail_on_call: int = -1) -> None:
                super().__init__()
                self.seen_keys: set = set()
                self.received_keys: List[str] = []
                self.skipped_duplicate_keys: List[str] = []
                self.fail_on_call = fail_on_call
                self._call_count = 0

            def insert_custom_rows_jsoneachrow(
                self, table: str, rows: Sequence[Dict[str, Any]], idempotency_key: str = ""
            ) -> Tuple[str, str]:
                self._call_count += 1
                self.received_keys.append(idempotency_key)
                if self._call_count == self.fail_on_call:
                    raise RuntimeError("injected transient error")
                if idempotency_key and idempotency_key in self.seen_keys:
                    # Server remembers seen Idempotency-Key and answers OK without storing rows.
                    self.skipped_duplicate_keys.append(idempotency_key)
                    return ("", "replayed")
                if idempotency_key:
                    self.seen_keys.add(idempotency_key)
                return super().insert_custom_rows_jsoneachrow(
                    table=table, rows=rows, idempotency_key=idempotency_key
                )

            def delete_partition_rows(self, col: str, prefix: str) -> None:
                # DELETE removes rows but does NOT clear server idempotency receipts.
                self.rows = [r for r in self.rows if not str(r.get(col) or "").startswith(prefix)]

        initial = [
            (1, "2026-01-10", "p1_a"),
            (2, "2026-01-11", "p1_b"),
            (3, "2026-02-10", "p2_a"),
            (4, "2026-02-11", "p2_b"),
            (5, "2026-02-12", "p2_c"),
            (6, "2026-02-13", "p2_d"),
        ]

        # Late row in 2026-02 arrives on count check so 2026-02 is marked incomplete, while page 1
        # of 2026-02 ((3, p2_a), (4, p2_b)) is unchanged on the re-read!
        def add_late_row_in_p2(call_no: int, mock_ch: _SqliteCustomCH) -> None:
            if call_no == 2:
                mock_ch.insert_rows([(7, "2026-02-14", "p2_e")])

        ch = _SqliteCustomCH(
            "idem_events",
            [("id", "INT", "Int64"), ("day", "TEXT", "Date"), ("val", "TEXT", "String")],
            "id",
            initial,
            on_count_hook=add_late_row_in_p2,
            partition_key_expr="toYYYYMM(day)",
            partition_col="day",
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                ckpt = Path(td) / "ckpt_idem.sqlite"
                j = mig.CheckpointJournal(ckpt)
                try:
                    tdb = _IdempotentCustomTDB()
                    rep1 = mig.run_migration(
                        ch=ch, tdb=tdb, journal=j, tables=["idem_events"], batch_size=2, workers=1, resume=False
                    )
                    self.assertEqual(rep1["status"], "incomplete")
                    # Fresh checkpoint file must NOT have any custom_run_mark in checkpoint_meta.
                    self.assertEqual(j.get_custom_partition_run_mark("idem_events", "202601"), "")
                    self.assertEqual(j.get_custom_partition_run_mark("idem_events", "202602"), "")
                    # Unmarked key stays exact 5-part format (`chmig:table:part:offset:sha24`).
                    first_run_keys = list(tdb.received_keys)
                    self.assertTrue(all(len(k.split(":")) == 5 for k in first_run_keys), first_run_keys)

                    # Ordinary repeat with the exact same unmarked key is still recognised & deduplicated.
                    tdb.insert_custom_rows_jsoneachrow(
                        "idem_events", [{"id": 3, "day": "2026-02-10", "val": "p2_a"}], first_run_keys[1]
                    )
                    self.assertEqual(len(tdb.skipped_duplicate_keys), 1)
                    self.assertEqual(len(tdb.rows), 6)

                    # Operator runs DELETE on partition 202602 (seen_keys remain cached in stand-in target!).
                    tdb.delete_partition_rows("day", "2026-02")
                    self.assertEqual(len(tdb.rows), 2)

                    # Crash on batch 2 of the --resume re-read to also verify persisted run mark survives retries.
                    ch.on_count_hook = None
                    tdb.fail_on_call = tdb._call_count + 2
                    with self.assertRaises(RuntimeError):
                        mig.run_migration(
                            ch=ch, tdb=tdb, journal=j, tables=["idem_events"], batch_size=2, workers=1, resume=True
                        )
                    run_mark = j.get_custom_partition_run_mark("idem_events", "202602")
                    self.assertTrue(run_mark, "expected random run mark stored in checkpoint_meta")
                    self.assertEqual(j.get_custom_partition_run_mark("idem_events", "202601"), "")
                    # Page 1 of 202602 (unchanged payload!) used the new run mark and WAS stored.
                    reread_batch1_key = tdb.received_keys[-2]
                    self.assertTrue(reread_batch1_key.endswith(f":{run_mark}"), reread_batch1_key)
                    self.assertEqual(len(tdb.rows), 4)

                    # Second --resume continues in_progress re-read using the SAME persisted run mark!
                    tdb.fail_on_call = -1
                    rep2 = mig.run_migration(
                        ch=ch, tdb=tdb, journal=j, tables=["idem_events"], batch_size=2, workers=1, resume=True
                    )
                    self.assertEqual(rep2["status"], "ok")
                    self.assertEqual(j.get_custom_partition_run_mark("idem_events", "202602"), run_mark)
                    for k in tdb.received_keys[-2:]:
                        self.assertTrue(k.endswith(f":{run_mark}"), k)
                    self.assertEqual(
                        sorted((r["id"], r["day"], r["val"]) for r in tdb.rows),
                        [
                            (1, "2026-01-10", "p1_a"),
                            (2, "2026-01-11", "p1_b"),
                            (3, "2026-02-10", "p2_a"),
                            (4, "2026-02-11", "p2_b"),
                            (5, "2026-02-12", "p2_c"),
                            (6, "2026-02-13", "p2_d"),
                            (7, "2026-02-14", "p2_e"),
                        ],
                    )
                finally:
                    j.close()
        finally:
            ch.close()

    def test_equal_key_count_uses_offset_or_fallback_on_deleted_row(self):
        """Equal-key paging queries count() first: uses OFFSET when count>=tie_skip and fallback when smaller."""
        # Path 1: count() >= tie_skip (many rows sharing one key, NULL keys, partition + cutoff) -> OFFSET!
        rows_many: List[Tuple[Any, ...]] = []
        for i in range(12):
            rows_many.append(("proj_a", f"2026-01-01 00:00:{i:02d}.000000", i))
        for i in range(3):
            rows_many.append(("proj_b", f"2026-01-01 00:01:{i:02d}.000000", 100 + i))
        for i in range(5):
            rows_many.append((None, f"2026-01-01 00:02:{i:02d}.000000", 200 + i))
        # Row beyond cutoff (excluded by cutoff predicate on both count() and SELECT *)
        rows_many.append(("proj_a", "2026-01-02 01:00:00.000000", 999))

        ch1 = _SqliteCustomCH(
            "tied_events",
            [
                ("project_id", "TEXT", "Nullable(String)"),
                ("created_at", "TEXT", "DateTime64(6, 'UTC')"),
                ("seq", "INT", "Int64"),
            ],
            "project_id",
            rows_many,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_tie1.sqlite")
                try:
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch1,
                        tdb=tdb,
                        journal=j,
                        tables=["tied_events"],
                        batch_size=4,
                        workers=1,
                        resume=False,
                        cutoff_ts="2026-01-01T23:59:59Z",
                        overlap_secs=0,
                        cutoff_ts_col="created_at",
                    )
                    self.assertEqual(rep["status"], "ok")
                    self.assertEqual(len(tdb.rows), 20)
                    self.assertEqual(
                        sorted(r["seq"] for r in tdb.rows),
                        list(range(12)) + [100, 101, 102] + list(range(200, 205)),
                    )
                    count_queries = [q for q in ch1.queries if "AS cursor_key_rows" in q]
                    page_queries = [q for q in ch1.queries if q.startswith("SELECT * FROM")]
                    self.assertGreaterEqual(len(count_queries), 4)
                    # Every equal-key count query carries cutoff and NULL-safe equality.
                    self.assertTrue(all("`created_at` <= toDateTime64(" in q for q in count_queries), count_queries)
                    self.assertTrue(any("`project_id` IS NULL" in q for q in count_queries), count_queries)
                    # Every page after page 1 uses LIMIT 4 OFFSET <tie_skip> (never downloads earlier ties!).
                    for q in page_queries[1:]:
                        self.assertIn("LIMIT 4 OFFSET ", q, q)
                    self.assertTrue(any("LIMIT 4 OFFSET 8" in q for q in page_queries), page_queries)
                finally:
                    j.close()
        finally:
            ch1.close()

        # Path 2: count() < tie_skip after deleting a row at the cursor key (non-NULL and NULL ties) -> fallback!
        rows_del: List[Tuple[Any, ...]] = [
            ("proj_a", 1),
            ("proj_a", 2),
            ("proj_a", 3),
            ("proj_a", 4),
            ("proj_b", 5),
            ("proj_b", 6),
            (None, 7),
            (None, 8),
            (None, 9),
        ]

        def delete_one_proj_a_after_page1(page_no: int, mock_ch: _SqliteCustomCH) -> None:
            if page_no == 1:
                # Page 1 took seq=1,2,3 (tie_skip=3 for 'proj_a'). Delete two 'proj_a' rows so
                # only 2 remain (< tie_skip=3); OFFSET 3 would skip ('proj_b', 5)!
                mock_ch.execute_mutation("DELETE FROM `tied_del` WHERE project_id = 'proj_a' AND seq IN (1, 2)")

        ch2 = _SqliteCustomCH(
            "tied_del",
            [("project_id", "TEXT", "Nullable(String)"), ("seq", "INT", "Int64")],
            "project_id",
            rows_del,
            after_page_hook=delete_one_proj_a_after_page1,
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_tie2.sqlite")
                try:
                    tdb = _FakeCustomTDB()
                    rep = mig.run_migration(
                        ch=ch2, tdb=tdb, journal=j, tables=["tied_del"], batch_size=3, workers=1, resume=False
                    )
                    # ('proj_b', 5) MUST NOT be skipped!
                    migrated_seqs = [r["seq"] for r in tdb.rows]
                    self.assertIn(5, migrated_seqs)
                    self.assertIn(6, migrated_seqs)
                    self.assertIn(7, migrated_seqs)
                    self.assertIn(8, migrated_seqs)
                    self.assertIn(9, migrated_seqs)
                    self.assertEqual(rep["status"], "incomplete")
                    page_queries = [q for q in ch2.queries if q.startswith("SELECT * FROM")]
                    # Page 2 saw count(proj_a)=2 < tie_skip=3 -> fallback LIMIT 6 (3+3) without OFFSET!
                    self.assertIn("LIMIT 6", page_queries[1])
                    self.assertNotIn("OFFSET", page_queries[1])
                    # Later page with unchanged cursor key still uses fast LIMIT 3 OFFSET <tie_skip>.
                    self.assertTrue(any("LIMIT 3 OFFSET " in q for q in page_queries[2:]), page_queries)
                finally:
                    j.close()
        finally:
            ch2.close()

    def test_unfilterable_partition_refuses_even_when_target_empty_if_other_partition_has_finished_batch(self):
        """toYYYYMM(DateTime64 without 'UTC') refuses --resume even on empty target if another non-incomplete partition has a finished batch."""
        initial = [
            (1, "2026-01-10 00:00:00.000", "p1_a"),
            (2, "2026-01-11 00:00:00.000", "p1_b"),
            (3, "2026-02-10 00:00:00.000", "p2_a"),
            (4, "2026-02-11 00:00:00.000", "p2_b"),
        ]
        # Case 1: Other partition (`202602`) is `in_progress` (neither `completed` nor `incomplete`) with a
        # finished batch, while `202601` is `incomplete` and the target table is COMPLETELY EMPTY!
        ch_ip = _SqliteCustomCH(
            "noz_events",
            [
                ("id", "INT", "Int64"),
                ("ts", "TEXT", "DateTime64(3)"),
                ("val", "TEXT", "String"),
            ],
            "id",
            initial,
            partition_key_expr="toYYYYMM(ts)",
            partition_col="ts",
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_noz_ip.sqlite")
                try:
                    j.bind_or_verify_scope("default", "", resume=False)
                    j.upsert_partition("noz_events", "202601", 2, "incomplete")
                    j.upsert_partition("noz_events", "202602", 2, "in_progress")
                    j.record_batch(
                        "noz_events",
                        "202602",
                        0,
                        1,
                        "completed",
                        "sha0",
                        "chmig:noz_events:202602:0:sha0",
                        last_ts="",
                        last_id="3",
                    )
                    tdb = _FakeCustomTDB()
                    self.assertEqual(tdb.rows, [])
                    with self.assertLogs("clickhouse_to_trajectdb", level="WARNING") as cm:
                        part_stats = mig.migrate_partition(
                            ch=ch_ip,
                            tdb=tdb,
                            journal=j,
                            table="noz_events",
                            partition_mode="partition_id",
                            partition_key="202601",
                            total_rows=2,
                            batch_size=2,
                            resume=True,
                            custom_order_cols=("id",),
                            custom_all_col_types={"id": "Int64", "ts": "DateTime64(3)", "val": "String"},
                        )
                    self.assertIn("incomplete_partition", part_stats)
                    self.assertEqual(part_stats["rows_migrated"], 0)
                    self.assertEqual(j.get_partition_status("noz_events", "202601"), "incomplete")
                    self.assertEqual(tdb.rows, [])
                    # Refused before even checking target table count (refuses even on empty target).
                    self.assertEqual(tdb.sql_queries, [])
                    warn_text = "\n".join(cm.output)
                    self.assertIn("TRUNCATE TABLE noz_events", warn_text)
                    self.assertIn("Empty the whole target table", warn_text)
                    self.assertIn("--tables noz_events", warn_text)
                    self.assertIn("new --checkpoint-db", warn_text)
                    self.assertNotIn("Empty this partition", warn_text)
                    self.assertNotIn("re-run with --resume", warn_text)
                finally:
                    j.close()
        finally:
            ch_ip.close()

        # Case 2: End-to-end via run_migration when `202601` is `completed` and `202602` is `incomplete`,
        # with an EMPTY target table.
        ch_done = _SqliteCustomCH(
            "noz_events",
            [
                ("id", "INT", "Int64"),
                ("ts", "TEXT", "DateTime64(3)"),
                ("val", "TEXT", "String"),
            ],
            "id",
            initial,
            partition_key_expr="toYYYYMM(ts)",
            partition_col="ts",
        )
        try:
            with tempfile.TemporaryDirectory() as td:
                j = mig.CheckpointJournal(Path(td) / "ckpt_noz_done.sqlite")
                try:
                    j.bind_or_verify_scope("default", "", resume=False)
                    j.upsert_partition("noz_events", "202601", 2, "completed")
                    j.record_batch(
                        "noz_events",
                        "202601",
                        0,
                        2,
                        "completed",
                        "sha0",
                        "chmig:noz_events:202601:0:sha0",
                        last_ts="",
                        last_id="2",
                    )
                    j.upsert_partition("noz_events", "202602", 2, "incomplete")
                    tdb = _FakeCustomTDB()
                    self.assertEqual(tdb.rows, [])
                    with self.assertLogs("clickhouse_to_trajectdb", level="WARNING") as cm:
                        rep = mig.run_migration(
                            ch=ch_done,
                            tdb=tdb,
                            journal=j,
                            tables=["noz_events"],
                            batch_size=2,
                            workers=1,
                            resume=True,
                        )
                    self.assertEqual(rep["status"], "incomplete")
                    self.assertEqual(rep["rows_migrated"], 0)
                    self.assertEqual(j.get_partition_status("noz_events", "202602"), "incomplete")
                    self.assertEqual(tdb.rows, [])
                    self.assertEqual(tdb.sql_queries, [])
                    warn_text = "\n".join(cm.output)
                    self.assertIn("TRUNCATE TABLE noz_events", warn_text)
                    self.assertIn("Empty the whole target table", warn_text)
                    self.assertIn("--tables noz_events", warn_text)
                    self.assertIn("new --checkpoint-db", warn_text)
                    self.assertNotIn("Empty this partition", warn_text)
                    self.assertNotIn("re-run with --resume", warn_text)
                finally:
                    j.close()
        finally:
            ch_done.close()

        # Control: if the other partition is ITSELF `incomplete`, count_other_partitions_with_completed_work is 0.
        with tempfile.TemporaryDirectory() as td:
            j = mig.CheckpointJournal(Path(td) / "ckpt_noz_both_inc.sqlite")
            try:
                j.bind_or_verify_scope("default", "", resume=False)
                j.upsert_partition("noz_events", "202601", 2, "incomplete")
                j.record_batch(
                    "noz_events", "202601", 0, 1, "completed", "sha0", "k0", last_ts="", last_id="1"
                )
                j.upsert_partition("noz_events", "202602", 2, "incomplete")
                self.assertEqual(j.count_other_partitions_with_completed_work("noz_events", "202602"), 0)
            finally:
                j.close()

    def test_custom_offsetless_datetime_cursor_refusal_matches_whole_table_guidance(self):
        """Both custom offset-less DateTime cursor refusals (plain 'id' and composite) match 3045-3061 guidance."""
        # 1. Plain 'id' column of DateTime64 type without UTC offset (lines 2562-2567)
        with self.assertRaises(ValueError) as ctx_plain:
            mig._validate_resumed_datetime_cursor(
                table="dt_id_tbl",
                partition_key="all",
                kind="custom",
                cursor_ts="",
                cursor_id="2026-01-02 06:30:00.123",
                custom_order_cols=("id",),
                custom_order_col_types={"id": "DateTime64(3, 'Asia/Kolkata')"},
            )
        msg_plain = str(ctx_plain.exception)
        self.assertIn("Empty the whole target table first (TRUNCATE TABLE dt_id_tbl)", msg_plain)
        self.assertIn("--tables dt_id_tbl", msg_plain)
        self.assertIn("new --checkpoint-db", msg_plain)
        self.assertIn("old checkpoint file for the other tables", msg_plain)
        self.assertNotIn("Restart without --resume", msg_plain)
        self.assertNotIn("fresh checkpoint DB", msg_plain)

        # 2. Composite JSON cursor with DateTime64 column without UTC offset (lines 2578-2583)
        with self.assertRaises(ValueError) as ctx_comp:
            mig._validate_resumed_datetime_cursor(
                table="dt_comp_tbl",
                partition_key="202601",
                kind="custom",
                cursor_ts="",
                cursor_id=json.dumps({"k": ["acme", "2026-01-02 06:30:00.123"], "s": 1}),
                custom_order_cols=("tenant_id", "ts"),
                custom_order_col_types={"tenant_id": "String", "ts": "DateTime64(3, 'Asia/Kolkata')"},
            )
        msg_comp = str(ctx_comp.exception)
        self.assertIn("Empty the whole target table first (TRUNCATE TABLE dt_comp_tbl)", msg_comp)
        self.assertIn("--tables dt_comp_tbl", msg_comp)
        self.assertIn("new --checkpoint-db", msg_comp)
        self.assertIn("old checkpoint file for the other tables", msg_comp)
        self.assertNotIn("Restart without --resume", msg_comp)
        self.assertNotIn("fresh checkpoint DB", msg_comp)


if __name__ == "__main__":
    unittest.main()

