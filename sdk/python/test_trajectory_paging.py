"""Cursor coverage across storage paths using a fresh loopback server per test."""

from importlib.util import find_spec
import os
from pathlib import Path
import socket
import subprocess
import tempfile
import time
import unittest
from unittest.mock import Mock

from trajectdb import TorchTrajectoryDataset, TrajectClient

SQL = "SELECT start_ns, span_id, trace_id, name FROM spans"
T0 = 1700000000000000000


def span(trace, sid=1, offset=0):
    return dict(trace_id=f"{trace:032x}", span_id=f"{sid:016x}", start_ns=T0 + offset, name=f"item-{trace}")


def key(row):
    return row["start_ns"], row["span_id"], row["trace_id"]


class CursorUnitTest(unittest.TestCase):
    def test_identical_keys_on_both_sides_of_boundary_raise(self):
        client = Mock()
        client.query.return_value = {"columns": ["start_ns", "span_id", "trace_id"],
                                     "rows": [span(1), span(1)]}
        with self.assertRaisesRegex(ValueError, "unique"):
            list(TorchTrajectoryDataset(client, SQL, page_size=1))

    def test_custom_keys_lookahead_detects_non_unique_pair(self):
        client = Mock()
        client.query.return_value = {"columns": ["t", "id"], "rows": [[1, "a"], [1, "a"]]}
        with self.assertRaisesRegex(ValueError, "unique"):
            list(TorchTrajectoryDataset(client, "SELECT t, id FROM events", page_size=1,
                                        keyset_time_col="t", keyset_id_col="id"))

    def test_explicit_limit_and_group_are_single_queries(self):
        for sql in ("SELECT name FROM spans LIMIT 1", "SELECT name FROM spans GROUP BY name"):
            client = Mock()
            client.query.return_value = {"columns": ["name"], "rows": [["test"]]}
            self.assertEqual(list(TorchTrajectoryDataset(client, sql)), [{"name": "test"}])
            client.query.assert_called_once_with(sql)

    def test_string_cursor_literal_doubles_quotes_only(self):
        client = Mock()
        client.query.side_effect = [{"columns": ["t", "id"], "rows": [[1, "a\\b'c"], [2, "z"]]},
                                    {"columns": ["t", "id"], "rows": [[2, "z"]]}]
        rows = list(TorchTrajectoryDataset(client, "SELECT t, id FROM events",
                                           keyset_columns=("t", "id"), page_size=1))
        self.assertEqual(rows, [{"t": 1, "id": "a\\b'c"}, {"t": 2, "id": "z"}])
        self.assertIn("id > 'a\\b''c'", client.query.call_args_list[1].args[0])


class SqlCommentHandlingTest(unittest.TestCase):
    def test_find_clause_ignores_line_and_block_comments(self):
        from trajectdb import _find_top_level_clause, _has_top_level_keyword

        sql = "SELECT a FROM t -- where hidden order by\n/* limit 5 where */ WHERE a > 1"
        self.assertEqual(_find_top_level_clause(sql, "WHERE"), sql.rindex("WHERE"))
        self.assertIsNone(_find_top_level_clause(sql, "ORDER BY"))
        self.assertIsNone(_find_top_level_clause(sql, "LIMIT"))
        self.assertFalse(_has_top_level_keyword("SELECT a FROM t -- where x", "WHERE"))
        self.assertFalse(_has_top_level_keyword("SELECT a FROM t /* where x */", "WHERE"))
        self.assertTrue(_has_top_level_keyword("SELECT a FROM t /* c */ WHERE a = 1", "WHERE"))

    def test_trailing_line_comment_does_not_swallow_paging_clauses(self):
        client = Mock()
        client.query.side_effect = [
            {"columns": ["t", "id"], "rows": [[1, "a"], [2, "b"]]},
            {"columns": ["t", "id"], "rows": [[2, "b"]]},
        ]
        sql = "SELECT t, id FROM events -- trailing note"
        rows = list(TorchTrajectoryDataset(client, sql, keyset_columns=("t", "id"), page_size=1))
        self.assertEqual(rows, [{"t": 1, "id": "a"}, {"t": 2, "id": "b"}])
        for call in client.query.call_args_list:
            sent = call.args[0]
            for clause in ("ORDER BY", "LIMIT"):
                line = next(l for l in sent.split("\n") if clause in l)
                self.assertNotIn("--", line.split(clause)[0])
        second = client.query.call_args_list[1].args[0]
        self.assertTrue(any(l.startswith("WHERE") for l in second.split("\n")))

    def test_where_inside_comment_is_not_treated_as_existing_where(self):
        client = Mock()
        client.query.side_effect = [
            {"columns": ["t", "id"], "rows": [[1, "a"], [2, "b"]]},
            {"columns": ["t", "id"], "rows": [[2, "b"]]},
        ]
        sql = "SELECT t, id FROM events -- where is not a clause"
        list(TorchTrajectoryDataset(client, sql, keyset_columns=("t", "id"), page_size=1))
        second = client.query.call_args_list[1].args[0]
        self.assertEqual(second.upper().count("WHERE"), 2)  # one in the comment, one real
        self.assertNotIn(") AND (", second)

    def test_limit_and_order_by_inside_comments_do_not_disable_paging(self):
        client = Mock()
        client.query.return_value = {"columns": ["t", "id"], "rows": [[1, "a"]]}
        sql = "SELECT t, id FROM events /* limit 10 order by x */ -- group by y"
        list(TorchTrajectoryDataset(client, sql, keyset_columns=("t", "id"), page_size=5))
        sent = client.query.call_args.args[0]
        self.assertIn("ORDER BY t ASC, id ASC LIMIT 6", sent)

    def test_existing_where_with_trailing_comment_keeps_cursor_predicate(self):
        client = Mock()
        client.query.side_effect = [
            {"columns": ["t", "id"], "rows": [[1, "a"], [2, "b"]]},
            {"columns": ["t", "id"], "rows": [[2, "b"]]},
        ]
        sql = "SELECT t, id FROM events WHERE t > 0 -- keep positive"
        list(TorchTrajectoryDataset(client, sql, keyset_columns=("t", "id"), page_size=1))
        second = client.query.call_args_list[1].args[0]
        lines = second.split("\n")
        self.assertTrue(any("AND (t > 1" in l and "--" not in l for l in lines))
        self.assertTrue(any(l.startswith("ORDER BY") for l in lines))

    def test_comment_between_multi_word_clause_and_quoted_identifier(self):
        from trajectdb import _find_top_level_clause, _has_top_level_keyword

        self.assertIsNotNone(_find_top_level_clause("SELECT t FROM events ORDER /* c */ BY t", "ORDER BY"))
        self.assertIsNotNone(_find_top_level_clause("SELECT t FROM events GROUP -- note\n BY t", "GROUP BY"))
        self.assertIsNone(_find_top_level_clause('SELECT "where" FROM events', "WHERE"))
        self.assertFalse(_has_top_level_keyword('SELECT "where", "--limit" FROM events', "WHERE"))


class TrajectoryPagingTest(unittest.TestCase):
    def setUp(self):
        repo = Path(__file__).resolve().parents[2]
        binary = Path(os.environ.get("TRAJECTDB_BIN", repo / "target/release/trajectdb"))
        if not binary.is_file():
            binary = repo / "target/debug/trajectdb"
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            address = f"127.0.0.1:{sock.getsockname()[1]}"
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        proc = subprocess.Popen([binary, "serve", "--data", tmp.name, "--bind", address,
                                 "--workers", "4", "--drain-secs", "0"],
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(proc.wait, timeout=10)
        self.addCleanup(proc.terminate)
        self.client = TrajectClient(f"http://{address}", max_retries=0)
        self.addCleanup(self.client.close)
        for _ in range(200):
            try:
                self.client.health()
                return
            except OSError:
                time.sleep(.05)
        self.fail("local server did not start")

    def test_tied_spans(self):
        self.client.ingest_spans([span(11), span(10)])
        for size in (2, 1):
            rows = list(TorchTrajectoryDataset(self.client, SQL, page_size=size))
            self.assertEqual([key(x) for x in rows], [key(span(10)), key(span(11))])
        self.client.ingest_spans([span(12)])
        rows = list(TorchTrajectoryDataset(self.client, SQL, page_size=2))
        self.assertEqual([key(x) for x in rows], [key(span(10)), key(span(11)), key(span(12))])

    def test_duplicate_live_keys_are_rejected_when_visible(self):
        self.client.ingest_spans([span(1), span(1)])
        rows = self.client.query(SQL)["rows"]
        data = TorchTrajectoryDataset(self.client, SQL, page_size=1)
        # Some deployments enable read-time LWW and expose one logical row.
        if len(rows) == 1:
            self.assertEqual(list(data), rows)
        else:
            self.assertEqual(len(rows), 2)
            with self.assertRaisesRegex(ValueError, "unique"):
                list(data)

    def test_distinct_span_ids_retain_the_previous_order(self):
        fixture = [span(10 - sid, sid) for sid in range(5, 0, -1)]
        self.client.ingest_spans(fixture)
        data = TorchTrajectoryDataset(self.client, SQL, page_size=1)
        self.assertEqual(list(map(key, data)), sorted(map(key, fixture)))

    def test_missing_trace_projection_reports_the_required_column(self):
        self.client.ingest_spans([span(10), span(11)])
        with self.assertRaisesRegex(ValueError, "trace_id"):
            list(TorchTrajectoryDataset(self.client, "SELECT start_ns, span_id, name FROM spans", page_size=1))

    def test_mixed_spans_before_and_after_flush(self):
        fixture = [span(4), span(2), span(6), span(5, 4, 1), span(1, 3), span(3, 2, -1)]
        self.client.ingest_spans(fixture)
        for mode in ("memory", "flushed", "mixed"):
            if mode == "flushed":
                self.client.flush()
            if mode == "mixed":
                fixture.append(span(7))
                self.client.ingest_spans([fixture[-1]])
            expected = sorted(map(key, fixture))
            count = self.client.query("SELECT count() AS n FROM spans")["rows"][0]["n"]
            for size in range(1, 6):
                with self.subTest(size=size, mode=mode):
                    rows = list(TorchTrajectoryDataset(self.client, SQL, page_size=size))
                    self.assertEqual(len(rows), count)
                    self.assertEqual(list(map(key, rows)), expected)
                    self.assertEqual(len({(r["trace_id"], r["span_id"]) for r in rows}), count)

    def test_custom_tuple_and_existing_where(self):
        self.client.query("CREATE TABLE events (t Int64, id String, seq Int64) ENGINE = MergeTree ORDER BY seq")
        self.client.query("INSERT INTO events VALUES (1,'a',2), (1,'a',1), (2,'b',3), (9,'z',4)")
        data = TorchTrajectoryDataset(self.client, "SELECT t, id, seq FROM events WHERE t = 1 OR t = 2",
                                      keyset_columns=("t", "id", "seq"), page_size=1,
                                      transform=lambda r: r["seq"])
        self.assertEqual(list(data), [1, 2, 3])

    @unittest.skipUnless(find_spec("pyarrow"), "optional PyArrow unavailable")
    def test_arrow_preserves_ties(self):
        self.client.ingest_spans([span(10), span(11)])
        rows = list(TorchTrajectoryDataset(self.client, SQL, use_arrow=True))
        self.assertEqual(sorted(map(key, rows)), [key(span(10)), key(span(11))])


if __name__ == "__main__":
    unittest.main()
