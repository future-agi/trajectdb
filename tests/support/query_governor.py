"""Run with TRAJECTDB_BIN=... python tests/support/query_governor.py.

Requires pyarrow, protobuf, psycopg[binary], clickhouse-driver and psql.
"""
from concurrent.futures import ThreadPoolExecutor
import json
from pathlib import Path
import re
import subprocess
import threading
import time
import unittest

import clickhouse_driver
import psycopg
import pyarrow as pa
import pyarrow.flight as flight

from flight_snapshots import command, info, prepared, rows
from wire_serve import serve


HEAVY = "SELECT count(*) FROM spans WHERE input_text ILIKE '%x%'"
FAST = "SELECT count(*) FROM spans"


def connect(port):
    return psycopg.connect(host="127.0.0.1", port=port, user="trajectdb", dbname="postgres",
                           sslmode="disable", autocommit=True)


def metrics(node):
    prefix = "trajectdb_query_governor_"
    code, body = node.request("/metrics")
    assert code == 200
    return {k[len(prefix):]: int(v) for line in body.decode().splitlines()
            if line.startswith(prefix) for k, v in [line.split()]}


class Governor(unittest.TestCase):
    def setUp(self):
        self.node = self.enterContext(serve())
        current = metrics(self.node)
        self.assertEqual((current["max_concurrent"], current["max_heavy_concurrent"]), (2, 1))

    def one(self, lane, run):
        before = metrics(self.node)
        result = run()
        after = metrics(self.node)
        self.assertEqual(after[lane + "_acquired_total"] - before[lane + "_acquired_total"], 1)
        self.assertEqual(after["acquired_total"] - before["acquired_total"], 1)
        self.assertEqual((after["waiting"], after["active"]), (0, 0))
        return result

    def test_pgwire(self):
        self.node.ingest(1, 100)
        def simple(sql):
            conn = f"host=127.0.0.1 port={self.node.pg} user=trajectdb dbname=postgres sslmode=disable"
            return subprocess.check_output(["psql", "-XAt", "-d", conn, "-c", sql],
                                           text=True, timeout=15).strip()
        for lane, sql in [("heavy", HEAVY), ("fast", FAST)]:
            with self.subTest(lane=lane):
                self.assertEqual(self.one(lane, lambda: simple(sql)), "100")
        with connect(self.node.pg) as pg, self.subTest(protocol="extended"):
            def extended():
                return pg.execute("SELECT count(*) FROM spans WHERE input_text ILIKE %s",
                                  ("%x%",), prepare=True).fetchone()
            self.assertEqual(self.one("heavy", extended), (100,))

    def test_catalog_and_dashboard_queries(self):
        self.node.ingest(1, 100)
        dashboard = Path(__file__).resolve().parents[2] / "deploy/grafana/trajectdb-overview-dashboard.json"
        with connect(self.node.pg) as pg:
            self.assertTrue(pg.execute("SHOW server_version").fetchone())
            self.assertTrue(pg.execute("SELECT current_database()").fetchone())
            panels = json.loads(dashboard.read_text())["panels"]
            queries = [t["rawSql"] for p in panels for t in p.get("targets", []) if t.get("rawSql")]
            self.assertGreaterEqual(len(queries), 13)
            for query in queries:
                sql = re.sub(r"\$__unixEpochNanoFilter\((\w+)\)",
                             r"\1 BETWEEN 1700000000000000000 AND 1850000000000000000", query)
                pg.execute(sql).fetchall()
        self.assertEqual(metrics(self.node)["heavy_acquired_total"], 0)

    def test_flight(self):
        self.node.ingest(1, 100)
        with flight.FlightClient(f"grpc://127.0.0.1:{self.node.grpc}") as client:
            def check(query):
                plan = self.one("heavy", lambda: info(client, query))
                before = metrics(self.node)
                self.assertEqual(rows(client, plan.endpoints[0]), [100])
                self.assertEqual(metrics(self.node)["acquired_total"], before["acquired_total"])

            with self.subTest(command="GetSchema"):
                desc = flight.FlightDescriptor.for_command(HEAVY)
                self.one("heavy", lambda: client.get_schema(desc, flight.FlightCallOptions(timeout=10)))
            with self.subTest(command="VLA"):
                plan = self.one("fast", lambda: info(client, b'vla_stream:{"limit":1}'))
                self.assertEqual(plan.total_records, 0)
            with self.subTest(command="prepare schema probe"):
                self.one("heavy", lambda: prepared(client, HEAVY.encode()))
            with self.subTest(command="statement"):
                check(command("CommandStatementQuery", query=HEAVY))
            with self.subTest(command="prepared"):
                check(prepared(client, HEAVY.encode()))
            with self.subTest(command="bound"):
                query = prepared(client, b"SELECT count(*) FROM spans WHERE input_text ILIKE ?")
                batch = pa.record_batch([pa.array(["%x%"])], names=["p"])
                writer, metadata = client.do_put(flight.FlightDescriptor.for_command(query),
                                                 batch.schema, flight.FlightCallOptions(timeout=15))
                writer.write_batch(batch)
                writer.done_writing()
                metadata.read()
                writer.close()
                check(query)

    def test_other_wire_protocols(self):
        self.node.ingest(1, 100)
        with self.subTest(protocol="HTTP"):
            code, body = self.one("heavy", lambda: self.node.request("/api/v1/query", {"query": HEAVY}))
            self.assertEqual(code, 200)
            self.assertEqual(json.loads(body)["rows"][0]["COUNT(*)"], 100)
        with self.subTest(protocol="ClickHouse HTTP"):
            self.assertEqual(self.one("heavy", lambda: self.node.request("/", HEAVY)), (200, b"100\n"))
        with self.subTest(protocol="ClickHouse TCP"):
            client = clickhouse_driver.Client("127.0.0.1", port=self.node.ch)
            try:
                self.assertEqual(self.one("heavy", lambda: client.execute(HEAVY)), [(100,)])
            finally:
                client.disconnect()
        with self.subTest(protocol="autocomplete"):
            code, _ = self.one("fast", lambda: self.node.request("/api/v1/autocomplete?table=spans"))
            self.assertEqual(code, 200)
        with self.subTest(protocol="MCP"):
            body = {"jsonrpc": "2.0", "id": 1, "method": "tools/call",
                    "params": {"name": "trajectdb_query_sql", "arguments": {"query": HEAVY}}}
            code, payload = self.one("heavy", lambda: self.node.request("/mcp", body))
            self.assertEqual(code, 200)
            self.assertFalse(json.loads(payload)["result"].get("isError"))

    def test_parallel_pgwire(self):
        self.node.ingest(1, 10000, text="a" * 192 + "x")
        barrier = threading.Barrier(3, timeout=15)
        def run(index):
            with connect(self.node.pg) as pg:
                barrier.wait()
                return pg.execute(f"{HEAVY} AND {index} = {index}").fetchone()
        observed = []
        with ThreadPoolExecutor(3) as pool:
            jobs = [pool.submit(run, index) for index in range(3)]
            while not all(job.done() for job in jobs):
                sample = metrics(self.node)
                observed.append((sample["heavy_active"], sample["heavy_waiting"]))
                time.sleep(.005)
            self.assertEqual([job.result() for job in jobs], [(10000,)] * 3)
        print(f"\nPGwire concurrency samples {sorted(set(observed))}", flush=True)
        self.assertIn((1, 2), observed)
        self.assertEqual(max(active for active, _ in observed), 1)
        self.assertEqual(metrics(self.node)["heavy_acquired_total"], 3)


if __name__ == "__main__":
    unittest.main(verbosity=2)
