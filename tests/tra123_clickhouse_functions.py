"""TRA-123 acceptance with real clients: curl (ClickHouse HTTP `POST /`) and clickhouse-driver
(Native TCP) against one node and against a coordinator over two shards.

tests/e2e_tra123_coordinator_clickhouse_funcs.rs runs it with the built binary. By hand:
uv run --with clickhouse-driver python3 tests/tra123_clickhouse_functions.py path/to/trajectdb

Text formats print Date results as epoch nanoseconds (docs/sql/functions-scalar.md), while
Native clients receive dates. The coordinator cases wrap merged aggregates, so no shard alone
holds the answer.
"""

import json
import socket
import subprocess
import sys
import tempfile
import time
from contextlib import contextmanager
from datetime import date
from pathlib import Path

from clickhouse_driver import Client

BINARY = sys.argv[1]
DAY_NS = 86_400_000_000_000
# 2024-11-17 12:00:00 UTC (a Sunday) on shard 0 and the next day on shard 1.
SHARD_ROWS = [(1, 1_731_844_800_000_000_000), (2, 1_731_844_800_000_000_000 + DAY_NS)]


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def curl(http, body, path="/", content_type="text/plain"):
    """POST `body`, or GET when it is None. Returns (status, text without trailing newlines)."""
    command = ["curl", "--silent", "--show-error", "--noproxy", "*", "--max-time", "20",
               "--write-out", "\n%{http_code}"]
    if body is not None:
        command += ["--header", f"Content-Type: {content_type}", "--data-binary", body]
    response = subprocess.run(
        [*command, f"http://127.0.0.1:{http}{path}"], check=True, text=True, capture_output=True,
    )
    text, status = response.stdout.rsplit("\n", 1)
    return int(status), text.rstrip("\n")


@contextmanager
def server(role, args):
    http, native = free_port(), free_port()
    command = [BINARY, role, "--bind", f"127.0.0.1:{http}", "--clickhouse-tcp-port", str(native), *args]
    with subprocess.Popen(command, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as child:
        try:
            deadline = time.monotonic() + 30
            while True:
                assert child.poll() is None, f"{role} exited with {child.returncode}"
                try:
                    with socket.create_connection(("127.0.0.1", native), timeout=0.2):
                        pass
                    if curl(http, None, "/health")[0] == 200:
                        break
                except (OSError, subprocess.CalledProcessError):
                    pass
                assert time.monotonic() < deadline, f"{role} did not start"
                time.sleep(0.05)
            yield http, native
        finally:
            child.kill()


def exercise(ports, cases):
    """Each case is (sql, TabSeparated text, Native rows)."""
    http, native = ports
    failures = []
    client = Client("127.0.0.1", port=native, send_receive_timeout=20)
    try:
        for sql, text, rows in cases:
            reply = curl(http, sql)
            print("HTTP", sql, reply)
            if reply != (200, text):
                failures.append((sql, "HTTP", reply, text))
            got = client.execute(sql)
            print("TCP", sql, got)
            if got != rows:
                failures.append((sql, "TCP", got, rows))
    finally:
        client.disconnect()
    assert not failures, failures


SINGLE_NODE = [
    ("SELECT toYear(d), toMonth(d), toDayOfMonth(d), toDayOfWeek(d), toStartOfYear(d), "
     "toStartOfQuarter(d) FROM (SELECT toDate('2024-11-17') AS d)",
     "2024\t11\t17\t7\t1704067200000000000\t1727740800000000000",
     [(2024, 11, 17, 7, date(2024, 1, 1), date(2024, 10, 1))]),
    ("SELECT round(exp(1), 6)", "2.718282", [(2.718282,)]),
    ("SELECT round(log(100), 6)", "4.60517", [(4.60517,)]),
    ("SELECT log2(8)", "3", [(3,)]),
    ("SELECT dateAdd(day, 1, toDate('2024-11-17'))", "1731888000000000000", [(date(2024, 11, 18),)]),
    ("SELECT toTypeName(1)", "UInt8", [("UInt8",)]),
]

COORDINATOR = [
    ("SELECT count(*) AS n FROM cal", "2", [(2,)]),
    ("SELECT toYear(min(ts)) AS y, toMonth(max(ts)) AS m, toDayOfMonth(max(ts)) AS d, "
     "toDayOfWeek(min(ts)) AS w FROM cal",
     "2024\t11\t18\t7", [(2024, 11, 18, 7)]),
    ("SELECT toMonth(toStartOfQuarter(max(ts))) AS q, toDayOfMonth(toStartOfYear(min(ts))) AS s, "
     "toDayOfMonth(date_add(day, 1, max(ts))) AS a, toTypeName(count()) AS t FROM cal",
     "10\t1\t19\tUInt64", [(10, 1, 19, "UInt64")]),
    ("SELECT log2(count(*)) AS n, round(exp(min(id)), 6) AS e, round(log(max(id)), 6) AS l "
     "FROM cal HAVING log2(count(*)) = 1",
     "1\t2.718282\t0.693147", [(1, 2.718282, 0.693147)]),
]


def seed(http, row):
    for sql in (
        "CREATE TABLE cal (id UInt16, ts DateTime64(9)) ENGINE = MergeTree ORDER BY id",
        f"INSERT INTO cal VALUES ({row[0]}, {row[1]})",
    ):
        status, text = curl(http, json.dumps({"query": sql}), "/api/v1/query", "application/json")
        assert status == 200, (sql, status, text)


with tempfile.TemporaryDirectory() as tmp:
    with server("serve", ["--data", str(Path(tmp, "node"))]) as node:
        exercise(node, SINGLE_NODE)
    with server("serve", ["--data", str(Path(tmp, "s0"))]) as s0, \
            server("serve", ["--data", str(Path(tmp, "s1"))]) as s1:
        for shard, row in zip((s0, s1), SHARD_ROWS):
            seed(shard[0], row)
        shards = ",".join(f"{i}=http://127.0.0.1:{ports[0]}" for i, ports in enumerate((s0, s1)))
        with server("coordinator", ["--shards", shards]) as coordinator:
            exercise(coordinator, COORDINATOR)
            status, text = curl(
                coordinator[0], "SELECT dateAdd(fortnight, 1, max(ts)) AS d FROM cal")
            assert status == 400, (status, text)
print("TRA123_CLICKHOUSE_FUNCTIONS_OK")
