"""Run with python3 tests/mv_http_clients.py path/to/trajectdb."""
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time


def serve(binary, data, workers=2):
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        host = f"127.0.0.1:{s.getsockname()[1]}"
    child = subprocess.Popen(
        [binary, "serve", "--data", str(data), "--bind", host, "--workers", str(workers),
         "--scrub-interval-secs", "0"],
        env={"PATH": "/usr/bin:/bin"}, stdout=subprocess.DEVNULL,
    )
    url = f"http://{host}/"
    for _ in range(1200):
        if child.poll() is not None:
            raise RuntimeError(f"serve exited with {child.returncode}")
        if subprocess.run(["curl", "-qfs", "--noproxy", "*", url+"healthz"],
                          stdout=subprocess.DEVNULL).returncode == 0:
            return child, url
        time.sleep(.05)
    child.kill()
    child.wait()
    raise TimeoutError("serve failed to start")


def post(url, sql):
    response = subprocess.run(
        ["curl", "-qsS", "--noproxy", "*", "--fail-with-body", "--max-time", "30",
         "--data-binary", "@-", url],
        text=True, input=sql, capture_output=True,
    )
    if response.returncode:
        raise RuntimeError(f"{sql[:100]} -> {response.stdout[:500]} {response.stderr}")
    return response.stdout.strip()


def run(binary):
    with tempfile.TemporaryDirectory(prefix="mv_http_") as tmp:
        path = Path(tmp)
        child, url = serve(binary, path)
        try:
            for stmt in [
                "CREATE TABLE events (ts DateTime, kind String) ENGINE=MergeTree ORDER BY ts",
                "CREATE TABLE unrelated (id Int64) ENGINE=MergeTree ORDER BY id",
                "CREATE MATERIALIZED VIEW ev_hourly TO ev_hourly_t AS SELECT "
                "toStartOfHour(ts) AS h, kind, countState() AS c FROM events GROUP BY h, kind",
            ]:
                post(url, stmt)
            post(url, "INSERT INTO events FORMAT JSONEachRow\n" +
                 "".join(json.dumps(dict(ts="2026-12-12 "+ts, kind="click")) + "\n"
                         for ts in ["10:05:00", "11:20:00"]))
            query = "SELECT h, countMerge(c) AS n FROM ev_hourly_t GROUP BY h ORDER BY h FORMAT TabSeparated"
            hourly = post(url, query)
            print("hourly from JSONEachRow", repr(hourly))
            # For a plain MergeTree the columnar route publishes a segment at
            # 10,000 rows while the regular route keeps this batch in memory.
            segment_dir = path / "custom_tables"
            before = set(segment_dir.rglob("*.ctseg"))
            post(url, "INSERT INTO unrelated FORMAT JSONEachRow\n" +
                 "".join(f'{{"id":{i}}}\n' for i in range(10000)))
            written = set(segment_dir.rglob("*.ctseg")) - before
            print("new direct segments", [p.name for p in written])
            count = "SELECT count() AS n FROM unrelated FORMAT TabSeparated"
            assert post(url, count) == "10000"
            child.kill()
            child.wait()
            child, url = serve(binary, path)
            assert post(url, count) == "10000"
            assert post(url, query) == hourly
            print("same after kill and reopen")
            assert hourly in {
                "1797069600000000000\t1\n1797073200000000000\t1",
                "2026-12-12 10:00:00\t1\n2026-12-12 11:00:00\t1",
                "2026-12-12 10:00:00.000000000\t1\n2026-12-12 11:00:00.000000000\t1",
            }, hourly
            assert written, "unrelated JSONEachRow did not use direct columnar route"
        finally:
            child.kill()
            child.wait()


if __name__ == "__main__":
    run(sys.argv[1])
