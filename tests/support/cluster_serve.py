"""Launch disposable loopback TrajectDB nodes for shipped-binary tests.

Imported by tests/support/otlp_parts.py (TRA-184), tests/support/otlp_cost.py and
tests/support/automatic_split.py (TRA-27).
Set TRAJECTDB_BIN to the binary under test (default: target/debug/trajectdb).
"""
from contextlib import contextmanager
import http.client
import json
import os
from pathlib import Path
import socket
import subprocess
import time

HOST = "127.0.0.1"
BIN = Path(os.environ.get("TRAJECTDB_BIN", "target/debug/trajectdb")).resolve()
# The first bare key in --api-keys-file maps to the admin role.
KEY = "local-cluster-fixture"


def port():
    with socket.socket() as sock:
        sock.bind((HOST, 0))
        return sock.getsockname()[1]


def request(addr, path, body=None):
    conn = http.client.HTTPConnection(HOST, addr, timeout=15)
    try:
        conn.request("POST" if body is not None else "GET", path, json.dumps(body) if body is not None else None,
                     {"Authorization": f"Bearer {KEY}", "Content-Type": "application/json"})
        resp = conn.getresponse()
        return resp.status, json.loads(resp.read())
    finally:
        conn.close()


def api(addr, path, body=None):
    status, result = request(addr, path, body)
    assert 200 <= status < 300, (addr, path, status, str(result)[:300])
    return result


def query(addr, sql):
    return api(addr, "/api/v1/query", {"query": sql})["rows"]


def count(addr):
    return query(addr, "SELECT count() AS n FROM spans")[0]["n"]


def wait_for(check, seconds=40):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if value := check():
            return value
        time.sleep(.05)
    raise AssertionError(f"condition was not met in {seconds}s")


@contextmanager
def node(root, addr, role="serve", flags=()):
    root.mkdir(exist_ok=True)
    keys = root / "fixture.txt"
    keys.write_text(KEY + "\n")
    keys.chmod(0o600)
    data = ["--data", root / "db"] if role == "serve" else []
    args = [BIN, role, "--bind", f"{HOST}:{addr}", "--workers", "6", "--api-keys-file", keys, *data, *flags]
    # Only the flags above configure the node; never inherit a caller's TRAJECTDB_* settings.
    env = {k: v for k, v in os.environ.items() if not k.startswith("TRAJECTDB_")}
    with (root / "node.log").open("ab") as log:
        proc = subprocess.Popen(args, env=env, stdout=log, stderr=log)
        try:
            def ready():
                if proc.poll() is not None:
                    raise RuntimeError((root / "node.log").read_text()[-1200:])
                try:
                    return request(addr, "/health")[0] == 200
                except OSError:
                    return False
            wait_for(ready, 90)
            yield proc
        except Exception:
            print((root / "node.log").read_text()[-1200:])
            raise
        finally:
            proc.kill()
            proc.wait()
