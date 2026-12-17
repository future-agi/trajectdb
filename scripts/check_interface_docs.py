"""Check generated HTTP and MCP docs and execute the marked local examples.

Run at repo root with a built trajectdb binary, free loopback ports 4318,
4317, 5432 and 9000, curl, Python 3.10+, Node 22.6+ and Go 1.22+.
The `test pg` examples run whenever psql is on PATH; --pg fails if psql is
missing and --no-pg skips them. --pg-only requires psql and runs only the
`test pg` examples, so it needs neither Node nor Go. Use --write to regenerate
the tables. No SDK package installs required.
"""
import argparse
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from urllib.request import ProxyHandler, Request, build_opener

from generate_interface_docs import ROOT, generate

HTTP = "http://127.0.0.1:4318"
PAGES = ["interfaces/http-rest-api.md", "interfaces/clickhouse-native-tcp.md",
         "interfaces/pgwire-and-flight-sql.md", "getting-started/sdks-and-ingestion.md",
         "getting-started/connect.md", "reference/mcp.md"]


def request(path, payload=None, key=None):
    headers = {"Content-Type": "application/json"}
    if key:
        headers["Authorization"] = "Bearer " + key
    body = json.dumps(payload).encode() if payload is not None else None
    req = Request(HTTP + path, body, headers)
    with build_opener(ProxyHandler({})).open(req, timeout=5) as resp:
        return json.load(resp)


def wait_ready(server):
    for _ in range(100):
        if server.poll() is not None:
            raise RuntimeError("serve exited before becoming ready")
        try:
            if request("/readyz")["status"] == "ready":
                return
        except OSError:
            time.sleep(.1)
    raise TimeoutError("serve did not become ready")


def examples(work, env, pg, pg_only=False):
    (work / "sdk").symlink_to(ROOT / "sdk", target_is_directory=True)
    # The Node and Go examples are source files. Give them the documented
    # filenames and resolve both SDKs from this checkout, offline.
    commands = {
        "bash": ["bash", "-euo", "pipefail"],
        "python": [sys.executable, "-B", "-"],
        "typescript": ["node", "--experimental-strip-types", "client.mts"],
        "go": ["go", "run", "client.go"],
    }
    count = 0
    for name in PAGES:
        page = (ROOT / "docs" / name).read_text()
        blocks = re.findall(r"<!-- test( pg)? -->\n```(\w+)\n(.*?)^```", page, re.M | re.S)
        if not blocks:
            raise AssertionError(f"{name} contains no runnable examples")
        for index, (needs_pg, lang, code) in enumerate(blocks, 1):
            if needs_pg and not pg:
                print(f"skip {name} example {index} (psql not on PATH or --no-pg)")
                continue
            if pg_only and not needs_pg:
                continue
            print(f"run {name} example {index} ({lang})", flush=True)
            if lang in ("typescript", "go"):
                (work / commands[lang][-1]).write_text(code)
            result = subprocess.run(commands[lang], input=code, text=True, env=env,
                                    cwd=work, stdout=subprocess.PIPE, timeout=90, check=True)
            if '"isError":true' in result.stdout or '"error":' in result.stdout:
                raise AssertionError(result.stdout[:500])
            count += 1
    if pg_only:
        # The checks below need spans and tables written by the other examples.
        if not count:
            raise AssertionError("--pg-only found no `test pg` examples")
        print(f"PASS {count} psql examples")
        return
    # Verify server-side effects independently of 2xx codes and SDK exit status.
    query = {"query": "SELECT name FROM spans"}
    result = request("/api/v1/query", query, env["TRAJECTDB_API_KEY"])
    names = {row["name"] for row in result["rows"]}
    expected = {"tool_sql_lookup", "review_pr_diff", "call_search_tool", "voice_turn_1"}
    if expected - names:
        raise AssertionError(f"missing example spans: {expected - names}")
    fields = {"columns", "rows", "row_count", "elapsed_ms", "segments_scanned", "segments_pruned"}
    if not fields <= result.keys() or result["row_count"] != len(result["rows"]):
        raise AssertionError("query envelope disagrees with documentation")
    sql = {"query": "SELECT event_id, tokens FROM billing_events ORDER BY event_id"}
    rows = request("/api/v1/query", sql, env["TRAJECTDB_API_KEY"])["rows"]
    if rows != [{"event_id": 1, "tokens": 400}, {"event_id": 2, "tokens": 100}]:
        raise AssertionError(f"JSONEachRow upload mismatch: {rows}")
    parquet = (work / "training_batch.parquet").read_bytes()
    if not (parquet.startswith(b"PAR1") and parquet.endswith(b"PAR1")):
        raise AssertionError("invalid Parquet export")
    if (work / "spans.arrow").stat().st_size == 0:
        raise AssertionError("empty Arrow IPC export")
    print(f"PASS {count} examples, query fields and {len(expected)} distinct SDK/OTLP span names")
    print("PASS two JSONEachRow records, Parquet markers and nonempty Arrow IPC")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", default="target/debug/trajectdb", type=Path)
    parser.add_argument("--write", action="store_true", help="only regenerate reference tables")
    # CI calls this script without --pg, so the psql examples must not depend on that flag.
    pg = parser.add_mutually_exclusive_group()
    pg.add_argument("--pg", action="store_true",
                    help="require psql and run the psql examples (the default when psql is on PATH)")
    pg.add_argument("--no-pg", action="store_true", help="skip the psql examples")
    pg.add_argument("--pg-only", action="store_true",
                    help="require psql and run only the psql examples (no Node.js or Go needed)")
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    # Do not address a pre-existing developer service.
    for port in (4318, 4317, 5432, 9000):
        with socket.socket() as check:
            check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            check.bind(("127.0.0.1", port))
    with tempfile.TemporaryDirectory(prefix="trajectdb-docs-") as tmp:
        work = Path(tmp)
        (work / "scratch").mkdir()
        writer, admin = secrets.token_hex(24), secrets.token_hex(24)
        base = {"PATH": os.environ["PATH"], "HOME": tmp, "TMPDIR": str(work / "scratch")}
        cmd = [str(binary), "serve", "--data", str(work / "db"), "--bind", "127.0.0.1:4318",
               "--pg-bind", "127.0.0.1:5432", "--grpc-bind", "127.0.0.1:4317",
               "--clickhouse-tcp-port", "9000", "--workers", "2", "--drain-secs", "1"]
        server = subprocess.Popen(cmd, cwd=work, env={**base, "TRAJECTDB_API_KEYS": f"ingestor:{writer},admin:{admin}"})
        try:
            wait_ready(server)
            rpc = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}
            generate(request("/mcp", rpc, writer)["result"]["tools"], args.write)
            if not args.write:
                have_psql = shutil.which("psql") is not None
                if (args.pg or args.pg_only) and not have_psql:
                    raise RuntimeError("--pg and --pg-only require psql")
                examples(work, {**base, "TRAJECTDB_BIN": str(binary), "TRAJECTDB_API_KEY": writer,
                                "TRAJECTDB_ADMIN_KEY": admin, "PYTHONPATH": str(ROOT / "sdk/python"),
                                "GOPROXY": "off", "GOTOOLCHAIN": "local"},
                         have_psql and not args.no_pg, args.pg_only)
        finally:
            if server.poll() is None:
                server.terminate()
                try:
                    server.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    server.kill()
                    server.wait()
                    raise


if __name__ == "__main__":
    main()
