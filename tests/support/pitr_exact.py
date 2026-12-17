"""RESTORE PITR through the shipped HTTP server (TRA-60).

All inputs and outputs live inside a single temporary directory.
Verifies:
1. Without --copy-allowed-dir, a sibling target outside <data_dir>/backups is rejected
   and nothing is created.
2. With a copy root, PITR on either side of a span DELETE restores exactly the rows at
   that LSN and reports the custom MergeTree exclusion.
3. A nonempty destination and a target beyond the WAL fail without writing.
"""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import time

BIN = Path(sys.argv[1]).resolve()
ENV = {
    k: v
    for k, v in os.environ.items()
    if k in ("PATH", "LD_LIBRARY_PATH", "DYLD_LIBRARY_PATH", "DYLD_FALLBACK_LIBRARY_PATH")
}


def address():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return "127.0.0.1:" + str(sock.getsockname()[1])


def curl(url):
    return subprocess.run(
        ["curl", "--disable", "--noproxy", "*", "-fsS", "--max-time", "10", url],
        env=ENV,
        text=True,
        capture_output=True,
        check=True,
    ).stdout


def post(url, token, payload):
    proc = subprocess.run(
        [
            "curl",
            "--disable",
            "--noproxy",
            "*",
            "-sS",
            "--max-time",
            "60",
            "-w",
            "\n%{http_code}",
            "-X",
            "POST",
            "-H",
            "@-",
            "-H",
            "Content-Type: application/json",
            "--data",
            json.dumps(payload),
            url,
        ],
        env=ENV,
        text=True,
        input="Authorization: Bearer " + token + "\n",
        capture_output=True,
        check=True,
    )
    body, _, code = proc.stdout.rpartition("\n")
    return int(code.strip()), body


@contextmanager
def server(data, keys, copy_root=None):
    api, health = address(), address()
    args = [
        BIN,
        "serve",
        "--bind",
        api,
        "--health-bind",
        health,
        "--data",
        data,
        "--api-keys-file",
        keys,
        "--workers",
        "2",
        "--drain-secs",
        "0",
    ]
    if copy_root:
        args.extend(["--copy-allowed-dir", copy_root])
    proc = subprocess.Popen(args, env=ENV, cwd=data.parent, stdout=subprocess.DEVNULL)
    try:
        until = time.monotonic() + 20
        while time.monotonic() < until:
            assert proc.poll() is None, "serve exited before readiness"
            try:
                if json.loads(curl("http://" + health + "/readyz"))["status"] == "ready":
                    break
            except subprocess.CalledProcessError:
                pass
            time.sleep(0.05)
        else:
            raise AssertionError("serve readiness timeout")
        yield "http://" + api, "http://" + health
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


def query(api, token, sql):
    code, body = post(api + "/api/v1/query", token, {"query": sql})
    assert code == 200, (sql, code, body[:300])
    return json.loads(body)


def refused(api, token, sql, message):
    code, body = post(api + "/api/v1/query", token, {"query": sql})
    assert code >= 400 and message in body, (sql, code, body[:300])


def last_lsn(health):
    metrics = curl(health + "/metrics")
    return int(re.search(r"^trajectdb_wal_last_lsn (\d+)$", metrics, re.M)[1])


def names(api, token):
    rows = query(api, token, "SELECT name FROM spans ORDER BY name")["rows"]
    return [row["name"] if isinstance(row, dict) else row[0] for row in rows]


def exercise(root):
    keys = root / "keys"
    token = secrets.token_hex(32)
    keys.write_text("admin:" + token + "\n")

    # 1. The default copy root is <data_dir>/backups, so a sibling target is refused.
    source, target = root / "unconfigured-source", root / "unconfigured"
    with server(source, keys) as (api, _):
        code, body = post(
            api + "/api/v1/query",
            token,
            {"query": f"RESTORE PITR '{source}' TO '{target}' LSN 1"},
        )
        assert code >= 400 and "outside allowed" in body, (code, body[:300])
    assert not target.exists(), target

    # 2. With a copy root, recover on both sides of a span DELETE.
    data = root / "source"
    previous, following = root / "before", root / "after"
    with server(data, keys, copy_root=root) as (api, health):
        rows = [
            {"name": name, "user_id": user, "trace_id": f"{i:032x}", "span_id": f"{i:016x}"}
            for i, (name, user) in enumerate([("kept", "one"), ("removed", "two")], 1)
        ]
        code, body = post(api + "/api/v1/spans/batch", token, {"spans": rows})
        assert 200 <= code < 300, (code, body[:300])
        query(api, token, "FLUSH")
        before = last_lsn(health)
        query(api, token, "DELETE FROM spans WHERE name = 'removed'")
        after = last_lsn(health)
        assert after > before, (before, after)
        for dest, lsn in [(previous, before), (following, after)]:
            result = query(api, token, f"RESTORE PITR '{data}' TO '{dest}' LSN {lsn}")
            assert "MergeTree" in json.dumps(result), result

        # 3. Unsafe targets fail before anything is written.
        refused(
            api,
            token,
            f"RESTORE PITR '{data}' TO '{previous}' LSN {after}",
            "new or empty directory",
        )
        future = root / "future"
        refused(
            api,
            token,
            f"RESTORE PITR '{data}' TO '{future}' LSN {after + 100}",
            "exceeds available WAL",
        )
        assert not future.exists(), future

    for dest, expected in [(previous, ["kept", "removed"]), (following, ["kept"])]:
        with server(dest, keys) as (api, _):
            assert names(api, token) == expected, (dest, expected)
    print("PASS default copy root, DELETE boundary, nonempty and future PITR targets")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="tra60-") as tmp:
        exercise(Path(tmp).resolve())
