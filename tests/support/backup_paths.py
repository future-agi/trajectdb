"""End-to-end CLI and server-side path sandbox coverage.

All inputs and outputs live inside a single temporary directory.
Verifies:
1. Default sandbox confinement (no --copy-allowed-dir / TRAJECTDB_COPY_ALLOWED_DIR):
   BACKUP TO, ARCHIVE TO TAPE, RESTORE FROM TAPE, RESTORE PITR, POST /api/v1/admin/backup,
   and local POST /api/v1/iceberg/export all reject paths outside the default sandbox
   (<data_dir>/backups or <data_dir>/exports) without creating outside files.
2. Configured sandbox via --copy-allowed-dir and TRAJECTDB_COPY_ALLOWED_DIR (flag wins over env),
   including explicit paths inside the configured root and rejection of paths outside it.
3. Process-scoped root across restarts, online backup + verify-backup + restore + PITR recovery.
4. CLI help output documents --copy-allowed-dir, TRAJECTDB_COPY_ALLOWED_DIR, and --api-key-file.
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


def cli(*args):
    result = subprocess.run([BIN, *args], env=ENV, text=True, capture_output=True, timeout=30)
    assert result.returncode == 0, (args[0], result.stdout, result.stderr)
    return result.stdout


def address():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return "127.0.0.1:" + str(sock.getsockname()[1])


def curl(url, *args, headers=""):
    return subprocess.run(
        ["curl", "--disable", "--noproxy", "*", "-fsS", "--max-time", "10", url, *args],
        env=ENV,
        text=True,
        input=headers,
        capture_output=True,
        check=True,
    ).stdout


def curl_raw(url, method, token, payload):
    proc = subprocess.run(
        [
            "curl",
            "--disable",
            "--noproxy",
            "*",
            "-sS",
            "--max-time",
            "10",
            "-w",
            "\n%{http_code}",
            "-X",
            method,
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
def server(data, keys, flag=None, env_root=None):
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
    env = dict(ENV)
    if flag:
        args.extend(["--copy-allowed-dir", flag])
    if env_root:
        env["TRAJECTDB_COPY_ALLOWED_DIR"] = str(env_root)
    proc = subprocess.Popen(args, env=env, cwd=data.parent, stdout=subprocess.DEVNULL)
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
        yield ["--url", "http://" + api, "--api-key-file", keys], "http://" + api, "http://" + health
    finally:
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
                raise


def snapshot(client, root, name):
    report = cli("backup", *client, "--out", name)
    expected = root / name
    assert str(expected) in report, report
    assert (expected / "BACKUP_MANIFEST.json").is_file(), expected
    cli("verify-backup", "--backup", expected)
    return expected


def assert_sandbox_rejected(code, body, label):
    assert code in (400, 403), (label, code, body)
    lower = body.lower()
    assert (
        "outside allowed" in lower
        or "must exist inside allowed" in lower
        or "allowed export directory" in lower
    ), (label, code, body)


def exercise(root):
    data, keys = root / "data", root / "keys"
    token = secrets.token_hex(32)
    keys.write_text("admin:" + token + "\n")
    primary = root / "primary"
    secondary = root / "secondary"
    outside = root / "outside"
    outside.mkdir(parents=True, exist_ok=True)

    # 1. Default sandbox (no --copy-allowed-dir, no env): reject all outside admin/export paths.
    with server(data, keys) as (client, api, _):
        body = json.dumps({"trace_id": "1" * 32, "span_id": "2" * 16, "name": "backup-path-row"})
        curl(
            api + "/api/v1/spans",
            "-H",
            "@-",
            "-H",
            "Content-Type: application/json",
            "--data",
            body,
            headers="Authorization: Bearer " + token + "\n",
        )

        out_backup = outside / "sql-backup"
        out_tape = outside / "sql-tape.ttape"
        out_http_backup = outside / "http-backup"
        out_iceberg = outside / "iceberg-out"
        out_pitr = outside / "pitr-target"

        for label, endpoint, payload in [
            ("BACKUP TO", "/api/v1/query", {"query": f"BACKUP TO '{out_backup}'"}),
            ("ARCHIVE TO TAPE", "/api/v1/query", {"query": f"ARCHIVE TO TAPE '{out_tape}'"}),
            ("RESTORE FROM TAPE", "/api/v1/query", {"query": "RESTORE FROM TAPE '/etc/hosts'"}),
            (
                "RESTORE PITR",
                "/api/v1/query",
                {"query": f"RESTORE PITR '{outside}' TO '{out_pitr}' LSN 1"},
            ),
            ("HTTP admin backup", "/api/v1/admin/backup", {"out": str(out_http_backup)}),
            (
                "HTTP iceberg export",
                "/api/v1/iceberg/export",
                {"path": str(out_iceberg), "table": "spans"},
            ),
        ]:
            code, resp = curl_raw(api + endpoint, "POST", token, payload)
            assert_sandbox_rejected(code, resp, label)

        for target in (out_backup, out_tape, out_http_backup, out_iceberg, out_pitr):
            assert not target.exists(), f"outside target must not be created: {target}"

        # Positive backup inside default <data_dir>/backups succeeds.
        snapshot(client, data / "backups", "by-default")

    # 2. Flag overrides env var, accepts explicit path inside flag root, rejects outside path.
    with server(data, keys, flag=primary, env_root=secondary) as (client, api, health):
        assert "backup-path-row" in cli("query", *client, "SELECT name FROM spans")
        metrics = curl(health + "/metrics")
        lsn = re.search(r"^trajectdb_wal_last_lsn (\d+)$", metrics, re.M)[1]
        assert int(lsn) > 0

        full = snapshot(client, primary, "by-flag")
        cli("query", *client, "BACKUP TO 'by-sql'")
        cli("verify-backup", "--backup", primary / "by-sql")

        explicit_inside = primary / "explicit-b1"
        code, resp = curl_raw(
            api + "/api/v1/query", "POST", token, {"query": f"BACKUP TO '{explicit_inside}'"}
        )
        assert code == 200, (code, resp)
        cli("verify-backup", "--backup", explicit_inside)

        outside_b2 = outside / "flag-escape-b2"
        code, resp = curl_raw(
            api + "/api/v1/query", "POST", token, {"query": f"BACKUP TO '{outside_b2}'"}
        )
        assert_sandbox_rejected(code, resp, "BACKUP TO outside flag root")
        assert not outside_b2.exists(), outside_b2

    # 3. Process-scoped root across restarts (env var and flag again + PITR).
    with server(data, keys, env_root=secondary) as (client, _, _):
        snapshot(client, secondary, "by-env")
    with server(data, keys, flag=primary) as (client, _, _):
        snapshot(client, primary, "after-restart")
        cli("query", *client, f"RESTORE PITR 'by-sql' TO 'replayed' LSN {lsn}")

    restored = primary / "restored"
    cli("restore", "--backup", full, "--data-dir", restored)
    for copy in (restored, primary / "replayed"):
        assert copy.is_dir(), copy
        with server(copy, keys) as (client, _, _):
            rows = cli("query", *client, "SELECT name FROM spans")
            assert rows.count("backup-path-row") == 1, rows

    assert "--copy-allowed-dir DIR" in cli("--help")
    assert "TRAJECTDB_COPY_ALLOWED_DIR" in cli("serve", "--help")
    assert "--api-key-file" in cli("backup", "--help")
    print("PASS default sandbox rejection, flag/env precedence, restart, SQL/HTTP backup, restore and PITR")


if __name__ == "__main__":
    with tempfile.TemporaryDirectory(prefix="backup-paths-") as tmp:
        exercise(Path(tmp).resolve())
