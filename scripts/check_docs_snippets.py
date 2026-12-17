#!/usr/bin/env python3
"""Run the first-run documentation, in source order, against a local binary."""
import argparse
import os
from pathlib import Path
import re
import signal
import socket
import subprocess
import tempfile

PAGES = (
    "README.md",
    "docs/getting-started/installation.md",
    "docs/getting-started/quickstart.md",
    "docs/getting-started/authentication.md",
)

# Statements that an illustrative block may show only if a test block on the same page runs
# the same statement, so a showcase can never drift to grammar the parser rejects.
CHECKED_STATEMENTS = ("CREATE ROLLUP VIEW", "SET GEO RESIDENCY POLICY")


def normalize(sql):
    return " ".join(sql.split()).rstrip(";").strip()


def checked(statements):
    return [s for s in statements if normalize(s).upper().startswith(CHECKED_STATEMENTS)]


def executed_statements(block):
    """SQL passed to `trajectdb query` in a shell test, one per quoted argument."""
    joined = re.sub(r"\\\n\s*", " ", block)
    return [normalize(sql) for sql in re.findall(r'trajectdb query\b[^"\n]*"([^"]*)"', joined)]


def check_illustrative(page, shown, executed):
    for start, sql in shown:
        if normalize(sql) not in executed:
            raise ValueError(
                f"{page}:{start}: illustrative statement is not run by any test block on this "
                f"page: {normalize(sql)}"
            )


def commands(page):
    lines = page.read_text(encoding="utf-8").splitlines()
    scripts = []
    shown = []
    executed = set()
    cursor = 0
    while cursor < len(lines):
        match = re.fullmatch(r"(`{3,}|~{3,})(.*)", lines[cursor].strip())
        cursor += 1
        if not match:
            continue
        start = cursor
        fence, language = match.groups()
        marker = lines[start - 2].strip() if start >= 2 else ""
        while cursor < len(lines) and lines[cursor].strip() != fence:
            cursor += 1
        if cursor == len(lines):
            raise ValueError(f"{page}:{start}: missing closing fence")
        block = "\n".join(lines[start:cursor])
        cursor += 1
        if marker == "<!-- illustrative -->":
            if language.strip() == "sql":
                # Drop SQL line comments, then split statements at semicolons.
                code = re.sub(r"(?m)--.*$", "", block)
                shown.extend((start, sql) for sql in checked(code.split(";")))
            continue
        if marker != "<!-- test -->":
            raise ValueError(f"{page}:{start}: expected <!-- test --> or <!-- illustrative -->")
        if language.strip() not in {"sh", "bash", "shell"} or not block.strip():
            raise ValueError(f"{page}:{start}: expected a nonempty shell test")
        scripts.append(f"# {page}:{start}\n{block}\n")
        executed.update(executed_statements(block))
    if not scripts:
        raise ValueError(f"{page}: no executable examples")
    check_illustrative(page, shown, executed)
    return scripts


def run(page, binary):
    blocks = commands(page)
    # Fail before a pasted command can contact an unrelated local service.
    ports = {int(p) for block in blocks for p in re.findall(r"127\.0\.0\.1:(\d+)", block)}
    for port in sorted(ports):
        with socket.socket() as listener:
            listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", port))
    with tempfile.TemporaryDirectory(prefix="trajectdb-docs-") as directory:
        root = Path(directory)
        bindir = root / "target/debug"
        bindir.mkdir(parents=True)
        (bindir / "trajectdb").symlink_to(binary)
        script = root / "example.sh"
        script.write_text("set -euo pipefail\n" + "\n".join(blocks))
        env = {"PATH": f"{bindir}:{os.environ['PATH']}", "HOME": directory,
               "TMPDIR": directory, "LC_ALL": "C"}
        print(f"{page}: running {len(blocks)} examples", flush=True)
        process = subprocess.Popen(
            ["bash", str(script)], cwd=root, env=env, start_new_session=True,
            stdin=subprocess.DEVNULL,
        )
        try:
            if process.wait(timeout=90):
                raise SystemExit(f"{page}: examples exited {process.returncode}")
        finally:
            # A failed assertion or timeout must not leave a listener behind.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def run_separate_dir_backup_and_restore_check(binary):
    """Verify online `backup --url` -> `verify-backup` -> `restore` from separate server/CLI directories."""
    import json
    import secrets
    import time
    import urllib.request

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    url = f"http://127.0.0.1:{port}"
    admin_key = secrets.token_hex(32)
    with tempfile.TemporaryDirectory(prefix="trajectdb-backup-drill-") as directory:
        root = Path(directory)
        srv_dir = root / "srv"
        cli_dir = root / "cli"
        restored_dir = root / "restored"
        srv_dir.mkdir()
        cli_dir.mkdir()
        env = {
            "PATH": os.environ["PATH"],
            "HOME": directory,
            "TMPDIR": directory,
            "LC_ALL": "C",
            "TRAJECTDB_API_KEYS": f"admin:{admin_key}",
            "TRAJECTDB_API_KEY": admin_key,
            "NO_PROXY": "*",
        }
        server = subprocess.Popen(
            [str(binary), "serve", "--data", str(srv_dir / "data"), "--bind", f"127.0.0.1:{port}", "--workers", "2", "--drain-secs", "1"],
            cwd=srv_dir,
            env=env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        try:
            for _ in range(150):
                if server.poll() is not None:
                    raise RuntimeError("serve exited early during backup drill")
                try:
                    with urllib.request.urlopen(f"{url}/healthz", timeout=1) as resp:
                        health = json.loads(resp.read().decode("utf-8"))
                        assert health.get("status") == "ok" and health.get("engine") == "trajectdb", health
                        break
                except Exception:
                    time.sleep(0.1)
            else:
                raise TimeoutError("server did not become healthy for backup drill")

            req = urllib.request.Request(
                f"{url}/api/v1/spans",
                data=json.dumps({
                    "trace_id": "11111111111111111111111111111111",
                    "span_id": "2222222222222222",
                    "name": "backup_drill_span",
                    "kind": "LLM",
                }).encode("utf-8"),
                headers={
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {admin_key}",
                },
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                assert resp.status == 201, resp.status

            out_proc = subprocess.run(
                [str(binary), "backup", "--url", url, "--out", "snap-ci-drill"],
                cwd=cli_dir,
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            bdir_line = next(
                (line.split("=", 1)[1].strip() for line in out_proc.stdout.splitlines() if line.startswith("backup_dir=")),
                "",
            )
            expected_dir = str((srv_dir / "data/backups/snap-ci-drill").resolve())
            assert bdir_line and Path(bdir_line).resolve() == Path(expected_dir), (bdir_line, expected_dir, out_proc.stdout)
            subprocess.run(
                [str(binary), "verify-backup", "--backup", bdir_line],
                cwd=cli_dir,
                env=env,
                check=True,
                timeout=30,
            )
            subprocess.run(
                [str(binary), "restore", "--backup", bdir_line, "--data-dir", str(restored_dir)],
                cwd=cli_dir,
                env=env,
                check=True,
                timeout=30,
            )
            stats_out = subprocess.run(
                [str(binary), "stats", "--data", str(restored_dir)],
                cwd=cli_dir,
                env=env,
                capture_output=True,
                text=True,
                check=True,
                timeout=30,
            )
            assert "total_spans" in stats_out.stdout and ("1" in stats_out.stdout or "backup_drill_span" in stats_out.stdout), stats_out.stdout
            print("PASS: separate-dir online backup -> verify-backup -> restore drill", flush=True)
        finally:
            server.terminate()
            try:
                server.wait(timeout=10)
            except subprocess.TimeoutExpired:
                server.kill()
                server.wait()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("pages", nargs="*", type=Path)
    args = parser.parse_args()
    binary = args.binary.resolve(strict=True)
    for page in args.pages or map(Path, PAGES):
        run(page, binary)
    if not args.pages:
        run_separate_dir_backup_and_restore_check(binary)
