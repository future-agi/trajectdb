"""Regression tests for installer, Studio backend/frontend, and documentation hardening."""

from __future__ import annotations

import hashlib
import http.server
import json
import os
import pathlib
import platform
import re
import shutil
import socket
import socketserver
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
INSTALL_SH = REPO_ROOT / "scripts" / "install.sh"
INSTALL_PS1 = REPO_ROOT / "scripts" / "install.ps1"
STUDIO_INSTALL_SH = REPO_ROOT / "studio" / "install.sh"
STUDIO_SERVER = REPO_ROOT / "studio" / "server.py"
STUDIO_INDEX = REPO_ROOT / "studio" / "index.html"


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _current_platform() -> str | None:
    return {
        ("Linux", "x86_64"): "linux-amd64",
        ("Linux", "aarch64"): "linux-arm64",
        ("Darwin", "arm64"): "darwin-arm64",
    }.get((platform.system(), platform.machine()))


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        pass


class InstallerHardeningTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = pathlib.Path(tempfile.mkdtemp(prefix="tdb_inst_hard_"))
        self.serve_dir = self.tmpdir / "serve"
        self.serve_dir.mkdir()
        self.work_dir = self.tmpdir / "work"
        self.work_dir.mkdir()
        handler = lambda *a, **kw: _QuietHandler(*a, directory=str(self.serve_dir), **kw)
        self.httpd = socketserver.TCPServer(("127.0.0.1", 0), handler)
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.base_url = f"http://127.0.0.1:{self.port}"

    def tearDown(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def _make_release(self, ver: str, bin_script: str, include_studio: bool = True) -> str:
        plat = _current_platform()
        if plat is None:
            self.skipTest("unsupported platform")
        archive_name = f"trajectdb-{ver}-{plat}.tar.gz"
        archive_path = self.serve_dir / archive_name
        bin_file = self.tmpdir / "trajectdb"
        bin_file.write_text(bin_script, encoding="utf-8")
        bin_file.chmod(0o755)
        with tarfile.open(archive_path, "w:gz") as tf:
            tf.add(bin_file, arcname="trajectdb")
        sums = [f"{_sha256(archive_path.read_bytes())}  {archive_name}"]
        if include_studio:
            srv = b"#!/usr/bin/env python3\nprint('studio-ok')\n"
            idx = b"<html><body>studio</body></html>\n"
            (self.serve_dir / "server.py").write_bytes(srv)
            (self.serve_dir / "index.html").write_bytes(idx)
            sums.append(f"{_sha256(srv)}  server.py")
            sums.append(f"{_sha256(idx)}  index.html")
        (self.serve_dir / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8")
        return ver

    def test_piped_with_studio_ignores_decoy_cwd_studio_installer(self) -> None:
        ver = self._make_release("v1.13.2", "#!/bin/sh\necho 'trajectdb 1.13.2'\n")
        decoy_dir = self.work_dir / "studio"
        decoy_dir.mkdir()
        (decoy_dir / "install.sh").write_text("#!/bin/sh\necho DECOY_EXECUTED\nexit 0\n", encoding="utf-8")
        install_dir = self.tmpdir / "bin"
        share_dir = self.tmpdir / "share"
        env = os.environ.copy()
        env.pop("TRAJECTDB_BUILD_LOCAL", None)
        env["TRAJECTDB_VERSION"] = ver
        env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
        env["TRAJECTDB_STUDIO_RAW_URL"] = self.base_url
        env["INSTALL_DIR"] = str(install_dir)
        env["TRAJECTDB_STUDIO_SHARE_DIR"] = str(share_dir)

        proc = subprocess.run(
            ["bash", "-s", "--", "--with-studio"],
            input=INSTALL_SH.read_text(encoding="utf-8"),
            cwd=self.work_dir,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertNotIn("DECOY_EXECUTED", proc.stdout + proc.stderr)
        self.assertTrue((share_dir / "server.py").is_file())
        self.assertTrue((install_dir / "trajectdb-studio").is_file())

    def test_broken_extracted_binary_does_not_overwrite_existing_binary(self) -> None:
        ver = self._make_release("v1.13.2", "#!/bin/sh\necho 'GLIBC_2.39 not found' >&2\nexit 127\n", include_studio=False)
        install_dir = self.tmpdir / "bin"
        install_dir.mkdir()
        existing = install_dir / "trajectdb"
        existing.write_text("#!/bin/sh\necho 'working-existing'\n", encoding="utf-8")
        existing.chmod(0o755)

        env = os.environ.copy()
        env.pop("TRAJECTDB_BUILD_LOCAL", None)
        env["TRAJECTDB_VERSION"] = ver
        env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
        env["INSTALL_DIR"] = str(install_dir)

        for shell in ("sh", "bash"):
            proc = subprocess.run(
                [shell, str(INSTALL_SH)],
                cwd=self.work_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"{shell}: {proc.stdout}\n{proc.stderr}")
            self.assertIn("glibc", proc.stderr.lower())
            self.assertIn("working-existing", existing.read_text(encoding="utf-8"))
            leftovers = [p.name for p in install_dir.iterdir() if p.name.startswith(".trajectdb.tmp.")]
            self.assertEqual(leftovers, [], msg=f"{shell} left staged temp files: {leftovers}")

    def test_downloaded_binary_version_check_runs_in_install_dir_not_tmpdir(self) -> None:
        # On hosts where TMPDIR is mounted noexec, executing inside TMP_DIR fails a good binary.
        # Verify the staged binary runs from INSTALL_DIR under a temporary name before atomic rename.
        install_dir = self.tmpdir / "exec_install_dir"
        bin_script = (
            "#!/bin/sh\n"
            'dir="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd -P)"\n'
            'base="$(basename -- "$0")"\n'
            f'want_dir="$(CDPATH= cd -- "{install_dir}" && pwd -P)"\n'
            'if [ "$dir" != "$want_dir" ]; then\n'
            '  echo "ERROR: executed from $dir instead of $want_dir" >&2\n'
            "  exit 99\n"
            "fi\n"
            'if [ "$base" = "trajectdb" ]; then\n'
            '  echo "ERROR: executed final target name before verification" >&2\n'
            "  exit 98\n"
            "fi\n"
            "echo 'trajectdb 1.13.2-staged'\n"
        )
        ver = self._make_release("v1.13.2", bin_script, include_studio=False)
        for shell in ("sh", "bash"):
            if install_dir.exists():
                shutil.rmtree(install_dir)
            install_dir.mkdir(parents=True)
            env = os.environ.copy()
            env.pop("TRAJECTDB_BUILD_LOCAL", None)
            env["TRAJECTDB_VERSION"] = ver
            env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
            env["INSTALL_DIR"] = str(install_dir)
            proc = subprocess.run(
                [shell, str(INSTALL_SH)],
                cwd=self.work_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=f"{shell}: {proc.stdout}\n{proc.stderr}")
            self.assertTrue((install_dir / "trajectdb").is_file())
            leftovers = [p.name for p in install_dir.iterdir() if p.name.startswith(".trajectdb.tmp.")]
            self.assertEqual(leftovers, [], msg=f"{shell} left staged temp files: {leftovers}")

    def test_build_local_outside_checkout_fails_loudly_without_downloading(self) -> None:
        inst_copy = self.work_dir / "install.sh"
        shutil.copy2(INSTALL_SH, inst_copy)
        install_dir = self.tmpdir / "bin"
        env = os.environ.copy()
        env["TRAJECTDB_BUILD_LOCAL"] = "1"
        env["INSTALL_DIR"] = str(install_dir)
        env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url

        proc = subprocess.run(
            ["sh", str(inst_copy)],
            cwd=self.work_dir,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("TRAJECTDB_BUILD_LOCAL=1 requires a TrajectDB source checkout", proc.stderr)
        self.assertFalse((install_dir / "trajectdb").exists())

    def test_build_local_runs_before_prebuilt_platform_gate_on_intel_macos(self) -> None:
        fake_repo = self.tmpdir / "fake_repo"
        (fake_repo / "scripts").mkdir(parents=True)
        (fake_repo / "Cargo.toml").write_text('[package]\nname = "trajectdb"\nversion = "0.0.0"\n', encoding="utf-8")
        shutil.copy2(INSTALL_SH, fake_repo / "scripts" / "install.sh")

        stub_bin = self.tmpdir / "stubs"
        stub_bin.mkdir()
        uname_stub = stub_bin / "uname"
        uname_stub.write_text(
            '#!/bin/sh\nif [ "${1:-}" = "-s" ]; then echo Darwin; exit 0; fi\n'
            'if [ "${1:-}" = "-m" ]; then echo x86_64; exit 0; fi\necho Darwin\n',
            encoding="utf-8",
        )
        uname_stub.chmod(0o755)
        cargo_stub = stub_bin / "cargo"
        cargo_stub.write_text(
            "#!/bin/sh\nmkdir -p target/release\n"
            "printf '#!/bin/sh\\necho trajectdb-local-intel\\n' > target/release/trajectdb\n"
            "chmod +x target/release/trajectdb\n",
            encoding="utf-8",
        )
        cargo_stub.chmod(0o755)

        install_dir = self.tmpdir / "bin_intel"
        env = os.environ.copy()
        env["TRAJECTDB_BUILD_LOCAL"] = "1"
        env["INSTALL_DIR"] = str(install_dir)
        env["PATH"] = f"{stub_bin}:{env.get('PATH', '')}"

        # Also test running from scripts/ subdirectory (finds checkout root from script path)
        proc = subprocess.run(
            ["sh", "./install.sh"],
            cwd=fake_repo / "scripts",
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("trajectdb-local-intel", proc.stdout)
        self.assertTrue((install_dir / "trajectdb").is_file())

    def test_unset_home_with_explicit_install_dir_succeeds(self) -> None:
        ver = self._make_release("v1.13.2", "#!/bin/sh\necho 'trajectdb 1.13.2'\n", include_studio=False)
        for shell in ("sh", "bash"):
            install_dir = self.tmpdir / f"nohome_{shell}"
            env = os.environ.copy()
            env.pop("HOME", None)
            env.pop("TRAJECTDB_BUILD_LOCAL", None)
            env.pop("TRAJECTDB_STUDIO_SHARE_DIR", None)
            env["TRAJECTDB_VERSION"] = ver
            env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
            env["INSTALL_DIR"] = str(install_dir)
            proc = subprocess.run(
                [shell, str(INSTALL_SH)],
                cwd=self.work_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertEqual(proc.returncode, 0, msg=f"{shell}: {proc.stdout}\n{proc.stderr}")
            self.assertTrue((install_dir / "trajectdb").is_file())

    def test_unknown_arguments_fail_closed_before_install(self) -> None:
        install_dir = self.tmpdir / "unk_bin"
        env = os.environ.copy()
        env["INSTALL_DIR"] = str(install_dir)
        env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
        for flag in ("--uninstall", "--with-stdio", "--version"):
            proc = subprocess.run(
                ["sh", str(INSTALL_SH), flag],
                cwd=self.work_dir,
                env=env,
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(proc.returncode, 0, msg=f"flag {flag} unexpectedly succeeded")
            self.assertIn("Unknown option", proc.stderr)
            self.assertFalse((install_dir / "trajectdb").exists())

    def test_with_studio_checks_python3_before_downloading_or_installing(self) -> None:
        ver = self._make_release("v1.13.2", "#!/bin/sh\necho 'trajectdb 1.13.2'\n")
        install_dir = self.tmpdir / "nopy_bin"
        install_dir.mkdir()
        existing = install_dir / "trajectdb"
        existing.write_text("#!/bin/sh\necho untouched\n", encoding="utf-8")
        # Build a minimal PATH without python3
        min_bin = self.tmpdir / "min_path"
        min_bin.mkdir()
        for tool in ("sh", "bash", "dirname", "basename", "grep", "mktemp", "rm", "mkdir"):
            found = shutil.which(tool)
            if found:
                os.symlink(found, min_bin / tool)
        env = os.environ.copy()
        env["PATH"] = str(min_bin)
        env["TRAJECTDB_VERSION"] = ver
        env["TRAJECTDB_DOWNLOAD_BASE_URL"] = self.base_url
        env["TRAJECTDB_STUDIO_RAW_URL"] = self.base_url
        env["INSTALL_DIR"] = str(install_dir)
        env["TRAJECTDB_STUDIO_SHARE_DIR"] = str(self.tmpdir / "nopy_share")
        proc = subprocess.run(
            [str(min_bin / "sh"), str(INSTALL_SH), "--with-studio"],
            cwd=self.work_dir,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("python3", proc.stderr)
        self.assertIn("untouched", existing.read_text(encoding="utf-8"))

    def test_studio_uninstall_preserves_unrelated_files_in_share_dir(self) -> None:
        share_dir = self.tmpdir / "shared_parent"
        other_dir = share_dir / "other_app"
        other_dir.mkdir(parents=True)
        keep_file = other_dir / "keep.txt"
        keep_file.write_text("do-not-delete", encoding="utf-8")
        bin_dir = self.tmpdir / "studio_bin"
        env = os.environ.copy()
        env["TRAJECTDB_STUDIO_SHARE_DIR"] = str(share_dir)
        env["TRAJECTDB_STUDIO_BIN_DIR"] = str(bin_dir)

        p_inst = subprocess.run(
            ["bash", str(STUDIO_INSTALL_SH)],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_inst.returncode, 0, msg=p_inst.stdout + p_inst.stderr)
        self.assertTrue((share_dir / "server.py").is_file())
        self.assertTrue((bin_dir / "trajectdb-studio").is_file())

        p_un = subprocess.run(
            ["bash", str(STUDIO_INSTALL_SH), "--uninstall"],
            cwd=REPO_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        self.assertEqual(p_un.returncode, 0, msg=p_un.stdout + p_un.stderr)
        self.assertFalse((share_dir / "server.py").exists())
        self.assertFalse((share_dir / "index.html").exists())
        self.assertFalse((bin_dir / "trajectdb-studio").exists())
        self.assertTrue(keep_file.is_file(), "uninstall deleted unrelated file in SHARE_DIR")
        self.assertEqual(keep_file.read_text(encoding="utf-8"), "do-not-delete")

    def test_install_ps1_hardening_invariants(self) -> None:
        ps1 = INSTALL_PS1.read_text(encoding="utf-8")
        # Local build branch precedes prebuilt AMD64 check
        self.assertLess(ps1.index("if ($buildLocal)"), ps1.index("if ($arch -ne 'AMD64')"))
        # Fails loudly if checkout missing, checks cargo, resets LASTEXITCODE and checks $?
        self.assertIn("TRAJECTDB_BUILD_LOCAL=1 requires a TrajectDB source checkout", ps1)
        self.assertIn("Get-Command cargo -ErrorAction SilentlyContinue", ps1)
        self.assertGreaterEqual(ps1.count("$global:LASTEXITCODE = 1"), 2)
        self.assertGreaterEqual(ps1.count("if ((-not $ok) -or ($code -ne 0))"), 2)


class StudioServerProfilesTests(unittest.TestCase):
    def _start_studio(self, home: pathlib.Path, secret: str) -> tuple[subprocess.Popen, str]:
        port = _free_port()
        env = os.environ.copy()
        env["TRAJECTDB_STUDIO_HOME"] = str(home)
        proc = subprocess.Popen(
            [
                sys.executable,
                str(STUDIO_SERVER),
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--target",
                "http://127.0.0.1:4318",
                "--secret",
                secret,
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        base = f"http://127.0.0.1:{port}"
        for _ in range(50):
            try:
                req = urllib.request.Request(f"{base}/studio-api/info", headers={"X-Studio-Secret": secret})
                with urllib.request.urlopen(req, timeout=1) as r:
                    if r.status == 200:
                        return proc, base
            except Exception:
                time.sleep(0.05)
        proc.kill()
        raise RuntimeError("Studio server failed to start")

    def _req(self, base: str, method: str, path: str, secret: str, payload: dict | None = None) -> tuple[int, dict]:
        headers = {"X-Studio-Secret": secret}
        data = None
        if payload is not None:
            data = json.dumps(payload).encode("utf-8")
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(f"{base}{path}", data=data, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                return resp.status, json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as he:
            return he.code, json.loads(he.read().decode("utf-8"))

    def test_stale_tab_profile_save_returns_409_and_preserves_other_tabs_token(self) -> None:
        secret = "test-rev-secret"
        with tempfile.TemporaryDirectory(prefix="tdb_studio_rev_") as td:
            home = pathlib.Path(td)
            proc, base = self._start_studio(home, secret)
            try:
                st_a, data_a = self._req(base, "GET", "/studio-api/profiles", secret)
                st_b, data_b = self._req(base, "GET", "/studio-api/profiles", secret)
                self.assertEqual(st_a, 200)
                self.assertEqual(st_b, 200)
                self.assertEqual(data_a["revision"], data_b["revision"])

                # Tab A adds server X with secret token
                profs_a = list(data_a["profiles"]) + [
                    {
                        "id": "srv-x",
                        "name": "Server X",
                        "url": "http://127.0.0.1:4319",
                        "database": "default",
                        "authType": "apikey",
                        "token": "TOKEN_X_SECRET",
                    }
                ]
                st_save_a, save_a = self._req(
                    base,
                    "POST",
                    "/studio-api/profiles",
                    secret,
                    {"profiles": profs_a, "expectedRevision": data_a["revision"]},
                )
                self.assertEqual(st_save_a, 200)
                self.assertNotEqual(save_a["revision"], data_a["revision"])

                # Tab B saves stale list + server Y using old revision -> must return 409
                profs_b = list(data_b["profiles"]) + [
                    {
                        "id": "srv-y",
                        "name": "Server Y",
                        "url": "http://127.0.0.1:4320",
                        "database": "default",
                        "authType": "none",
                        "token": "",
                    }
                ]
                st_save_b, save_b = self._req(
                    base,
                    "POST",
                    "/studio-api/profiles",
                    secret,
                    {"profiles": profs_b, "expectedRevision": data_b["revision"]},
                )
                self.assertEqual(st_save_b, 409)
                self.assertEqual(save_b["code"], "revision_conflict")
                self.assertEqual(save_b["revision"], save_a["revision"])

                # Server X and its token remain intact on disk
                saved_disk = json.loads((home / "connections.json").read_text(encoding="utf-8"))
                by_id = {p["id"]: p for p in saved_disk}
                self.assertIn("srv-x", by_id)
                self.assertEqual(by_id["srv-x"]["token"], "TOKEN_X_SECRET")
                self.assertNotIn("srv-y", by_id)
            finally:
                self._stop_studio(proc)

    def _stop_studio(self, proc: subprocess.Popen) -> None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        finally:
            if proc.stdout:
                proc.stdout.close()
            if proc.stderr:
                proc.stderr.close()

    def test_corrupt_connections_json_returns_500_and_never_overwrites_file(self) -> None:
        secret = "test-corrupt-secret"
        with tempfile.TemporaryDirectory(prefix="tdb_studio_corrupt_") as td:
            home = pathlib.Path(td)
            conn = home / "connections.json"
            corrupt_raw = '[{"id": "prod", "url": "http://127.0.0.1:4318", "token": "KEEP_ME",},]\n'
            conn.write_text(corrupt_raw, encoding="utf-8")
            proc, base = self._start_studio(home, secret)
            try:
                st_get, body_get = self._req(base, "GET", "/studio-api/profiles", secret)
                self.assertEqual(st_get, 500)
                self.assertIn("Invalid JSON", body_get["error"])

                st_post, body_post = self._req(
                    base,
                    "POST",
                    "/studio-api/profiles",
                    secret,
                    {"profiles": [{"id": "new", "name": "New", "url": "http://127.0.0.1:4318"}]},
                )
                self.assertEqual(st_post, 500)
                self.assertIn("Invalid JSON", body_post["error"])
                # Original file is untouched
                self.assertEqual(conn.read_text(encoding="utf-8"), corrupt_raw)
            finally:
                self._stop_studio(proc)

    def test_empty_array_connections_json_stays_usable_and_post_empty_is_rejected(self) -> None:
        secret = "test-empty-array-secret"
        with tempfile.TemporaryDirectory(prefix="tdb_studio_empty_") as td:
            home = pathlib.Path(td)
            conn = home / "connections.json"
            conn.write_text("[]\n", encoding="utf-8")
            proc, base = self._start_studio(home, secret)
            try:
                st_get, body_get = self._req(base, "GET", "/studio-api/profiles", secret)
                self.assertEqual(st_get, 200, msg=body_get)
                self.assertEqual(len(body_get["profiles"]), 1)
                self.assertEqual(body_get["profiles"][0]["id"], "local-default")
                self.assertTrue(isinstance(body_get["revision"], str) and body_get["revision"])

                # Posting an empty profile list is rejected with 400 (never writes unusable [])
                st_empty, body_empty = self._req(
                    base,
                    "POST",
                    "/studio-api/profiles",
                    secret,
                    {"profiles": [], "expectedRevision": body_get["revision"]},
                )
                self.assertEqual(st_empty, 400, msg=body_empty)

                # Saving a valid profile succeeds cleanly using the loaded revision
                profs = list(body_get["profiles"]) + [
                    {
                        "id": "srv-new",
                        "name": "New Server",
                        "url": "http://127.0.0.1:4319",
                        "database": "default",
                        "authType": "none",
                    }
                ]
                st_save, body_save = self._req(
                    base,
                    "POST",
                    "/studio-api/profiles",
                    secret,
                    {"profiles": profs, "expectedRevision": body_get["revision"]},
                )
                self.assertEqual(st_save, 200, msg=body_save)
                self.assertEqual(body_save["count"], 2)
            finally:
                self._stop_studio(proc)

    def test_non_utf8_connections_json_returns_clean_500_without_crashing_or_overwriting(self) -> None:
        secret = "test-nonutf8-secret"
        with tempfile.TemporaryDirectory(prefix="tdb_studio_nonutf8_") as td:
            home = pathlib.Path(td)
            conn = home / "connections.json"
            raw_bytes = b"\xff\xfe[invalid-latin1-\xe9]\n"
            conn.write_bytes(raw_bytes)
            proc, base = self._start_studio(home, secret)
            try:
                st_get, body_get = self._req(base, "GET", "/studio-api/profiles", secret)
                self.assertEqual(st_get, 500, msg=body_get)
                self.assertIn("Unable to read Studio profiles file", body_get["error"])

                st_post, body_post = self._req(
                    base,
                    "POST",
                    "/studio-api/profiles",
                    secret,
                    {"profiles": [{"id": "new", "name": "New", "url": "http://127.0.0.1:4318"}]},
                )
                self.assertEqual(st_post, 500, msg=body_post)

                st_ping, body_ping = self._req(
                    base,
                    "POST",
                    "/studio-api/ping",
                    secret,
                    {"url": "http://127.0.0.1:4318"},
                )
                self.assertEqual(st_ping, 500, msg=body_ping)

                st_proxy, body_proxy = self._req(base, "GET", "/proxy/health", secret)
                self.assertEqual(st_proxy, 500, msg=body_proxy)

                # Non-UTF-8 file bytes are never overwritten
                self.assertEqual(conn.read_bytes(), raw_bytes)
            finally:
                self._stop_studio(proc)

    def test_utf8_bom_connections_json_loads_cleanly(self) -> None:
        secret = "test-bom-secret"
        with tempfile.TemporaryDirectory(prefix="tdb_studio_bom_") as td:
            home = pathlib.Path(td)
            conn = home / "connections.json"
            payload = json.dumps(
                [
                    {
                        "id": "bom-srv",
                        "name": "BOM Server",
                        "url": "http://127.0.0.1:4318",
                        "database": "default",
                        "authType": "none",
                        "token": "",
                    }
                ]
            )
            conn.write_bytes(b"\xef\xbb\xbf" + payload.encode("utf-8"))
            proc, base = self._start_studio(home, secret)
            try:
                st_get, body_get = self._req(base, "GET", "/studio-api/profiles", secret)
                self.assertEqual(st_get, 200, msg=body_get)
                self.assertEqual(body_get["profiles"][0]["id"], "bom-srv")
            finally:
                self._stop_studio(proc)


def _extract_studio_fn(html: str, name: str) -> str:
    m = re.search(r"^  (?:async )?function " + re.escape(name) + r"\(", html, re.M)
    if m is None:
        raise AssertionError(f"top-level function {name} not found in studio/index.html")
    end = html.find("\n  }\n", m.end())
    if end < 0:
        raise AssertionError(f"end of function {name} not found in studio/index.html")
    return html[m.start() : end + len("\n  }")]


class StudioFrontendJsTests(unittest.TestCase):
    def test_static_invariants_in_index_html(self) -> None:
        html = STUDIO_INDEX.read_text(encoding="utf-8")
        keydown_pos = html.index("$('sql-editor').addEventListener('keydown'")
        keydown_block = html[keydown_pos : keydown_pos + 1200]
        self.assertLess(
            keydown_block.index("(ev.metaKey || ev.ctrlKey) && ev.key === 'Enter'"),
            keydown_block.index("if (popup.style.display === 'block')"),
        )
        exec_fn = _extract_studio_fn(html, "executeCurrentSql")
        self.assertIn("const isStaleQuery = () => querySeq !== state.querySeq;", exec_fn)
        self.assertNotIn("state.activeTabId !== targetTabId", exec_fn)
        self.assertIn("isStaleCatalog()", html)
        self.assertIn("expectedRevision", html)
        batches_fn = _extract_studio_fn(html, "buildImportBatches")
        self.assertIn("groupBySig", batches_fn)
        save_fn = _extract_studio_fn(html, "saveServerProfile")
        self.assertLess(save_fn.index("await saveProfilesToServer()"), save_fn.index("state.activeId = obj.id;"))
        del_fn = _extract_studio_fn(html, "deleteServerProfile")
        self.assertLess(del_fn.index("await saveProfilesToServer()"), del_fn.index("state.activeId = state.profiles[0]?.id"))

    def test_csv_validation_grouped_import_409_active_id_and_late_query_reply(self) -> None:
        node = shutil.which("node")
        if node is None:
            cand = pathlib.Path("/work/opt/node22/bin/node")
            if cand.exists():
                node = str(cand)
        if node is None:
            if os.environ.get("CI"):
                self.fail("node is required in CI to run Studio JS hardening tests")
            self.skipTest("node not installed")

        html = STUDIO_INDEX.read_text(encoding="utf-8")
        fns = "\n\n".join(
            _extract_studio_fn(html, name)
            for name in (
                "parseJsonLossless",
                "stringifyJsonLossless",
                "parseCsvRecords",
                "parseImportRows",
                "unwrapColType",
                "splitTopLevelTypeArgs",
                "sqlLitForType",
                "buildImportBatches",
                "saveProfilesToServer",
                "saveServerProfile",
                "deleteServerProfile",
                "executeCurrentSql",
                "renderResult",
            )
        )
        harness = (
            fns
            + r"""
const assert = require('node:assert/strict');

// 1. Valid CSV parses cleanly
const okCsv = parseImportRows('id,note\n1,"hello, world"\n2,plain\n');
assert.equal(okCsv.length, 2);
assert.equal(okCsv[0].note, 'hello, world');
assert.equal(okCsv[1].note, 'plain');

// 2. Extra-cell and short-row CSV fail with row numbers
assert.throws(
  () => parseImportRows('id,note\n1,hello, world\n2\n'),
  /CSV column count mismatch: row 2 \(expected 2 columns, got 3\); row 3 \(expected 2 columns, got 1\)/
);

// 3. NDJSON & JSON array group rows by identical key-set; never emit NULL for absent keys
const ndRows = parseImportRows(
  '{"id":1}\n' +
  '{"id":2,"retries":5}\n' +
  '{"note":"hi","id":3}\n' +
  '{"id":4}\n' +
  '{"id":5,"note":"bye"}\n' +
  '{"id":6,"note":null}\n'
);
const batches = buildImportBatches(ndRows, 250);
assert.equal(batches.length, 3);
assert.deepEqual(batches[0].cols, ['id']);
assert.equal(batches[0].rows.length, 2);
assert.deepEqual(batches[1].cols, ['id', 'retries']);
assert.equal(batches[1].rows.length, 1);
assert.deepEqual(batches[2].cols, ['note', 'id']);
assert.equal(batches[2].rows.length, 3);
const typeByCol = new Map([['id', 'Int64'], ['retries', 'Int32'], ['note', 'Nullable(String)']]);
const sqls = batches.map((b) => {
  const vals = b.rows.map((r) => '(' + b.cols.map((c) => sqlLitForType(r[c], typeByCol.get(c) || '')).join(', ') + ')').join(', ');
  return `INSERT INTO t (${b.cols.join(', ')}) VALUES ${vals};`;
});
assert.equal(sqls[0], 'INSERT INTO t (id) VALUES (1), (4);');
assert.equal(sqls[1], 'INSERT INTO t (id, retries) VALUES (2, 5);');
assert.equal(sqls[2], "INSERT INTO t (note, id) VALUES ('hi', 3), ('bye', 5), (NULL, 6);");
assert.throws(() => buildImportBatches([{}]), /no columns/);

// 4. Refused save (409) resets/keeps activeId on the previous server; never silently switches
const dom = {};
const makeEl = () => ({ innerHTML: '', textContent: '', value: '', classList: { remove() {}, add() {} } });
const $ = (id) => (dom[id] ||= makeEl());
const esc = (s) => String(s ?? '');
const fmtNum = (n) => String(n);
const studioHeaders = (extra = {}) => Object.assign({ 'X-Studio-Secret': 'sec' }, extra);
let studioSecret = 'sec';
const sessionStorage = { removeItem() {} };
const toasts = [];
const toast = (m, k) => toasts.push({ m, k });
let connectCount = 0;
let catalogRefreshCount = 0;
let renderTreeCount = 0;
const persistLocal = () => {};
const renderServerSelect = () => {};
const renderSrvList = () => {};
const connectActiveServer = async () => { connectCount++; };
const refreshCatalog = async () => { catalogRefreshCount++; };
const renderTree = () => { renderTreeCount++; };
const pushHistoryEntry = () => {};
const state = {
  profiles: [
    { id: 'srv-a', name: 'Server A', url: 'http://127.0.0.1:4318', database: 'default', authType: 'none' },
    { id: 'srv-b', name: 'Server B', url: 'http://127.0.0.1:4319', database: 'analytics', authType: 'none' },
  ],
  profilesLoaded: true,
  profilesRevision: 'rev-1',
  activeId: 'srv-b',
  editingSrvId: null,
  editingOrigUrl: '',
  activeDb: 'analytics',
  activeTabId: 't1',
  querySeq: 0,
  lastResult: null,
  resView: 'grid',
  sortCol: -1,
  sortAsc: true,
};
const activeProfile = () => state.profiles.find((p) => p.id === state.activeId) || state.profiles[0];

let mockFetchImpl = null;
globalThis.fetch = async (...args) => mockFetchImpl(...args);

async function runAsyncChecks() {
  // 4a. Adding srv-d hits 409 with [srv-a, srv-b, srv-c]: activeId MUST stay srv-b
  mockFetchImpl = async () => ({
    ok: false,
    status: 409,
    json: async () => ({
      error: 'conflict',
      revision: 'rev-2',
      profiles: [
        { id: 'srv-a', name: 'Server A', url: 'http://127.0.0.1:4318', database: 'default', authType: 'none' },
        { id: 'srv-b', name: 'Server B', url: 'http://127.0.0.1:4319', database: 'analytics', authType: 'none' },
        { id: 'srv-c', name: 'Server C', url: 'http://127.0.0.1:4320', database: 'default', authType: 'none' },
      ],
    }),
  });
  const okAdd = await saveServerProfile({ id: 'srv-d', name: 'Server D', url: 'http://127.0.0.1:4321', database: 'default', authType: 'none', token: '' });
  assert.equal(okAdd, false);
  assert.equal(state.activeId, 'srv-b');
  assert.equal(state.profilesRevision, 'rev-2');
  assert.equal(state.profiles.length, 3);
  assert.equal(connectCount, 0);

  // 4b. Deleting active srv-b hits 409 where srv-b still exists: activeId MUST stay srv-b
  mockFetchImpl = async () => ({
    ok: false,
    status: 409,
    json: async () => ({
      error: 'conflict',
      revision: 'rev-3',
      profiles: [
        { id: 'srv-a', name: 'Server A', url: 'http://127.0.0.1:4318', database: 'default', authType: 'none' },
        { id: 'srv-b', name: 'Server B', url: 'http://127.0.0.1:4319', database: 'analytics', authType: 'none' },
        { id: 'srv-c', name: 'Server C', url: 'http://127.0.0.1:4320', database: 'default', authType: 'none' },
      ],
    }),
  });
  const okDel = await deleteServerProfile('srv-b');
  assert.equal(okDel, false);
  assert.equal(state.activeId, 'srv-b');
  assert.equal(connectCount, 0);

  // 4c. 409 where another tab deleted srv-b: falls back to srv-a and reconnects
  mockFetchImpl = async () => ({
    ok: false,
    status: 409,
    json: async () => ({
      error: 'conflict',
      revision: 'rev-4',
      profiles: [
        { id: 'srv-a', name: 'Server A', url: 'http://127.0.0.1:4318', database: 'default', authType: 'none' },
        { id: 'srv-c', name: 'Server C', url: 'http://127.0.0.1:4320', database: 'default', authType: 'none' },
      ],
    }),
  });
  const okAdd2 = await saveServerProfile({ id: 'srv-e', name: 'Server E', url: 'http://127.0.0.1:4322', database: 'default', authType: 'none', token: '' });
  assert.equal(okAdd2, false);
  assert.equal(state.activeId, 'srv-a');
  assert.equal(connectCount, 1);

  // 5. Query reply after tab/db/server change (no newer query) is NOT dropped and clears "Running…"
  let nextSql = 'SELECT 1';
  globalThis.getSelectedOrFullSql = () => nextSql;
  let resolveQ1, resolveQ2;
  let qCall = 0;
  globalThis.runQueryRaw = (sql, db, prof) => new Promise((resolve) => {
    qCall++;
    if (qCall === 1) resolveQ1 = resolve;
    else resolveQ2 = resolve;
  });
  state.profiles = [
    { id: 'srv-a', name: 'Server A', url: 'http://127.0.0.1:4318', database: 'analytics', authType: 'none' },
    { id: 'srv-b', name: 'Server B', url: 'http://127.0.0.1:4319', database: 'prod', authType: 'none' },
  ];
  state.activeId = 'srv-a';
  state.activeDb = 'analytics';
  state.activeTabId = 't1';
  catalogRefreshCount = 0;
  renderTreeCount = 0;

  const p1 = executeCurrentSql(false);
  assert.match($('res-stats').innerHTML, /Running…/);
  // User switches tab, database, AND server while query 1 is running (without starting query 2)
  state.activeTabId = 't2';
  state.activeDb = 'prod';
  state.activeId = 'srv-b';
  resolveQ1({ columns: ['n'], rows: [[42]], elapsed_ms: 1.5 });
  await p1;
  assert.doesNotMatch($('res-stats').innerHTML, /Running…/);
  assert.match($('res-stats').innerHTML, /Server A · analytics/);
  assert.equal(state.lastResult.serverName, 'Server A');
  assert.equal(state.lastResult.database, 'analytics');
  assert.equal(catalogRefreshCount, 0);
  assert.equal(renderTreeCount, 0);

  // 5b. Late reply IS dropped when a newer query replaced it
  qCall = 0;
  state.activeId = 'srv-a';
  state.activeDb = 'analytics';
  const pSlow = executeCurrentSql(false);
  state.activeId = 'srv-b';
  state.activeDb = 'prod';
  const pFast = executeCurrentSql(false);
  resolveQ2({ columns: ['who'], rows: [['from-B']], elapsed_ms: 0.9 });
  await pFast;
  resolveQ1({ columns: ['who'], rows: [['stale-from-A']], elapsed_ms: 5.0 });
  await pSlow;
  assert.equal(state.lastResult.serverName, 'Server B');
  assert.deepEqual(state.lastResult.rows, [['from-B']]);

  // 5c. Query error after tab/db/server change (no newer query) clears "Running…" and labels server
  let rejectQErr;
  globalThis.runQueryRaw = () => new Promise((_, reject) => { rejectQErr = reject; });
  state.activeId = 'srv-a';
  state.activeDb = 'analytics';
  state.activeTabId = 't1';
  const pErr = executeCurrentSql(false);
  state.activeTabId = 't2';
  state.activeDb = 'prod';
  state.activeId = 'srv-b';
  rejectQErr(new Error('syntax error on A'));
  await pErr;
  assert.doesNotMatch($('res-stats').innerHTML, /Running…/);
  assert.match($('res-stats').innerHTML, /Error/);
  assert.match($('res-stats').innerHTML, /Server A · analytics/);
  assert.match($('res-main').innerHTML, /syntax error on A/);

  console.log('STUDIO_JS_HARDENING_OK');
}

runAsyncChecks().catch((e) => { console.error(e); process.exit(1); });
"""
        )
        proc = subprocess.run([node, "-e", harness], capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, msg=proc.stdout + proc.stderr)
        self.assertIn("STUDIO_JS_HARDENING_OK", proc.stdout)


class DocsHardeningTests(unittest.TestCase):
    def test_deploy_any_cloud_uses_safe_mktemp_subshell_and_pinned_tag(self) -> None:
        doc = (REPO_ROOT / "docs" / "DEPLOY_ANY_CLOUD.md").read_text(encoding="utf-8")
        self.assertNotIn("/tmp/trajectdb-install.sh", doc)
        self.assertIn("set -euo pipefail", doc)
        self.assertIn('stage="$(mktemp -d)"', doc)
        self.assertIn("/v1.13.2/scripts/install.sh", doc)

    def test_multi_agent_benchmark_doc_discloses_exact_chart_basis(self) -> None:
        doc = (REPO_ROOT / "docs" / "benchmarks" / "multi-agent-scale-vs-clickhouse.md").read_text(encoding="utf-8")
        self.assertIn("$226", doc)
        self.assertIn("$66", doc)
        self.assertIn("$16", doc)
        self.assertIn("14.3x", doc)
        self.assertIn("warm P50", doc)
        self.assertIn("3,031–3,066 QPS", doc)
        self.assertNotIn("Current benchmark tables link directly to committed JSON artifacts", doc)


if __name__ == "__main__":
    unittest.main()
