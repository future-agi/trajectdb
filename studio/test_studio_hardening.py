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
                proc.terminate()
                proc.wait(timeout=5)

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
                proc.terminate()
                proc.wait(timeout=5)


class StudioFrontendJsTests(unittest.TestCase):
    def test_csv_validation_json_key_union_autocomplete_and_stale_guards(self) -> None:
        node = shutil.which("node") or "/work/opt/node22/bin/node"
        if not pathlib.Path(node).exists():
            self.skipTest("node not installed")

        html = STUDIO_INDEX.read_text(encoding="utf-8")
        # Static structural checks for Cmd/Ctrl+Enter ordering and stale-query guards
        keydown_pos = html.index("$('sql-editor').addEventListener('keydown'")
        keydown_block = html[keydown_pos : keydown_pos + 1200]
        self.assertLess(
            keydown_block.index("(ev.metaKey || ev.ctrlKey) && ev.key === 'Enter'"),
            keydown_block.index("if (popup.style.display === 'block')"),
        )
        self.assertIn("isStaleQuery()", html)
        self.assertIn("isStaleCatalog()", html)
        self.assertIn("expectedRevision", html)

        # Extract parseJsonLossless, parseCsvRecords, parseImportRows and execute in Node
        m_script = re.search(r"<script>(.*)</script>", html, re.S)
        self.assertIsNotNone(m_script)
        script = m_script.group(1)

        p_json = script[script.index("function parseJsonLossless(") : script.index("function stringifyJsonLossless(")]
        p_csv = script[script.index("function parseCsvRecords(") : script.index("function unwrapColType(")]
        harness = (
            p_json
            + "\n"
            + p_csv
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

// 3. NDJSON & JSON array union of keys across all rows
const ndRows = parseImportRows('{"id":1}\n{"id":2,"err":"timeout"}\n{"id":3,"extra":42}\n');
const cols = [];
const seen = new Set();
for (const r of ndRows) {
  for (const k of Object.keys(r)) {
    if (!seen.has(k)) { seen.add(k); cols.push(k); }
  }
}
assert.deepEqual(cols, ['id', 'err', 'extra']);
console.log('STUDIO_JS_HARDENING_OK');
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

    def test_readme_and_i18n_do_not_embed_withdrawn_legacy_charts(self) -> None:
        targets = [REPO_ROOT / "README.md", *sorted((REPO_ROOT / "i18n").glob("README.*.md"))]
        self.assertEqual(len(targets), 9)
        for fp in targets:
            txt = fp.read_text(encoding="utf-8")
            for img in ("hero-banner.png", "why-trajectdb-architecture.png", "benchmark-comparison.png"):
                self.assertNotIn(img, txt, msg=f"{fp} still embeds withdrawn image {img}")


if __name__ == "__main__":
    unittest.main()
